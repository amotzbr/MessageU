import contextlib
import socket
import threading
from pathlib import Path
import struct

"""MessageU reference server (thread per connection
Implements the protocol opcodes:
Wire protocol (little endian on the wire)
-----------------------------------------

                
Header from client(23 bytes):
          [ClientID (16 LE)] [Version(1)] [Opcode(2 LE)] [Length(4 LE)]
All multi byte *numeric* fields are **little endian** on the wire.
Client IDs are stored in big endian byte order internally by 'storage', and we 
convert at the edges using 'be_le_swap_16()'.

Threading & storage 
--------------------
- Thread per connection: Each accepted Socket runs 'serve_one' in daemon thread.
- The 'storage' module is thread safe for use:
    * A short lived SQLite connection per call ('_connect()') with WAL mode,
      busy_timeout and NORMAL synchronous
      
Validation 
------------
-Version check (supports v1 and current VERSION).
-Length checks per opcode; rejects malformed payloads with RESP_ERROR(9000).
-SEND_MSG enforces a hard limit on payload size ('MAX_FILE_BYTES').
-GET_PUBKEY validates target existence & public key size.
-PULL_MSGS returns all pending messages for the caller and then deletes them.

Persistence 
-----------
All state (Clients, public keys, queued messages) is persisted to SQLite so messages and 
registration survive a server restart.

Logging
----------
Minimal human readable prints for register/get_pubkey/connection events
and handler error.Does not expose plaintext user data.
"""

from protocol import (
    Header, Message, VERSION, RESP_REGISTER_OK, RESP_CLIST_OK,
    RESP_GET_PUB_OK, RESP_SEND_OK, RESP_PULL_OK,
    recv_exact, read_header, send_ok, send_error,
    be_le_swap_16, parse_name, pack_name,
    OP_REGISTER, OP_REQ_CLIENT_LIST, OP_REQ_PUBLIC_KEY, OP_SEND_MESSAGE,
    OP_PULL_MESSAGE, CLIENT_ID_LEN, NAME_FILED_LEN, PUB_KEY_LEN, SEND_PREFIX_LEN,
    MSG_TEXT, MSG_FILE, MAX_FILE_BYTES,
)
import storage

DEFAULT_PORT = 1357
MIN_PORT = 1024
MAX_PORT = 65535


def read_port():
    """Read TCP port from 'myport.info'(same folder) or fall back to DEFAULT_PORT
    :returns
    --------
    int
        A valid TCP port in the inclusive range [MIN_PORT, MAX_PORT].
    Notes
    ------
    - File format: a single integer line e.g '1234'.
    - On missing/invalid content prints a warning and uses DEFAULT_PORT.
    """
    path = Path(__file__).with_name("myport.info")
    try:
        val = int(path.read_text().strip())
        if MIN_PORT <= val <= MAX_PORT:
            return val
        raise ValueError("port out of range")
    except (FileNotFoundError, ValueError, OSError):
        print(f"[WARN] myport.info missing/invalid, using default port: {DEFAULT_PORT}")
        return DEFAULT_PORT


# ==== Handlers ====
def handle_register(conn, msg: Message):
    """

    :param conn: socket.socket The active client connection
    :param msg: Message
            Parsed header + payload.payload must be exactly 415 bytes:
             Name(255 ASCII, NUL padded) + PUBKEY(160 DER).
    Behavior
    -------
    -Validates name & key format using 'parse_name()'.
    -Creates a new client record in storage; rejects duplicate usernames
    -Responds 2100 with assigned ClientID (16 bytes, LE on the wire).

    Raises
    ------
    ValueError
        if public key size is wrong or name is invalid
    KeyError
        if username already exists.
    """
    # payload = (opcode 600): Name(255) + PubKey(160) = 415 bytes
    name = parse_name(msg.payload[:NAME_FILED_LEN])
    pub_key = msg.payload[NAME_FILED_LEN:NAME_FILED_LEN + PUB_KEY_LEN]
    cid = storage.register_client(name, pub_key)
    send_ok(conn, RESP_REGISTER_OK, be_le_swap_16(cid))

def handle_client_list(conn, msg: Message):
    """Handle opcode 601 (CLIENT_LIST).

    Returns
    --------
    RESP_CLIST_OK (2101)
        Payload is a concatenation of records:
        [ClientID (16 LE)] + [Name (255)] for all
        clients except the requester.
    Notes
    --------
    - Uses 'storage.list_clients()' with the caller's ClientID to exclude self.
    - Name packing is done via 'pack_name'.
    """
    rows = storage.list_clients(msg.hdr.client_id)
    payload = bytearray()
    for cid, name in rows:
        payload += be_le_swap_16(cid)
        payload += pack_name(name)
    send_ok(conn, RESP_CLIST_OK, bytes(payload))


def handle_get_public_key(conn, msg: Message):
    """Handle opcode 602 (GET_PUBKEY).

    Payload
    -------
    16 bytes (LE) target client ID.

    Behavior
    -------
    - Converts taget ID LE->BE via 'be_le_swap_16'.
    - Loads target public key from storage (must be 160 byts DER).
    - Responds 2102 with [ClientID (16 LE)] + [PUBKEY(160B)].

    Raises
    -------
    ValueError
         If target does not exist ot public key is missing/invalid.
    """
    target_cid = be_le_swap_16(msg.payload[:CLIENT_ID_LEN])
    pub = storage.get_public_key(target_cid)
    if not pub or len(pub) != PUB_KEY_LEN:
        raise ValueError("no such user/public key")
    out = be_le_swap_16(target_cid) + pub
    send_ok(conn, RESP_GET_PUB_OK, out)
    # Public key received


def handle_send_message(conn, msg: Message):
    """Handle opcode 603 (SEND_MSG).
    Payload layout
    --------------
    [To(16B LE)] + [Type(1B)] +[Size(4B LE)] + [Content(Size)]

    Behavior
    --------
    - Validates prefix length and content size against 'MAX_FILE_BYTES'.
      (for text/file message types).
    - Ensures destination client exists.
    - Responds 2103 with [To(16B LE) + [MessageID(4B LE)]].

    Raises
    -------
    ValueError
         on malformed payload, missing destination, or size mismatch.
    """
    payload = msg.payload
    if len(payload) < SEND_PREFIX_LEN:
        raise ValueError("payload too short")
    to_client = be_le_swap_16(payload[:CLIENT_ID_LEN])
    message_type = payload[CLIENT_ID_LEN] # ClientID -> payload[0]..[15] message type = payload [16]
    size = struct.unpack("<I", payload[CLIENT_ID_LEN + 1:SEND_PREFIX_LEN])[0]
    # Max File size
    if message_type in (MSG_TEXT, MSG_FILE) and size > MAX_FILE_BYTES:
        raise ValueError(f"file too large {size} > {MAX_FILE_BYTES}")
    if SEND_PREFIX_LEN + size != len(payload):
        raise ValueError("size mismatch")
    content = payload[SEND_PREFIX_LEN:]
    # Validation before insert
    if not storage.client_exists(to_client):
        raise ValueError("client not found")
    message_id = storage.insert_message(to_client, msg.hdr.client_id, message_type, content)
    respond = be_le_swap_16(to_client) + struct.pack("<I", message_id)
    send_ok(conn, RESP_SEND_OK, respond)


def handle_pull_messages(conn, msg: Message):
    """Handle opcode 604 (PULL_MESSAGES).

    Behavior
    ---------
    - Loads all pending messages for the caller (ordered by ID (message ID))
    - Builds a single payload with repeated entries:
      [From(16B LE)] + [MessageID(4B le)] + [Type(1B)] +
      [Len(4B LE)] + [Content(Len)].
    - Sends RESP_PULL_OK (2104) with the payload.
    - Deletes just delivered messages.
    """
    rows = storage.pull_messages(msg.hdr.client_id)
    out = bytearray()
    for from_client, message_id, message_type, content in rows:
        if isinstance(from_client, memoryview):
            from_client = from_client.tobytes()
        if isinstance(content, memoryview):
            content = content.tobytes()
        # Response 2104 packing
        out += be_le_swap_16(from_client)
        out += struct.pack("<I", int(message_id))
        out += struct.pack("<B", int(message_type) & 0xFF)
        out += struct.pack("<I", len(content))
        out += content
    send_ok(conn, RESP_PULL_OK, bytes(out))

#       ========== Opcode table ===========
# entry: opcode -> (name, expected_length, handler)
OPCODES = {
    OP_REGISTER: ("REGISTER", NAME_FILED_LEN + PUB_KEY_LEN, handle_register),
    OP_REQ_CLIENT_LIST: ("REQUEST_CLIENT_LIST", 0, handle_client_list),
    OP_REQ_PUBLIC_KEY: ("REQUEST_PUBLIC_KEY", CLIENT_ID_LEN, handle_get_public_key),
    OP_SEND_MESSAGE: ("SEND_MESSAGE", None, handle_send_message),
    OP_PULL_MESSAGE: ("PULL_MESSAGES", 0, handle_pull_messages),
}

def serve_one(conn, addr):
    """Serve a single TCP connection(daemon thread).
    Flow
    -----
    1) Read and parse header ('read_header') and validate version.
    2) For non register opcodes: update 'LastSeen' in storage.
    3) Validate opcode and declared payload length against 'OPCODES' table.
    4) Read payload (if any) and dispatch to the matching handler.
    5) On any handler exception -> log + 'send_error'.

    Parameters
    -----------
    conn : socket.socket
    addr : (str, int)
        Remote address tuple for logging
    """
    try:
        hdr: Header = read_header(conn)
        if hdr.version not in (1, VERSION):
            if hdr.length:
                _ = recv_exact(conn, hdr.length, "bad version payload")
            send_error(conn)
            return
        # LastSeen update
        if hdr.opcode != OP_REGISTER:
            storage.touch_last_seen(hdr.client_id)
        opcode_entry = OPCODES.get(hdr.opcode)
        if opcode_entry is None:
            # Read payload and then throw error
            if hdr.length:
                _ = recv_exact(conn, hdr.length, "unknown opcode payload")
            send_error(conn)
            return
        name, expected_len, handler = opcode_entry
        if (expected_len is not None) and (hdr.length != expected_len):
            if hdr.length:
                _ = recv_exact(conn, hdr.length, f"{name} bad length payload")
            send_error(conn)
            return
        if hdr.opcode == OP_SEND_MESSAGE and hdr.length > SEND_PREFIX_LEN + MAX_FILE_BYTES:
            send_error(conn)
            return

        payload = recv_exact(conn, hdr.length, f"{name} payload") if hdr.length else b""
        message = Message(hdr, payload=payload)
        try:
            handler(conn, message)
        except Exception:
            send_error(conn)
    except Exception:
        with contextlib.suppress(Exception):
            send_error(conn)
    finally:
        with contextlib.suppress(Exception):
            conn.close()


# ========= Server bootstrap =======
def main():
    """Server bootstrap.

    Steps
    ------
    - Initialize DB
    - Read listening port from 'myport.info' or use DEFAULT_PORT.
    - Bind and listen on 0.0.0.0: <port>.
    - Accept in a loop; each connection handled by daemon thread.

    Notes
    -----
    - SO_REUSEADDR is set to speed up restarts.
    - Threads are daemonized so process shutdown is not
      blocked by clients
    """
    storage.init_db()
    port = read_port()
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind(("0.0.0.0", port))
        s.listen()
        print(f"[INFO] listening on {s.getsockname()}")
        while True:
            conn, addr = s.accept()  # Accept connection
            threading.Thread(target=serve_one, args=(conn, addr), daemon=True).start()


if __name__ == "__main__":
    main()
