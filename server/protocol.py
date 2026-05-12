import struct
from dataclasses import dataclass

"""
MessageU protocol primitives: constants, binary layout helpers, and
small dataclasses used by client/server.

Wire format & endianness
-------------------------
- All *numeric* multi byte fields on the wire are **little endian**. 
- Client IDs (16 bytes) are kept **big endian in DB.
  Use 'be_le_swap_16()' at the edges to flip endianness.
  
  Client -> Server header (fixed 23 bytes)
  -----------------------------------------
  [ClientID (16 LE)] [Version(1)] [Opcode (2 LE)] [Length (4 LE)]
  
  Server -> Client response header
  [Version(1)][ResponseCode (2 LE)] [Length (4 LE)]
  
Opcodes ( client -> server):
- 600 REGISTER:
    payload   = name(255 ASCII, NUL padded) + PUBKEY(160 DER)
    response  = 2100(RESP_REGISTER_OK),Payload = ClientID (16B LE)
    
- 601 CLIENT_LIST:
    payload   = empty 
    response  = 2101 (RESP_CLIST_OK),Payload = repeated entries:
                [ClientID (16 LE)] + [Name (255 ASCII , NULL padded)]
                
- 602 GET_PUBKEY:  
    payload   = target ClientID (16B, lE on the wire)
    response  = 2102 (RESP_GET_PUB_OK),Payload = 
                [ClientID (16 LE)] + [PubKey(160 DER)]
                
- 603 SEND_MSG:    
    payload   = to(16 LE) + type(1) + size (4 LE) + content(size)
    response  = 2103 (RESP_SEND_OK),Payload = 
                [To (16B LE)] + [MessageID(4B LE)]
- 604 PULL_MSGS:  
    payload   = empty
    response  = 2104 (RESP_PULL_OK),Payload = repeated entries:
                [From (16B LE)] + [MessageID(4B LE)] + [Type(1B)] + [Len(4B LE)] + [Content(Len)]

"""

# ======= Sizes & layout ======
CLIENT_ID_LEN = 16
VERSION_LEN = 1
OPCODE_LEN = 2
LENGTH_LEN = 4
HEADER_LEN = CLIENT_ID_LEN + VERSION_LEN + OPCODE_LEN + LENGTH_LEN  # 23

SIZE_LEN = 4
MESSAGE_TYPE_LEN = 1
NAME_MAX_LEN = 254  # Name without null
NAME_FILED_LEN = 255  # Name with null
PUB_KEY_LEN = 160
# To(16) + Type(1) + Size(4)
SEND_PREFIX_LEN = CLIENT_ID_LEN + MESSAGE_TYPE_LEN + SIZE_LEN # 21

# ======= Opcodes ======
OP_REGISTER = 600
OP_REQ_CLIENT_LIST = 601
OP_REQ_PUBLIC_KEY = 602
OP_SEND_MESSAGE = 603
OP_PULL_MESSAGE = 604

# ======= Message Types ======
MSG_REQ_SYM_KEY = 1
MSG_SEND_SYM_KEY = 2
MSG_TEXT = 3
MSG_FILE = 4

# ======= Limit ======
MAX_FILE_BYTES = 128 * 1024 * 1024  # 128 MB

# ======= Protocol constants ======
VERSION = 2
RESP_REGISTER_OK = 2100
RESP_CLIST_OK = 2101
RESP_GET_PUB_OK = 2102
RESP_SEND_OK = 2103
RESP_PULL_OK = 2104
RESP_ERROR = 9000


# ======= Dataclasses ======
@dataclass
class Header:
    client_id: bytes  # 16B (big endian inside server)
    version: int
    opcode: int
    length: int


@dataclass
class Message:
    hdr: Header
    payload: bytes


# ======= Binary helpers ======
def be_le_swap_16(b16: bytes) -> bytes:
    """
    Flip 16 byte value endianness (LE <-> BE).
    Used for ClientID at the protocol edges.

    Parameters
    ---------
    b16 : bytes
        16 byte buffer.

    Returns
    -------
    bytes
         Reversed 16  byte buffer

    Raises
    -------
    AssertionError
        if input length is not 16
    """
    # Inside use fo db
    return bytes(reversed(b16))


def recv_exact(conn, length: int, label: str = "data"):
    """
    Receive exactly 'length' bytes from a blocking socket.

    Parameters
    ----------
    conn : socket.socket
    length : int
        Number of bytes to read.
    label : str
        Human friendly label for error messages.

    Returns
    -------
    bytes
        Exactly 'length' bytes.

    Raises
    -------
    ValueError
        if the peer closes connection before all bytes arrive.
    """
    data = b""
    while len(data) < length:
        chunk = conn.recv(length - len(data))
        if not chunk:
            raise ValueError(f"Connection closed while reading {label} expected {length}, received {len(data)}")
        data += chunk
    return data


def read_header(conn):
    """
    Read and parse a 23 byte client ->server header from 'conn'.

    Decoding
    --------
    - ClientID (16 LE) -> swap to BE for internal use.
    - Version (1)
    - Opcode (2 LE)
    - Length (4 LE)

    Returns
    -------
    Header
        parsed header object
    """
    header = recv_exact(conn, HEADER_LEN, "header")
    # Header unpack
    client_id_le = header[:CLIENT_ID_LEN]
    client_id = be_le_swap_16(client_id_le)
    version = header[CLIENT_ID_LEN]
    opcode = struct.unpack("<H", header[CLIENT_ID_LEN + 1:CLIENT_ID_LEN + OPCODE_LEN + 1])[0]  # Short little endian
    length = struct.unpack("<I", header[CLIENT_ID_LEN + OPCODE_LEN + 1:CLIENT_ID_LEN + OPCODE_LEN + LENGTH_LEN + 1])[0]  # int little endian
    return Header(client_id, version, opcode, length)


def send_ok(conn, code: int, payload: bytes = b""):
    """
    Send a server -> client OK response header + payload.

    Layout
    ------
    Header: [Version (1)] Response Code (2 LE) [Length (4 LE)]
    Then  : payload(if any).
    """
    hdr = struct.pack("<BHI", VERSION, code, len(payload))
    conn.sendall(hdr + payload)


def send_error(conn, msg: bytes = b""):
    """
    Send a server -> client error response (code = 9000) with optional message body.

    Layout
    ------
    Header: [Version (1)] [9000 (2 LE)] [Length (4 LE)]
    Then  : message(if any).
    """
    hdr = struct.pack("<BHI", VERSION, RESP_ERROR, len(msg))
    conn.sendall(hdr + msg)


# ========= Name(255) pack/unpack =======
def parse_name(buf: bytes):
    """Parse 255 bytes ASCII name field.
    The field is NUL terminated and NUL padded:
    - Extract bytes up to the first NUL(0X00).
    - Enforce length in [1..254].
    - Enforce pure ASCII.

    Parameters
    ----------
    buf : bytes
         255 byte buffer from the wire.

   Returns
   -------
   str
       Decoded ASCII name.

   Raises
   ------
   ValueError
       If length is out of range or contains non ASCII  characters.
    """
    name = buf.split(b"\x00", 1)[0]
    if not (1 <= len(name) <= NAME_MAX_LEN):
        raise ValueError("bad name length")
    try:
        return name.decode("ascii")
    except UnicodeDecodeError:
        raise ValueError("name must be ASCII")


def pack_name(name: str):
    """
    Pack a Python ASCII name into the 255 byte field:
    - Truncate to 254 bytes if needed.
    - Append a single NUL.
    - Pad with NULs up to 255 bytes.

    Parameters
    ----------
    name : str

   Returns
   -------
   bytes
       255 byte field.
    """
    name_binary = name.encode("ascii")[:NAME_MAX_LEN]
    return name_binary + b"\x00" + b"\x00" * (NAME_FILED_LEN - (len(name_binary) + 1))
