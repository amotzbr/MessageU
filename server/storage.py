from pathlib import Path
import sqlite3
import uuid
from protocol import (
    MSG_REQ_SYM_KEY, MSG_SEND_SYM_KEY, MSG_TEXT, MSG_FILE, PUB_KEY_LEN, CLIENT_ID_LEN
)

"""
Storage layer for MessageU server.

Responsibilities
----------------
- Initialize and migrate the local SQLite database.
- Persist clients (ID, UserName, PublicKey, LastSeen).
- Persist queued messages with per recipient.
- Persist queued messages with per sender monotonic message IDs.
- Provide small, short lived, per call DV connections 
  that are safe for use from multiply threads
  
concurrency & durability
------------------------
- Each call obtains its own SQLite connection via '_connect()'.
- WAL journal mode + bust_timeout mitigate writer contention.
- 'synchronous=NORMAL' balances durability and performance.
- 'insert_message()' allocates the next pre recipient message ID using
  'SELECT COALESCE(MAX(ID),0) + 1...' and retries on rare primary ket races.
- ALL write operations use the connection context manager.
  
Scehma
-------
client(
        ID       BLOB PRIMARY KET,      ----- 16 bytes(uuid4)
        Username TEXT NOT NULL UNIQUE,  ----- unique usr handle
        PublicKey BLOB NOT NULL,        ----- 160 (DER)
        LastSeen TIMESTAMP DEFAULT CURRENT_TIMESTAMP 
        )
messages(
        ID        INTEGER NOT NULL,      ----- per recipient sequence (1..N)
        Username  BLOB NOT NULL,         ----- 16 bytes
        PublicKey BLOB NOT NULL,         ----- 16 bytes
        Type        INTEGER NOT NULL,      ----- 1|2|3|4 (see protocol)
        Content BLOB NOT NULL,            ----- raw payload
        PRIMARY KEY (ID,ToClient)        ----- uniqueness per recipient
        )
"""
DB_FILE = "defensive.db"
DB_PATH = Path(__file__).with_name(DB_FILE)


def _connect():
    """Open a short-lived SQLite connection configured for concurrent server use.

    - WAL: improves readers/writers concurrency.
    - synchronous=NORMAL: good tradeoff speed/durability
    - busy_timeout: waits a bit if the DB is momentarily locked.

    Returns
    --------
    sqlite3.Connection
    """
    conn = sqlite3.connect(DB_PATH, timeout=5.0)
    conn.execute("PRAGMA journal_mode = WAL;")
    conn.execute("PRAGMA synchronous = NORMAL;")
    conn.execute("PRAGMA busy_timeout = 5000;")
    return conn


def init_db():
    """
   Create DB schema if missing.safe to call multiple times.
  """


    with _connect() as db:
        cur = db.cursor()
        # Clients table
        cur.execute("""
            CREATE TABLE IF NOT EXISTS clients( 
            ID BLOB PRIMARY KEY,
            UserName TEXT NOT NULL UNIQUE,
            PublicKey BLOB NOT NULL,
            LastSeen TIMESTAMP DEFAULT CURRENT_TIMESTAMP)
            """)
        # Messages table
        cur.execute("""
            CREATE TABLE IF NOT EXISTS messages(
            ID          INTEGER  NOT NULL,
            ToClient    BLOB     NOT NULL,
            FromClient  BLOB     NOT NULL,
            Type        INTEGER  NOT NULL,
            Content     BLOB     NOT NULL,
            PRIMARY KEY(ID, ToClient)
            )
            """)
    db.commit()


def touch_last_seen(client_id: bytes):
    """
    Update LastSeen timestamp for an existing client.

    Parameters
    -----------
    client_id : bytes
        16 byte client ID (as stored internally).

    Notes
    ------
    - Any sqlite3 error function continues.
    """
    if isinstance(client_id, memoryview):
        client_id = client_id.tobytes()
    if not isinstance(client_id, (bytes, bytearray)) or len(client_id) != CLIENT_ID_LEN:
        return
    try:
        with _connect() as db:
            cur = db.cursor()
            cur.execute("UPDATE clients SET LastSeen=CURRENT_TIMESTAMP WHERE ID=?", (bytes(client_id),))
            db.commit()
    except sqlite3.Error:
        return


def register_client(username: str, pubkey: bytes):
    """
    Register a new client with unique username and 160B public key.

    Parameters
    ----------
    username : str
          ASCII user handle. Uniqueness enforced by DB
    pubkey : bytes
         160 byte DER public key.

   Returns
   -------
   bytes
        The newly assigned 16 byte client ID.
    Raises
    ------
    ValueError
         if public key length != 160 bytes.
    KeyError
         if username already exists.
    RuntimeError
         extremely rare UUID collision after 5 attempts.
    """
    if len(pubkey) != PUB_KEY_LEN:
        # Public Key must be 160 Bytes Name must be 254 + null
        raise ValueError("public key must be 160 bytes")

    with _connect() as db:
        cur = db.cursor()
        # If  User_Name exists return error
        cur.execute("SELECT 1 FROM clients WHERE UserName = ?", (username,))
        if cur.fetchone() is not None:
            raise KeyError("duplicate username")
        # First attempt to register create uuid and try to add
        for _ in range(5):
            client_id = uuid.uuid4().bytes
            try:
                # If user_name already exists (UNIQUE),will throw IntegrityError
                cur.execute("INSERT INTO clients(ID, UserName, PublicKey) VALUES (?, ?, ?)",
                            (client_id, username, pubkey))
                db.commit()
                return client_id
            except sqlite3.IntegrityError:
                cur.execute("SELECT 1 FROM clients WHERE UserName = ?", (username,))
                # Possible race for name with client that just registered verify again that name does not appear
                if cur.fetchone() is not None:
                    raise KeyError("duplicate username")
        # If 5 attempts failed(very rare) return error
        raise RuntimeError("uuid collision")


def client_exists(client_id: bytes):
    """
    Check if a client ID exists.

    Parameters
    ----------
    client_id : bytes

    Returns
    -------
    bool
    """
    if isinstance(client_id, memoryview):
        client_id = client_id.tobytes()
    with _connect() as db:
        cur = db.cursor()
        cur.execute("SELECT 1 FROM clients WHERE ID=?", (client_id,))
        return cur.fetchone() is not None


def list_clients(my_cid: bytes):
    """
    list[tuple[bytes, str]]
       List of (ClientID, UserName).
    """
    with _connect() as db:
        cur = db.cursor()
        cur.execute("SELECT ID, UserName FROM clients WHERE ID<>? ORDER BY rowid", (my_cid,))
        rows = cur.fetchall()
    out: list[tuple[bytes, str]] = []
    for cid, name in rows:
        if isinstance(cid, memoryview):
            cid = cid.tobytes()
        out.append((cid, name))
    return out


def get_public_key(client_id: bytes):
    """
    Fetch the stored public key for a client.

    Parameters
    ----------
    client_id : bytes

    Returns
    --------
    bytes | None
        160 byte DER public key, None if not found.
    """
    with _connect() as db:
        cur = db.cursor()
        cur.execute("SELECT PublicKey FROM clients WHERE ID=?", (client_id,))
        row = cur.fetchone()
    if not row:
        return None
    pub = row[0]
    if isinstance(pub, memoryview):
        pub = pub.tobytes()
    return pub


def insert_message(to_client_id, from_client_id, message_type, content):
    """
    Enqueue a message for a recipient with a per recipient increasing ID.

    Parameters
    -----------
    to_client_id : bytes
    from_client_id : bytes
    message_type : int
       One of MSG_REQ_SYM_KEY, MSG_SEND_SYM_KEY, MSG_TEXT, MSG_FILE.
    content : bytes

    Returns
    -------
    int
            message ID
    Raises
    -------
    ValueError
        if messag_type is invalid.
    RuntimeError
        if to many retries were needed due to PK contention.
    """
    if message_type not in (MSG_REQ_SYM_KEY, MSG_SEND_SYM_KEY, MSG_TEXT, MSG_FILE):
        raise ValueError("bad message type")

    with _connect() as db:
        cur = db.cursor()
        for _ in range(5):
            cur.execute("SELECT COALESCE(MAX(ID),0) + 1 FROM messages WHERE ToClient = ?", (to_client_id,))
            next_id = int(cur.fetchone()[0])
            try:
                cur.execute(
                    "INSERT INTO messages (ID, ToClient, FromClient, Type, Content) VALUES (?, ?, ?, ?, ?)",
                    (next_id, to_client_id, from_client_id, int(message_type), content))
                db.commit()
                return next_id
            except sqlite3.IntegrityError:
                continue
        raise RuntimeError("to many retries")


def pull_messages(to_client_id: bytes):
    """
    Retrieve and delete all queued messages for a recipient.

    Fetches messages order by ID, returns them in a phyton structure,
    then deletes exactly those IDs to guarantee at least one delivery
    without duplicates on success.

    Parameters
    ----------
    to_client_id : bytes

    Returns
    -------
    list[tuple[bytes, int, int, bytes]]
        list of (FromClient, MessageID, Type, Content).
    """
    with _connect() as db:
        cur = db.cursor()
        cur.execute("""SELECT FromClient, ID, Type, Content
                           FROM messages
                           WHERE ToClient = ?
                           ORDER BY ID""", (to_client_id,))
        rows = cur.fetchall()
        out = []
        id_to_delete = []
        for from_client_id, message_id, message_type, content in rows:
            if isinstance(from_client_id, memoryview):
                from_client_id = from_client_id.tobytes()
            if isinstance(content, memoryview):
                content = content.tobytes()
            mid = int(message_id)
            out.append((from_client_id, mid, int(message_type), content))
            id_to_delete.append(mid)
            # Delete after send
        if id_to_delete:
            cur.executemany("DELETE FROM messages WHERE ToClient = ? AND ID = ?",
                            [(to_client_id, mid) for mid in id_to_delete])
            db.commit()
        return out
