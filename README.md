# MessageU

A small but complete end-to-end encrypted instant messenger, built from scratch as the final assignment for *Defensive Systems Programming* at The Open University of Israel. The server is written in Python, the client in C++. Both implement a fixed binary protocol over TCP with stateless server semantics, exactly as specified by the course.

This repository is the public version of the project. See [`threat-model.pdf`](threat-model.pdf) for the written analysis of attacks against the protocol and the proposed mitigations.

---

## What this project demonstrates

- A clean **client–server architecture** with a stateless backend and an offline message store.
- A custom **binary protocol** over TCP (little-endian, fixed headers, typed payloads).
- **End-to-end encryption** with hybrid cryptography:
  - **RSA 1024-bit** for asymmetric key exchange.
  - **AES-128-CBC** for symmetric message encryption.
  - The server never sees plaintext message content.
- **Multi-threaded server** using Python's standard library only.
- **SQLite persistence** for the user table and the message queue (bonus 1).
- **File-transfer support** with a 128 MB cap (bonus 2).
- A **C++ console client** using OOP, Boost.Asio for networking, and Crypto++ for cryptography.
- **Modular code** on both sides (`protocol.*`, `storage.*`, `crypto.*`, `client_actions.*`, etc.).
- A research note on protocol weaknesses (replay, MITM, IV reuse, file-size abuse) and mitigations.

---

## Architecture

```
┌─────────────┐    Pull-based binary protocol over TCP    ┌────────────┐
│  C++ client │ ────────────────────────────────────────▶ │ Python     │
│  (console)  │ ◀──────────────────────────────────────── │ server     │
└─────────────┘                                           │ + SQLite   │
        ▲                                                 └────────────┘
        │ AES-128-CBC encrypted payload
        │ symmetric key wrapped with the peer's RSA-1024 public key
        ▼
┌─────────────┐
│  Other C++  │
│   client    │
└─────────────┘
```

The server is a **dumb store-and-forward node**: it accepts registration, hands out public keys, accepts encrypted messages, and pops them when the recipient asks for waiting mail. **All decryption happens on the clients.**

Key-exchange flow (matches the spec):
1. Client *A* asks the server for *B*'s public key.
2. *A* generates a symmetric AES key and sends it to *B* encrypted with *B*'s public key.
3. From now on, *A* and *B* exchange AES-CBC encrypted messages through the server.

The server prints a short success line on every received request, but never logs plaintext.

---

## Layout

```
.
├── server/                 Python 3 server
│   ├── server.py           TCP accept loop, per-client thread, request dispatch
│   ├── protocol.py         Binary header/payload encoders/decoders (struct, little-endian)
│   └── storage.py          SQLite persistence: clients table + messages queue
│
├── client/                 C++17 console client
│   ├── main.cpp            Entry point and main menu loop
│   ├── client.h
│   ├── client_actions.cpp  Register, list users, request key, send/receive, send file
│   ├── client_net.cpp      Boost.Asio TCP send/recv helpers
│   ├── client_ui.cpp       Menu rendering and input parsing
│   ├── protocol.{h,cpp}    Binary protocol on the client side (mirror of server)
│   ├── crypto.{h,cpp}      Thin wrapper above the Crypto++ wrappers
│   ├── me_info.{h,cpp}     Persistence of local identity (`my.info`)
│   └── wrappers/           Crypto++ helpers (AES, RSA, Base64)
│
├── threat-model.pdf        Written attack analysis and mitigations
└── docs/screenshots/       End-of-run screenshots: client UI, SQLite tables, etc.
```

---

## Running the server

Requirements: Python 3.10+, standard library only.

```bash
cd server
# Optional: pick a port (default is 1357 if myport.info is missing)
echo 1357 > myport.info
python3 server.py
```

On the first run the server creates `defensive.db` (SQLite) with the `clients` and `messages` tables. Subsequent runs reuse the file.

Successful registration is logged as `[OK] registered <name>`. Send / pull operations print `[OK]` lines but never log message contents.

---

## Building and running the client

Tested on Linux (Ubuntu 22 LTS) with:

- g++ 11+ with C++17
- Boost (`libboost-system-dev`)
- Crypto++ (`libcrypto++-dev`)
- A CPU that supports `rdrand` (most x86 from 2012 onward)

```bash
cd client
g++ -std=c++17 -O2 -Wall -Wextra -Wpedantic -pthread -mrdrnd \
    main.cpp client_actions.cpp client_net.cpp client_ui.cpp \
    protocol.cpp crypto.cpp me_info.cpp \
    wrappers/RSAWrapper.cpp wrappers/AESWrapper.cpp wrappers/Base64Wrapper.cpp \
    -I/usr/include/crypto++ \
    -L/usr/lib/x86_64-linux-gnu -lcryptopp -lboost_system \
    -o client
```

Before the first run, create `server.info` in the same directory as the binary:

```
127.0.0.1:1357
```

Then start the client:

```bash
./client
```

You will see the menu:

```
MessageU client at your service.

110) Register
120) Request for clients list
130) Request for public key
140) Request for waiting messages
150) Send a text message
151) Send a request for symmetric key
152) Send your symmetric key
153) Send a file
0)  Exit client
?
```

Once registered, the client stores its identity in `my.info` and reuses it.

### Small portability note for the AES wrapper

The original Crypto++ helper uses `memcpy_s`, which is not available in the standard Linux build of Crypto++. The version in [`client/wrappers/AESWrapper.cpp`](client/wrappers/AESWrapper.cpp) calls `CryptoPP::memcpy_s` instead. That is the only change vs. the wrappers handed out in the course.

---

## Protocol summary

All integers are **unsigned little-endian**.

### Request header

| Field        | Size      |
|--------------|-----------|
| Client ID    | 16 bytes  |
| Version      | 1 byte    |
| Code         | 2 bytes   |
| Payload size | 4 bytes   |

### Response header

| Field        | Size      |
|--------------|-----------|
| Version      | 1 byte    |
| Code         | 2 bytes   |
| Payload size | 4 bytes   |

### Request codes

| Code | Purpose                              |
|------|--------------------------------------|
| 600  | Register                              |
| 601  | List users                            |
| 602  | Get public key by Client ID           |
| 603  | Send message to user                  |
| 604  | Pull waiting messages                 |

### Message types (carried inside code 603)

| Type | Meaning                          |
|------|----------------------------------|
| 1    | Request symmetric key             |
| 2    | Send symmetric key                |
| 3    | Send text message                 |
| 4    | Send file (bonus)                 |

### Response codes

| Code | Meaning                          |
|------|----------------------------------|
| 2100 | Registration succeeded            |
| 2101 | Users list                        |
| 2102 | Public key                        |
| 2103 | Message stored                    |
| 2104 | Waiting messages                  |
| 9000 | Generic error                     |

See `server/protocol.py` and `client/protocol.cpp` for the wire encoders/decoders.

---

## What I would do differently in v2

These items also appear in `threat-model.pdf`:

- **Server-side mutual authentication** (mTLS), not relying purely on client-side RSA identities.
- **Random IV per message**, transmitted alongside the ciphertext, instead of an all-zero IV.
- **Replay protection** via per-message nonces or a strictly increasing per-conversation counter.
- **Public-key pinning** so a malicious server cannot swap a peer's public key without the client noticing.
- A **rate-limit / quota** on file uploads (the 128 MB cap is a first step).

---

## License

This is an academic project published here so future students and recruiters can read the code. No license is attached. Please contact me before using it for anything other than reading or studying.

— **Amotz Baruch** · [amotzbr@gmail.com](mailto:amotzbr@gmail.com)
