# Secure Encrypted Chat Application

## Overview
This is a **secure, end-to-end encrypted group chat application** built in Python using TCP sockets. It features:

- **RSA-2048 key exchange** for secure AES-256 session keys
- **bcrypt password hashing** with strong password policy enforcement
- **Multi-user support** with simultaneous client connections
- **Admin console** for server management (kick users, list online, shutdown)
- **Graceful handling** of disconnections, shutdowns, and errors

**Project Structure:**
```
admin/
├── server.py     # Main server (handles connections, auth, chat relay)
├── client.py     # Client app (connect, auth, send/receive messages)
└── users.json    # Stores bcrypt-hashed user credentials
```

## Features

### Security
- **Hybrid Encryption**: RSA for AES key exchange, AES-256-CBC for messages
- **Password Policy**: Min 8 chars, upper/lower/digit/special char required
- **Secure Storage**: bcrypt (12 rounds) for passwords in JSON file
- **No plaintext transmission** after handshake

### Server Features
```
Admin Commands (while server running):
/clients    - List online users
/kick <user> - Kick specific user
/kickall    - Kick everyone
/stop       - Shutdown server
/help       - Show this menu
```

### Client Features
- Login / Register with validation
- Real-time message receive/send
- `/quit` to disconnect
- Handles server shutdowns/kicks

## Quick Start

### Prerequisites
```bash
pip install pycryptodome bcrypt
```

### 1. Start Server
```bash
cd /path
python server.py
```
- Server binds to `0.0.0.0:12345`
- Admin console activates immediately

### 2. Start Clients (multiple terminals)
```bash
python client.py
```
- Connects to `127.0.0.1:12345`
- Choose login/register
- Chat with others!

**Example Session:**
```
Server:
[+] Encrypted Chat Server started on 0.0.0.0:12345
[*] Admin console ready.

Client1 (user):
Welcome, Client1!
user: Hello everyone!
  Client2: Hi Client1!

Client2 :
  Client1: Hello everyone!
Client2: Hi Client1!
```

## Authentication Flow
```
Client ──RSA Public──> Server
Client ──AES Key (RSA enc)──> Server
Server ──"AUTH"──> Client

[Loop until success]
Client ──{action,username,password} (AES enc)──> Server
Server ──"AUTH_OK/FAIL:reason" (AES enc)──> Client
```

## Protocol Details
- **Length-prefixed messages** (4-byte big-endian length)
- **JSON payloads** for auth: `{"action": "login|register", "username": "...", "password": "..."}`
- **Broadcast** all chat messages to authenticated clients (except sender)

## Security Notes
- RSA-2048 generated per server run (ephemeral)
- AES-256-CBC with random IV per message
- No IP blocking implemented (extensible)
- Thread-safe with locks
- Proper signal handling (Ctrl+C)

## Troubleshooting
| Issue | Solution |
|-------|----------|
| "Server not running" | Start `server.py` first |
| Auth fails | Check password policy |
| Connection lost | Server restarted/kicked |
| Crypto errors | Install `pycryptodome` |

## Extending
- Add rooms/groups
- Persistent RSA keys
- Database instead of JSON
- Web dashboard for admin

**Tech Stack:** Python 3, sockets, cryptography

