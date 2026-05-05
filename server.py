import socket
import threading
import signal
import sys
import json
import os
import queue
import bcrypt
from Crypto.PublicKey import RSA
from Crypto.Cipher import PKCS1_OAEP, AES
from Crypto.Util.Padding import pad, unpad

HOST = "0.0.0.0"
PORT = 12345
USERS_FILE = "users.json"

clients = {}
running = True
lock = threading.Lock()
server = None
admin_queue = queue.Queue()

# RSA
rsa_key = RSA.generate(2048)
private_key = rsa_key
public_key = rsa_key.publickey().export_key()


# ====================== CORE ======================
def send_raw(sock, data: bytes):
    try:
        sock.send(len(data).to_bytes(4, "big") + data)
    except:
        pass

def recv_raw(sock):
    try:
        raw_len = recvall(sock, 4)
        if not raw_len: return None
        length = int.from_bytes(raw_len, "big")
        return recvall(sock, length)
    except:
        return None

def recvall(sock, length):
    data = b""
    while len(data) < length:
        chunk = sock.recv(length - len(data))
        if not chunk: return None
        data += chunk
    return data


# AES
def aes_encrypt(data: bytes, key: bytes) -> bytes:
    iv = os.urandom(16)
    cipher = AES.new(key, AES.MODE_CBC, iv)
    return iv + cipher.encrypt(pad(data, AES.block_size))

def aes_decrypt(data: bytes, key: bytes) -> bytes:
    iv = data[:16]
    cipher = AES.new(key, AES.MODE_CBC, iv)
    return unpad(cipher.decrypt(data[16:]), AES.block_size)

def send_encrypted(sock, data: bytes, key: bytes):
    send_raw(sock, aes_encrypt(data, key))

def recv_encrypted(sock, key: bytes):
    raw = recv_raw(sock)
    if not raw: return None
    return aes_decrypt(raw, key)


# ====================== USERS ======================
def check_password_strength(password: str) -> tuple[bool, str]:
    if len(password) < 8: return False, "Password must be at least 8 characters"
    if len(password) > 64: return False, "Password must be at most 64 characters"
    if not any(c.isupper() for c in password): return False, "Missing uppercase letter"
    if not any(c.islower() for c in password): return False, "Missing lowercase letter"
    if not any(c.isdigit() for c in password): return False, "Missing number"
    special = "!@#$%^&*()_+-=[]{}|;:,.<>?"
    if not any(c in special for c in password): return False, "Missing special character"
    return True, "OK"

def hash_password(password: str) -> str:
    return bcrypt.hashpw(password.encode(), bcrypt.gensalt(rounds=12)).decode()

def verify_password(password: str, hashed: str) -> bool:
    return bcrypt.checkpw(password.encode(), hashed.encode())

def load_users():
    if not os.path.exists(USERS_FILE):
        with open(USERS_FILE, "w") as f: json.dump({}, f)
    with open(USERS_FILE, "r") as f:
        return json.load(f)

def save_users(users):
    with open(USERS_FILE, "w") as f:
        json.dump(users, f, indent=4)

def register(username, password):
    strong, reason = check_password_strength(password)
    if not strong: return False, reason
    users = load_users()
    if username in users: return False, "Username already exists"
    users[username] = hash_password(password)
    save_users(users)
    return True, "Registered successfully"

def login(username, password):
    users = load_users()
    if username not in users: return False, "Username not found"
    if not verify_password(password, users[username]): return False, "Wrong password"
    with lock:
        if any(i.get("username") == username and i.get("authenticated") for i in clients.values()):
            return False, "Already logged in"
    return True, "Login successful"


# ====================== SHUTDOWN ======================
def shutdown(sig=None, frame=None):
    global running
    running = False
    print("\n[!] Shutting down server...")
    with lock:
        snapshot = dict(clients)
    for sock, info in snapshot.items():
        try:
            send_encrypted(sock, "Server is shutting down.".encode(), info["aes_key"])
        except:
            pass
    if server: server.close()
    print("[+] Server stopped cleanly.")
    sys.exit(0)

signal.signal(signal.SIGINT, shutdown)
signal.signal(signal.SIGTERM, shutdown)


def broadcast(message: bytes, sender_socket=None):
    with lock:
        targets = {s: i for s, i in clients.items() if s != sender_socket and i.get("authenticated")}
    for sock, info in targets.items():
        try:
            send_encrypted(sock, message, info["aes_key"])
        except:
            remove_client(sock)

def remove_client(sock):
    with lock:
        if sock not in clients: return
        info = clients.pop(sock)
    username = info.get("username", "Unknown")
    print(f"[-] {username} disconnected")
    if info.get("authenticated"):
        broadcast(f"{username} left the chat".encode(), sock)
    try:
        sock.close()
    except:
        pass


# ====================== HANDSHAKE ======================
def handshake(sock):
    print("  [*] Sending RSA public key...")
    send_raw(sock, public_key)
    print("  [+] RSA public key sent")

    encrypted_aes = recv_raw(sock)
    if not encrypted_aes:
        print("  [!] Client disconnected during handshake")
        return None

    try:
        rsa_cipher = PKCS1_OAEP.new(private_key)
        aes_key = rsa_cipher.decrypt(encrypted_aes)
        print("  [*] AES key received and decrypted")
        send_encrypted(sock, "AUTH".encode(), aes_key)
        print("  [+] Handshake completed successfully")
        print("  [+] Secure channel established (RSA-2048 + AES-256)")
        return aes_key
    except:
        print("  [!] RSA decryption failed")
        return None


# ====================== AUTH ======================
def handle_auth(sock, aes_key, ip):
    while True:
        try:
            data = recv_encrypted(sock, aes_key)
            if not data: return False

            payload = json.loads(data.decode())
            action = payload.get("action")
            username = payload.get("username", "").strip()
            password = payload.get("password", "").strip()

            if not username or not password:
                send_encrypted(sock, "AUTH_FAIL:Missing username or password".encode(), aes_key)
                continue

            print(f"  [*] {action} attempt from {username} ({ip})")

            if action == "register":
                success, msg = register(username, password)
            elif action == "login":
                success, msg = login(username, password)
            else:
                success, msg = False, "Invalid action"

            if success:
                with lock:
                    clients[sock]["username"] = username
                    clients[sock]["authenticated"] = True
                send_encrypted(sock, f"AUTH_OK:{msg}".encode(), aes_key)
                print(f"  [+] {username} successfully authenticated from {ip}")
                broadcast(f"{username} joined the chat".encode(), sock)
                return True
            else:
                send_encrypted(sock, f"AUTH_FAIL:{msg}".encode(), aes_key)
                print(f"  [!] {username} {action} failed: {msg}")

        except:
            return False


# ====================== CLIENT HANDLER ======================
def handle_client(sock, address):
    ip = address[0]
    print(f"[*] New connection from {address}")

    try:
        aes_key = handshake(sock)
        if not aes_key:
            sock.close()
            return

        with lock:
            clients[sock] = {"username": None, "aes_key": aes_key, "authenticated": False}

        if not handle_auth(sock, aes_key, ip):
            remove_client(sock)
            return

        while running:
            data = recv_encrypted(sock, aes_key)
            if not data: break
            message = data.decode().strip()
            if message == "/quit": break
            if not message: continue

            username = clients[sock]["username"]
            formatted = f"{username}: {message}"
            print(formatted)
            broadcast(formatted.encode(), sock)

    except Exception as e:
        print(f"[!] Error with {address}: {e}")
    finally:
        remove_client(sock)


# ====================== ADMIN CONSOLE (FIXED) ======================
def admin_input_reader():
    while running:
        try:
            cmd = input().strip()
            if cmd: 
                admin_queue.put(cmd)
        except:
            break

def admin_console():
    print("[*] Admin console ready.")
    print("Available commands: /clients | /kick <username> | /kickall | /stop | /help\n")
    
    while running:
        try:
            cmd = admin_queue.get(timeout=0.1)
        except queue.Empty:
            continue

        if cmd == "/help":
            print("""
  ┌──────────────────────────────┐
  │         ADMIN COMMANDS       │
  ├──────────────────────────────┤
  │ /clients   → List online users
  │ /kick <user> → Kick a user
  │ /kickall   → Kick all users
  │ /stop      → Shutdown server
  └──────────────────────────────┘
""")
        elif cmd == "/clients":
            with lock:
                online = [i["username"] for i in clients.values() if i.get("authenticated")]
            print(f"[+] Online users ({len(online)}): {online if online else 'None'}")

        elif cmd.startswith("/kick "):
            username = cmd[6:].strip()
            with lock:
                target = next((s for s, i in clients.items() if i.get("username") == username), None)
                key = clients[target]["aes_key"] if target else None
            if target:
                try:
                    send_encrypted(target, "You were kicked by the administrator.".encode(), key)
                except:
                    pass
                remove_client(target)
                print(f"[+] {username} was kicked successfully")
            else:
                print(f"[!] User '{username}' not found")

        elif cmd == "/kickall":
            with lock:
                snapshot = list(clients.keys())
            for s in snapshot:
                try:
                    send_encrypted(s, "You were kicked by the administrator.".encode(), clients[s]["aes_key"])
                except:
                    pass
                remove_client(s)
            print("[+] All users kicked")

        elif cmd == "/stop":
            shutdown()

        else:
            print(f"  [!] Unknown command: {cmd} — type /help")


# ====================== MAIN ======================
def start_server():
    global server
    threading.Thread(target=admin_input_reader, daemon=True).start()
    threading.Thread(target=admin_console, daemon=True).start()

    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind((HOST, PORT))
    server.listen(5)
    server.settimeout(1)

    print(f"[+] Encrypted Chat Server started on {HOST}:{PORT}")
    print(f"[+] RSA 2048-bit key generated\n")

    while running:
        try:
            sock, address = server.accept()
            threading.Thread(target=handle_client, args=(sock, address), daemon=True).start()
        except socket.timeout:
            continue
        except:
            break

start_server()