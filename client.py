import socket
import threading
import signal
import sys
import json
import os
from Crypto.PublicKey import RSA
from Crypto.Cipher import PKCS1_OAEP, AES
from Crypto.Random import get_random_bytes
from Crypto.Util.Padding import pad, unpad

HOST = "127.0.0.1"
PORT = 12345

running = True
client = None
aes_key = None


def shutdown(sig=None, frame=None):
    global running
    print("\n[!] Disconnecting...")
    running = False
    try:
        if client and aes_key:
            send_encrypted("/quit".encode())
    except:
        pass
    try:
        if client:
            client.close()
    except:
        pass
    print("[+] Disconnected.")
    sys.exit(0)

signal.signal(signal.SIGINT, shutdown)
signal.signal(signal.SIGTERM, shutdown)


# ====================== CORE PROTOCOL ======================
def send_raw(data: bytes):
    try:
        client.send(len(data).to_bytes(4, "big") + data)
    except:
        pass

def recv_raw():
    try:
        raw_len = recvall(4)
        if not raw_len: return None
        length = int.from_bytes(raw_len, "big")
        return recvall(length)
    except:
        return None

def recvall(length: int):
    data = b""
    while len(data) < length:
        chunk = client.recv(length - len(data))
        if not chunk:
            return None
        data += chunk
    return data


# AES
def aes_encrypt(data: bytes):
    iv = os.urandom(16)
    cipher = AES.new(aes_key, AES.MODE_CBC, iv)
    return iv + cipher.encrypt(pad(data, AES.block_size))

def aes_decrypt(data: bytes):
    iv = data[:16]
    cipher = AES.new(aes_key, AES.MODE_CBC, iv)
    return unpad(cipher.decrypt(data[16:]), AES.block_size)

def send_encrypted(data: bytes):
    send_raw(aes_encrypt(data))

def recv_encrypted():
    raw = recv_raw()
    if not raw:
        return None
    return aes_decrypt(raw)


# ====================== RECEIVE THREAD ======================
def receive():
    global running
    while running:
        try:
            msg = recv_encrypted()
            if not msg:
                break

            decoded = msg.decode()

            if decoded == "Server is shutting down.":
                print("\n  [!] Server has been shut down.")
                running = False
                break

            # Handle Kick Message
            if "kicked by the administrator" in decoded.lower():
                print(f"\n  {decoded}")
                print("  [!] You have been kicked from the chat.")
                running = False
                break

            print(f"  {decoded}")

        except:
            if running:
                print("  [!] Connection lost by server.")
            break


# ====================== HANDSHAKE ======================
def handshake():
    global aes_key

    pub_data = recv_raw()
    if not pub_data:
        print("  [!] Server disconnected during handshake")
        sys.exit(1)

    if pub_data.startswith(b"BLOCKED"):
        print("  [!] Your IP is blocked!")
        sys.exit(1)

    try:
        server_public_key = RSA.import_key(pub_data)
        print("  [*] Received server public key")
    except:
        print("  [!] Invalid RSA key")
        sys.exit(1)

    aes_key = get_random_bytes(32)
    rsa_cipher = PKCS1_OAEP.new(server_public_key)
    send_raw(rsa_cipher.encrypt(aes_key))
    print("  [*] Sent encrypted AES key")

    prompt = recv_encrypted()
    if not prompt or prompt.decode() != "AUTH":
        print("  [!] Handshake failed")
        sys.exit(1)

    print("  [+] Handshake complete")


# ====================== PASSWORD POLICY ======================
def show_password_policy():
    print("""
  ┌─────────────────────────────────────────┐
  │           PASSWORD POLICY               │
  ├─────────────────────────────────────────┤
  │  • At least 8 characters                │
  │  • At least one uppercase letter        │
  │  • At least one lowercase letter        │
  │  • At least one number                  │
  │  • At least one special character       │
  └─────────────────────────────────────────┘""")


# ====================== AUTHENTICATION ======================
def authenticate():
    print("""
  ┌─────────────────────────────────────────┐
  │         SERVER SECURITY INFO            │
  ├─────────────────────────────────────────┤
  │  • Strong password policy               │
  │  • RSA + AES-256 Encryption             │
  └─────────────────────────────────────────┘""")

    while True:
        print("""
  ┌─────────────────────┐
  │  1. Login           │
  │  2. Register        │
  │  3. Exit            │
  └─────────────────────┘""")

        choice = input("  Choice: ").strip()

        if choice == "3":
            print("  [+] Goodbye.")
            sys.exit(0)

        if choice not in ("1", "2"):
            print("  [!] Invalid choice")
            continue

        action = "login" if choice == "1" else "register"

        if action == "register":
            show_password_policy()

        username = input("  Username: ").strip()
        password = input("  Password: ").strip()

        if not username or not password:
            print("  [!] Username and password cannot be empty")
            continue

        payload = json.dumps({
            "action": action,
            "username": username,
            "password": password
        })
        send_encrypted(payload.encode())

        try:
            client.settimeout(15)
            response = recv_encrypted()
            client.settimeout(None)
        except socket.timeout:
            print("  [!] No response from server")
            client.settimeout(None)
            continue

        if not response:
            print("  [!] Connection lost")
            sys.exit(1)

        response_str = response.decode()

        if response_str.startswith("AUTH_OK"):
            msg = response_str.split(":", 1)[1]
            print(f"\n  [+] {msg}")
            return username
        else:
            msg = response_str.split(":", 1)[1]
            print(f"\n  [!] {msg}")


# ====================== MAIN ======================
def start_client():
    global client, running, aes_key

    print("""
  ╔═════════════════════════════════════════╗
  ║         ENCRYPTED CHAT CLIENT           ║
  ║         RSA + AES-256 Secured           ║
  ╚═════════════════════════════════════════╝""")

    client = socket.socket(socket.AF_INET, socket.SOCK_STREAM)

    try:
        client.connect((HOST, PORT))
        print(f"\n  [+] Connected to {HOST}:{PORT}")
        handshake()
    except ConnectionRefusedError:
        print("  [!] Server is not running.")
        sys.exit(1)
    except Exception as e:
        print(f"  [!] Connection error: {e}")
        sys.exit(1)

    username = authenticate()

    threading.Thread(target=receive, daemon=True).start()

    print(f"""
  ┌─────────────────────────────────────────┐
  │  Welcome, {username:<31}│
  │  Type messages and press Enter to send  │
  │  Type /quit to disconnect               │
  └─────────────────────────────────────────┘
""")

    while running:
        try:
            msg = input()
            if not running:
                break
            if msg.strip() == "/quit":
                shutdown()
                break
            if msg.strip() and running:
                send_encrypted(msg.encode())
        except:
            break

    print("\n[+] Client closed.")
    try:
        client.close()
    except:
        pass


if __name__ == "__main__":
    start_client()