
import socket
import threading
import sys
import os
from utils import (print_client_banner, encode_message,
                   decode_message, format_timestamp)
from crypto_utils import (generate_rsa_keypair, save_keypair,
                           load_private_key, public_key_to_pem,
                           pem_to_public_key, encrypt_message,
                           decrypt_message)
from colorama import Fore, Style, Back, init
init(autoreset=True)

HOST = '127.0.0.1'
PORT = 9999

class EncryptedChatClient:
    def __init__(self, username):
        self.username      = username
        self.sock          = None
        self.private_key   = None
        self.public_key    = None
        self.peer_keys     = {}   # {username: public_key_object}
        self.online_users  = []
        self.running       = True
        self.current_chat  = None

    def setup_keys(self):
        """
        Load existing keys or generate new ones.
        Your private key never leaves your machine.
        Only your public key gets shared with others.
        """
        private_key = load_private_key(self.username)
        if private_key:
            print(Fore.CYAN +
                  f"[*] Loaded existing RSA keys for {self.username}"
                  + Style.RESET_ALL)
            self.private_key = private_key
            self.public_key  = private_key.public_key()
        else:
            print(Fore.YELLOW +
                  "[*] Generating new RSA-2048 key pair..."
                  + Style.RESET_ALL)
            self.private_key, self.public_key = generate_rsa_keypair()
            save_keypair(
                self.private_key,
                self.public_key,
                self.username
            )
            print(Fore.GREEN +
                  f"[+] Keys saved to keys/{self.username}_*.pem"
                  + Style.RESET_ALL)

    def recv_full(self):
        """Receive complete message."""
        try:
            raw_len = self.sock.recv(4)
            if not raw_len:
                return None
            msg_len = int.from_bytes(raw_len, 'big')
            data    = b''
            while len(data) < msg_len:
                chunk = self.sock.recv(
                    min(msg_len - len(data), 4096))
                if not chunk:
                    return None
                data += chunk
            return decode_message(data)
        except Exception:
            return None

    def send_msg(self, data):
        """Send message to server."""
        try:
            msg = encode_message(data)
            self.sock.sendall(len(msg).to_bytes(4, 'big') + msg)
            return True
        except Exception:
            return False

    def connect(self):
        """Connect to server and register."""
        self.sock = socket.socket(
            socket.AF_INET, socket.SOCK_STREAM)
        self.sock.connect((HOST, PORT))

        # Send registration with our public key
        pub_pem = public_key_to_pem(self.public_key).decode()
        self.send_msg({
            "type":       "REGISTER",
            "username":   self.username,
            "public_key": pub_pem
        })
        print(Fore.GREEN +
              f"[+] Connected to server as '{self.username}'"
              + Style.RESET_ALL)
        print(Fore.CYAN +
              f"[+] Public key shared with server"
              + Style.RESET_ALL)
        print(Fore.YELLOW +
              f"[+] Private key stays on YOUR machine only"
              + Style.RESET_ALL)

    def get_peer_public_key(self, username):
        """Request another user's public key from server."""
        if username in self.peer_keys:
            return self.peer_keys[username]
        self.send_msg({
            "type":   "GET_PUBKEY",
            "target": username
        })
        # Wait briefly for the background listener to store the key.
        import time
        deadline = time.time() + 3
        while time.time() < deadline:
            if username in self.peer_keys:
                return self.peer_keys[username]
            time.sleep(0.1)
        return self.peer_keys.get(username)

    def send_encrypted_message(self, recipient, message):
        """
        Encrypt and send a message to a specific user.
        Only the recipient can decrypt it.
        """
        # Get recipient's public key
        recipient_pubkey = self.get_peer_public_key(recipient)
        if not recipient_pubkey:
            print(Fore.RED +
                  f"[!] Cannot find public key for {recipient}. "
                  f"Are they online?"
                  + Style.RESET_ALL)
            return False

        # Encrypt the message
        encrypted = encrypt_message(
            message,
            recipient_pubkey,
            self.private_key
        )

        # Send to server for routing
        self.send_msg({
            "type":           "MESSAGE",
            "recipient":      recipient,
            "encrypted_data": encrypted
        })

        # Show in our own chat
        print(Fore.GREEN +
              f"  [{format_timestamp()}] "
              f"You → {recipient}: {message} 🔒"
              + Style.RESET_ALL)
        return True

    def handle_incoming(self, msg):
        """Process incoming messages from server."""
        msg_type = msg.get("type")

        if msg_type == "REGISTERED":
            print(Fore.GREEN +
                  f"[+] {msg['message']}" + Style.RESET_ALL)

        elif msg_type == "USER_LIST":
            self.online_users = msg["users"]
            users = [u for u in msg["users"]
                     if u != self.username]
            if users:
                print(Fore.CYAN +
                      f"\n  👥 Online users: {', '.join(users)}"
                      + Style.RESET_ALL)
            else:
                print(Fore.YELLOW +
                      "\n  👥 No other users online yet"
                      + Style.RESET_ALL)

        elif msg_type == "PUBKEY":
            # Store peer's public key for encryption
            username = msg["username"]
            self.peer_keys[username] = pem_to_public_key(
                msg["public_key"])
            print(Fore.CYAN +
                  f"  [*] Got public key for {username} ✅"
                  + Style.RESET_ALL)

        elif msg_type == "MESSAGE":
            sender     = msg["sender"]
            sender_pub = pem_to_public_key(msg["sender_pubkey"])

            try:
                # DECRYPT THE MESSAGE
                plaintext, sig_valid = decrypt_message(
                    msg["encrypted_data"],
                    self.private_key,
                    sender_pub
                )
                sig_icon = "✅" if sig_valid else "⚠️ UNVERIFIED"
                print(Fore.YELLOW + Style.BRIGHT +
                      f"\n  [{msg['timestamp']}] "
                      f"{sender}: {plaintext} "
                      f"🔓 {sig_icon}"
                      + Style.RESET_ALL)

            except Exception as e:
                print(Fore.RED +
                      f"\n  [!] Failed to decrypt message from "
                      f"{sender}: {e}"
                      + Style.RESET_ALL)

        elif msg_type == "DELIVERY":
            status = msg["status"]
            if status == "offline":
                print(Fore.RED +
                      f"  [!] {msg['recipient']} is offline"
                      + Style.RESET_ALL)

        elif msg_type == "ERROR":
            print(Fore.RED +
                  f"  [!] {msg['message']}" + Style.RESET_ALL)

    def listen_thread(self):
        """Background thread that listens for incoming messages."""
        while self.running:
            msg = self.recv_full()
            if not msg:
                if self.running:
                    print(Fore.RED +
                          "\n[!] Disconnected from server"
                          + Style.RESET_ALL)
                break
            self.handle_incoming(msg)

    def show_help(self):
        print(Fore.CYAN + """
  Commands:
    /chat <username>   — Start chatting with a user
    /users             — Show online users
    /whoami            — Show your username and key info
    /quit              — Exit the chat
    Or just type a message to send to current chat partner
        """ + Style.RESET_ALL)

    def run(self):
        """Main client loop."""
        self.setup_keys()
        self.connect()
        print_client_banner(self.username)
        self.show_help()

        # Start background listener
        listener = threading.Thread(
            target=self.listen_thread, daemon=True)
        listener.start()

        import time
        time.sleep(0.5)

        # Main input loop
        while self.running:
            try:
                user_input = input("").strip()
                if not user_input:
                    continue

                if user_input.startswith("/chat "):
                    self.current_chat = (
                        user_input.split(" ", 1)[1].strip())
                    print(Fore.GREEN +
                          f"  [*] Chatting with {self.current_chat}. "
                          f"Type messages below."
                          + Style.RESET_ALL)
                    # Pre-fetch their public key
                    peer_key = self.get_peer_public_key(self.current_chat)
                    if peer_key:
                        print(Fore.CYAN +
                              f"  [*] Ready to send encrypted messages "
                              f"to {self.current_chat} ✅"
                              + Style.RESET_ALL)

                elif user_input == "/users":
                    users = [u for u in self.online_users
                             if u != self.username]
                    print(Fore.CYAN +
                          f"  👥 Online: "
                          f"{', '.join(users) if users else 'nobody'}"
                          + Style.RESET_ALL)

                elif user_input == "/whoami":
                    pub_pem = public_key_to_pem(
                        self.public_key).decode()
                    print(Fore.CYAN +
                          f"  Username   : {self.username}\n"
                          f"  Public Key : "
                          f"{pub_pem[:64]}...\n"
                          f"  Private Key: STORED LOCALLY ONLY 🔒"
                          + Style.RESET_ALL)

                elif user_input == "/quit":
                    self.running = False
                    print(Fore.YELLOW +
                          "  [*] Goodbye! 👋" + Style.RESET_ALL)
                    break

                elif self.current_chat:
                    # Send encrypted message
                    self.send_encrypted_message(
                        self.current_chat, user_input)

                else:
                    print(Fore.YELLOW +
                          "  [*] Use /chat <username> to start chatting"
                          + Style.RESET_ALL)

            except KeyboardInterrupt:
                self.running = False
                break
            except EOFError:
                break

        self.sock.close()

if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: python3 client.py <username>")
        sys.exit(1)
    username = sys.argv[1]
    EncryptedChatClient(username).run()
