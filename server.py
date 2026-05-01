
import socket
import threading
import json
import os
from datetime import datetime
from utils import print_server_banner, encode_message, decode_message
from colorama import Fore, Style, init
init(autoreset=True)

HOST = '127.0.0.1'
PORT = 9999

class EncryptedChatServer:
    def __init__(self):
        self.clients    = {}   # {username: (socket, public_key_pem)}
        self.lock       = threading.Lock()
        self.message_count = 0

    def broadcast_user_list(self):
        """Tell all clients who is currently online."""
        user_list = list(self.clients.keys())
        msg = encode_message({
            "type":  "USER_LIST",
            "users": user_list
        })
        with self.lock:
            for username, (sock, _) in list(self.clients.items()):
                try:
                    sock.sendall(len(msg).to_bytes(4, 'big') + msg)
                except Exception:
                    pass

    def send_to_client(self, username, data):
        """Send a message to a specific client."""
        with self.lock:
            if username in self.clients:
                sock = self.clients[username][0]
                try:
                    msg = encode_message(data)
                    sock.sendall(len(msg).to_bytes(4, 'big') + msg)
                    return True
                except Exception:
                    return False
        return False

    def recv_full(self, sock):
        """Receive a complete message (handles TCP fragmentation)."""
        try:
            raw_len = sock.recv(4)
            if not raw_len:
                return None
            msg_len = int.from_bytes(raw_len, 'big')
            data    = b''
            while len(data) < msg_len:
                chunk = sock.recv(min(msg_len - len(data), 4096))
                if not chunk:
                    return None
                data += chunk
            return decode_message(data)
        except Exception:
            return None

    def handle_client(self, sock, addr):
        """Handle one connected client in its own thread."""
        username = None
        try:
            # Step 1: Receive registration (username + public key)
            reg = self.recv_full(sock)
            if not reg or reg.get("type") != "REGISTER":
                sock.close()
                return

            username   = reg["username"]
            public_key = reg["public_key"]

            with self.lock:
                self.clients[username] = (sock, public_key)

            print(Fore.GREEN +
                  f"  ✅ [{datetime.now().strftime('%H:%M:%S')}] "
                  f"{username} connected from {addr[0]}"
                  + Style.RESET_ALL)

            # Step 2: Confirm registration
            self.send_to_client(username, {
                "type":    "REGISTERED",
                "message": f"Welcome {username}! You are now connected."
            })

            # Step 3: Send current user list
            self.broadcast_user_list()

            # Step 4: Handle incoming messages
            while True:
                msg = self.recv_full(sock)
                if not msg:
                    break

                msg_type = msg.get("type")

                # Route encrypted message to recipient
                if msg_type == "MESSAGE":
                    recipient = msg.get("recipient")
                    self.message_count += 1

                    # SERVER CANNOT READ THIS MESSAGE
                    # It's encrypted with recipient's public key
                    # We just route the encrypted blob
                    print(Fore.YELLOW +
                          f"  📨 [{datetime.now().strftime('%H:%M:%S')}] "
                          f"{username} → {recipient} "
                          f"[ENCRYPTED — server cannot read]"
                          + Style.RESET_ALL)

                    # Forward to recipient with sender info
                    delivered = self.send_to_client(recipient, {
                        "type":           "MESSAGE",
                        "sender":         username,
                        "sender_pubkey":  public_key,
                        "encrypted_data": msg["encrypted_data"],
                        "timestamp":      datetime.now().strftime(
                                              "%H:%M:%S")
                    })

                    # Notify sender of delivery status
                    self.send_to_client(username, {
                        "type":      "DELIVERY",
                        "recipient": recipient,
                        "status":    "delivered" if delivered
                                     else "offline"
                    })

                # Request another user's public key
                elif msg_type == "GET_PUBKEY":
                    target = msg.get("target")
                    with self.lock:
                        target_info = self.clients.get(target)

                    if target_info:
                        self.send_to_client(username, {
                            "type":       "PUBKEY",
                            "username":   target,
                            "public_key": target_info[1]
                        })
                    else:
                        self.send_to_client(username, {
                            "type":    "ERROR",
                            "message": f"{target} is not online"
                        })

        except Exception as e:
            pass
        finally:
            if username:
                with self.lock:
                    self.clients.pop(username, None)
                print(Fore.RED +
                      f"  ❌ [{datetime.now().strftime('%H:%M:%S')}] "
                      f"{username} disconnected"
                      + Style.RESET_ALL)
                self.broadcast_user_list()
            sock.close()

    def run(self):
        print_server_banner()
        server_sock = socket.socket(
            socket.AF_INET, socket.SOCK_STREAM)
        server_sock.setsockopt(
            socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server_sock.bind((HOST, PORT))
        server_sock.listen(10)

        print(f"[*] Server running on {HOST}:{PORT}")
        print(f"[*] Waiting for connections...")
        print(Fore.YELLOW +
              "[*] Server routes messages but CANNOT decrypt them"
              + Style.RESET_ALL)
        print("─" * 65)

        while True:
            try:
                sock, addr = server_sock.accept()
                threading.Thread(
                    target=self.handle_client,
                    args=(sock, addr),
                    daemon=True
                ).start()
            except KeyboardInterrupt:
                print(Fore.YELLOW +
                      f"\n[*] Server stopped. "
                      f"Total messages routed: {self.message_count}"
                      + Style.RESET_ALL)
                break

if __name__ == "__main__":
    EncryptedChatServer().run()
