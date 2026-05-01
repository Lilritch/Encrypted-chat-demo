# utils.py
import json
from datetime import datetime
from colorama import Fore, Style, init
init(autoreset=True)

def format_timestamp():
    return datetime.now().strftime("%H:%M:%S")

def print_server_banner():
    print(Fore.CYAN + Style.BRIGHT + """
╔══════════════════════════════════════════════════════════════╗
║        🔐 ENCRYPTED CHAT SERVER v1.0                         ║
║        End-to-End Encrypted | RSA-2048 + AES-256             ║
║        Nobody can read your messages — not even this server  ║
╚══════════════════════════════════════════════════════════════╝
    """ + Style.RESET_ALL)

def print_client_banner(username):
    print(Fore.GREEN + Style.BRIGHT + f"""
╔══════════════════════════════════════════════════════════════╗
║        💬 ENCRYPTED CHAT CLIENT v1.0                         ║
║        Connected as: {username:<38}║
║        All messages encrypted with RSA-2048 + AES-256        ║
╚══════════════════════════════════════════════════════════════╝
    """ + Style.RESET_ALL)

def encode_message(data):
    """Convert dict to bytes for sending over socket."""
    return json.dumps(data).encode('utf-8')

def decode_message(data):
    """Convert received bytes back to dict."""
    return json.loads(data.decode('utf-8'))