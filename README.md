# EncryptedChat

EncryptedChat is a terminal-based end-to-end encrypted chat demo written in Python. A central server routes messages between users, but it cannot read the message contents because each message is encrypted on the sender's machine and decrypted only on the recipient's machine.

## Features

- End-to-end encrypted private messages
- RSA-2048 key pairs for each user
- AES-256-GCM for message encryption
- Digital signatures for sender verification
- Server-side routing log that proves the server cannot read plaintext messages
- Simple terminal clients for Alice, Bob, or any username

## How It Works

1. Each client has an RSA public/private key pair.
2. The client shares only its public key with the server.
3. The private key stays on the user's machine.
4. When Alice sends Bob a message, Alice encrypts it using Bob's public key.
5. The server forwards only encrypted data.
6. Bob decrypts the message locally using Bob's private key.

The server terminal shows messages like:

```text
Alice -> Bob [ENCRYPTED - server cannot read]
```

## Project Structure

```text
EncryptedChat/
├── client.py          # Terminal chat client
├── server.py          # Message routing server
├── crypto_utils.py    # RSA, AES-GCM, and signature helpers
├── utils.py           # Shared formatting and JSON helpers
├── keys/              # Local user keys, not committed
└── screenshots/       # Demo screenshots
```

## Setup

Create and activate a virtual environment:

```bash
python3 -m venv .venv
source .venv/bin/activate
```

Install dependencies:

```bash
pip install -r requirements.txt
```

## Run The Demo

Use three separate terminal windows.

### Terminal 1: Server

```bash
cd /Users/apple/Desktop/EncryptedChat
source .venv/bin/activate
python server.py
```

### Terminal 2: Bob

```bash
cd /Users/apple/Desktop/EncryptedChat
source .venv/bin/activate
python client.py Bob
```

### Terminal 3: Alice

```bash
cd /Users/apple/Desktop/EncryptedChat
source .venv/bin/activate
python client.py Alice
```

In Alice's terminal:

```text
/chat Bob
hello Bob
```

Bob should receive and decrypt the message. The server should only show that an encrypted message was routed.

## Client Commands

```text
/chat <username>   Start chatting with a user
/users             Show online users
/whoami            Show your username and key info
/quit              Exit the chat
```

## Security Note

This project is an educational demo. It shows the core idea of end-to-end encryption, but it is not production-ready secure messaging software. Do not use it for real secrets.

The local `keys/` folder is intentionally ignored by git:

```text
keys/
```

## Screenshots To Include

Good screenshots for the project:

1. Server running and waiting for connections.
2. Bob connected.
3. Alice connected and showing Bob online.
4. Alice sending an encrypted message to Bob.
5. Bob receiving and decrypting Alice's message.
6. Server showing `[ENCRYPTED - server cannot read]`.
