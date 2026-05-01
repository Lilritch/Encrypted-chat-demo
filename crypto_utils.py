

import os
import json
import base64
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

# ── RSA KEY GENERATION ────────────────────────────────────────

def generate_rsa_keypair():
    """
    Generate a 2048-bit RSA key pair.

    RSA works on mathematics with huge prime numbers.
    2048-bit means the key space is 2^2048 — impossible to brute force.
    Breaking a 2048-bit RSA key would take longer than
    the age of the universe with current computers.

    Returns: (private_key, public_key)
    """
    private_key = rsa.generate_private_key(
        public_exponent=65537,  # Standard RSA exponent
        key_size=2048           # 2048-bit security
    )
    public_key = private_key.public_key()
    return private_key, public_key

def save_keypair(private_key, public_key, username, keys_dir="keys"):
    """Save RSA key pair to disk."""
    os.makedirs(keys_dir, exist_ok=True)

    # Save private key (keep this SECRET — never share it)
    private_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption()
    )
    with open(f"{keys_dir}/{username}_private.pem", 'wb') as f:
        f.write(private_pem)

    # Save public key (share this freely — it's public)
    public_pem = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )
    with open(f"{keys_dir}/{username}_public.pem", 'wb') as f:
        f.write(public_pem)

    return private_pem, public_pem

def load_private_key(username, keys_dir="keys"):
    """Load private key from file."""
    filepath = f"{keys_dir}/{username}_private.pem"
    if not os.path.exists(filepath):
        return None
    with open(filepath, 'rb') as f:
        return serialization.load_pem_private_key(f.read(), password=None)

def public_key_to_pem(public_key):
    """Convert public key object to PEM bytes for sending."""
    return public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )

def pem_to_public_key(pem_bytes):
    """Convert PEM bytes back to public key object."""
    if isinstance(pem_bytes, str):
        pem_bytes = pem_bytes.encode()
    return serialization.load_pem_public_key(pem_bytes)

# ── AES-GCM ENCRYPTION ────────────────────────────────────────

def aes_encrypt(plaintext, aes_key):
    """
    Encrypt message with AES-256-GCM.

    AES-GCM provides two things:
    1. Confidentiality — nobody can read the message
    2. Integrity — any tampering is detected

    The 'nonce' is a random number used once per message.
    Same key + different nonce = completely different ciphertext.
    This prevents pattern analysis attacks.
    """
    aesgcm    = AESGCM(aes_key)
    nonce     = os.urandom(12)  # 96-bit random nonce
    ciphertext = aesgcm.encrypt(
        nonce,
        plaintext.encode('utf-8'),
        None  # Additional authenticated data (not used here)
    )
    return nonce, ciphertext

def aes_decrypt(nonce, ciphertext, aes_key):
    """Decrypt AES-GCM encrypted message."""
    aesgcm = AESGCM(aes_key)
    plaintext = aesgcm.decrypt(nonce, ciphertext, None)
    return plaintext.decode('utf-8')

# ── RSA ENCRYPTION ────────────────────────────────────────────

def rsa_encrypt(data, public_key):
    """
    Encrypt data with RSA public key.

    OAEP padding adds randomness so the same plaintext
    encrypts to different ciphertext each time.
    This prevents chosen-plaintext attacks.

    Only the corresponding private key can decrypt this.
    """
    return public_key.encrypt(
        data,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )

def rsa_decrypt(ciphertext, private_key):
    """Decrypt RSA encrypted data with private key."""
    return private_key.decrypt(
        ciphertext,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )

# ── DIGITAL SIGNATURES ────────────────────────────────────────

def sign_message(message, private_key):
    """
    Create a digital signature for a message.

    Digital signatures prove:
    1. The message came from the claimed sender (authentication)
    2. The message wasn't modified in transit (integrity)

    Works by hashing the message and encrypting the hash
    with the sender's PRIVATE key. Anyone with the PUBLIC
    key can verify it.
    """
    signature = private_key.sign(
        message.encode('utf-8'),
        padding.PSS(
            mgf=padding.MGF1(hashes.SHA256()),
            salt_length=padding.PSS.MAX_LENGTH
        ),
        hashes.SHA256()
    )
    return signature

def verify_signature(message, signature, public_key):
    """Verify a digital signature. Returns True if valid."""
    try:
        public_key.verify(
            signature,
            message.encode('utf-8'),
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH
            ),
            hashes.SHA256()
        )
        return True
    except Exception:
        return False

# ── HYBRID ENCRYPTION (MAIN FUNCTION) ─────────────────────────

def encrypt_message(message, recipient_public_key, sender_private_key):
    """
    Full hybrid encryption pipeline:
    1. Generate random AES-256 session key
    2. Encrypt message with AES-GCM (fast)
    3. Encrypt AES key with recipient's RSA public key (secure)
    4. Sign the message with sender's private key
    5. Package everything together

    This is exactly how Signal and WhatsApp work.
    """
    # Step 1: Random 256-bit AES session key
    aes_key = os.urandom(32)

    # Step 2: Encrypt message with AES
    nonce, ciphertext = aes_encrypt(message, aes_key)

    # Step 3: Encrypt AES key with recipient's RSA public key
    encrypted_aes_key = rsa_encrypt(aes_key, recipient_public_key)

    # Step 4: Sign the original message
    signature = sign_message(message, sender_private_key)

    # Step 5: Package as base64 for JSON transport
    return {
        "encrypted_aes_key": base64.b64encode(
                                 encrypted_aes_key).decode(),
        "nonce":             base64.b64encode(nonce).decode(),
        "ciphertext":        base64.b64encode(ciphertext).decode(),
        "signature":         base64.b64encode(signature).decode()
    }

def decrypt_message(encrypted_data, recipient_private_key,
                    sender_public_key):
    """
    Full hybrid decryption pipeline:
    1. Decrypt AES key with recipient's RSA private key
    2. Decrypt message with AES key
    3. Verify sender's digital signature
    """
    # Step 1: Decode from base64
    encrypted_aes_key = base64.b64decode(
        encrypted_data["encrypted_aes_key"])
    nonce      = base64.b64decode(encrypted_data["nonce"])
    ciphertext = base64.b64decode(encrypted_data["ciphertext"])
    signature  = base64.b64decode(encrypted_data["signature"])

    # Step 2: Decrypt AES key with our private key
    aes_key = rsa_decrypt(encrypted_aes_key, recipient_private_key)

    # Step 3: Decrypt message with AES key
    message = aes_decrypt(nonce, ciphertext, aes_key)

    # Step 4: Verify signature
    is_valid = verify_signature(message, signature, sender_public_key)

    return message, is_valid