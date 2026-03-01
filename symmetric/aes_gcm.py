"""
AES-256 GCM Mode (Authenticated Encryption)
============================================
Category: Symmetric (AEAD)
Security Level: 256-bit key, 128-bit authentication tag
Use Case: Preferred modern symmetric encryption — provides both confidentiality
          and integrity in a single pass.
Trade-offs:
  + Authenticated encryption (detects tampering)
  + Single-pass encrypt + authenticate
  + Hardware-accelerated (AES-NI + CLMUL)
  - Nonce reuse is catastrophic (leaks auth key)
  - Max ~64 GB per single nonce (due to counter size)
"""

import os

from cryptography.hazmat.primitives.ciphers.aead import AESGCM


KEY_SIZE = 32   # 256 bits
NONCE_SIZE = 12  # 96 bits (recommended for GCM)


def generate_key() -> bytes:
    """Generate a random 256-bit AES key."""
    return AESGCM.generate_key(bit_length=256)


def encrypt_file(input_path: str, output_path: str, key: bytes) -> dict:
    """
    Encrypt a file using AES-256-GCM.

    Returns metadata dict with 'nonce'. The authentication tag is
    appended to the ciphertext by the cryptography library.
    """
    nonce = os.urandom(NONCE_SIZE)
    aesgcm = AESGCM(key)

    with open(input_path, "rb") as f:
        plaintext = f.read()

    ciphertext = aesgcm.encrypt(nonce, plaintext, None)

    with open(output_path, "wb") as f:
        f.write(ciphertext)

    return {"nonce": nonce}


def decrypt_file(input_path: str, output_path: str, key: bytes, metadata: dict) -> None:
    """Decrypt a file using AES-256-GCM. Raises on tampered data."""
    nonce = metadata["nonce"]
    aesgcm = AESGCM(key)

    with open(input_path, "rb") as f:
        ciphertext = f.read()

    plaintext = aesgcm.decrypt(nonce, ciphertext, None)

    with open(output_path, "wb") as f:
        f.write(plaintext)


if __name__ == "__main__":
    import tempfile

    key = generate_key()
    print(f"Key: {key.hex()}")

    with tempfile.NamedTemporaryFile(delete=False, suffix=".txt") as f:
        f.write(b"Hello from AES-256-GCM!")
        src = f.name

    enc = src + ".enc"
    dec = src + ".dec"

    meta = encrypt_file(src, enc, key)
    print(f"Nonce: {meta['nonce'].hex()}")
    print(f"Encrypted -> {enc}")

    decrypt_file(enc, dec, key, meta)
    with open(dec, "rb") as f:
        print(f"Decrypted: {f.read().decode()}")

    os.unlink(src)
    os.unlink(enc)
    os.unlink(dec)
