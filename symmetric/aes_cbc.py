"""
AES-256 CBC Mode
================
Category: Symmetric
Security Level: 256-bit key / 128-bit block
Use Case: General-purpose file encryption; widely supported, well-understood.
Trade-offs:
  + Very fast in hardware (AES-NI)
  + Universal support
  - Requires separate HMAC for authentication (not AEAD)
  - Padding oracle attacks if authentication is missing
  - IV must never be reused with the same key
"""

import os

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives import padding


BLOCK_SIZE = 128  # AES block size in bits
KEY_SIZE = 32     # 256 bits


def generate_key() -> bytes:
    """Generate a random 256-bit AES key."""
    return os.urandom(KEY_SIZE)


def encrypt_file(input_path: str, output_path: str, key: bytes) -> dict:
    """
    Encrypt a file using AES-256-CBC.

    Returns metadata dict with 'iv' needed for decryption.
    """
    iv = os.urandom(16)
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv))
    encryptor = cipher.encryptor()

    padder = padding.PKCS7(BLOCK_SIZE).padder()

    with open(input_path, "rb") as fin, open(output_path, "wb") as fout:
        while True:
            chunk = fin.read(64 * 1024)
            if not chunk:
                break
            padded = padder.update(chunk)
            fout.write(encryptor.update(padded))

        padded = padder.finalize()
        fout.write(encryptor.update(padded))
        fout.write(encryptor.finalize())

    return {"iv": iv}


def decrypt_file(input_path: str, output_path: str, key: bytes, metadata: dict) -> None:
    """Decrypt a file using AES-256-CBC."""
    iv = metadata["iv"]
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv))
    decryptor = cipher.decryptor()

    unpadder = padding.PKCS7(BLOCK_SIZE).unpadder()

    with open(input_path, "rb") as fin, open(output_path, "wb") as fout:
        while True:
            chunk = fin.read(64 * 1024)
            if not chunk:
                break
            decrypted = decryptor.update(chunk)
            fout.write(unpadder.update(decrypted))

        decrypted = decryptor.finalize()
        fout.write(unpadder.update(decrypted))
        fout.write(unpadder.finalize())


if __name__ == "__main__":
    import tempfile

    key = generate_key()
    print(f"Key: {key.hex()}")

    with tempfile.NamedTemporaryFile(delete=False, suffix=".txt") as f:
        f.write(b"Hello from AES-256-CBC!")
        src = f.name

    enc = src + ".enc"
    dec = src + ".dec"

    meta = encrypt_file(src, enc, key)
    print(f"IV:  {meta['iv'].hex()}")
    print(f"Encrypted -> {enc}")

    decrypt_file(enc, dec, key, meta)
    with open(dec, "rb") as f:
        print(f"Decrypted: {f.read().decode()}")

    os.unlink(src)
    os.unlink(enc)
    os.unlink(dec)
