"""
DES / Triple-DES (Legacy — Cautionary Example)
===============================================
Category: Symmetric (legacy)
Security Level: DES = 56-bit (BROKEN), 3DES = 112-bit effective
Use Case: Legacy system interop only. DO NOT use for new designs.
Trade-offs:
  + Still found in payment systems and legacy hardware
  - DES is trivially brute-forced
  - 3DES is ~3x slower than AES for less security
  - 64-bit block size → birthday attacks after ~32 GB
  - NIST deprecated 3DES after 2023

WARNING: This module exists for educational purposes. Use AES-GCM or
ChaCha20-Poly1305 for any real-world application.
"""

import os

from Crypto.Cipher import DES3
from Crypto.Util.Padding import pad, unpad


BLOCK_SIZE = 8   # DES block size in bytes (64 bits)
KEY_SIZE = 24    # Triple-DES key: 192 bits (3 × 64, effective 112)


def generate_key() -> bytes:
    """Generate a random Triple-DES key (24 bytes, parity-adjusted)."""
    while True:
        key = DES3.adjust_key_parity(os.urandom(KEY_SIZE))
        try:
            DES3.new(key, DES3.MODE_CBC, iv=os.urandom(BLOCK_SIZE))
            return key
        except ValueError:
            continue


def encrypt_file(input_path: str, output_path: str, key: bytes) -> dict:
    """
    Encrypt a file using Triple-DES in CBC mode.

    Returns metadata dict with 'iv'.
    """
    iv = os.urandom(BLOCK_SIZE)
    cipher = DES3.new(key, DES3.MODE_CBC, iv=iv)

    with open(input_path, "rb") as fin:
        plaintext = fin.read()

    ciphertext = cipher.encrypt(pad(plaintext, BLOCK_SIZE))

    with open(output_path, "wb") as fout:
        fout.write(ciphertext)

    return {"iv": iv}


def decrypt_file(input_path: str, output_path: str, key: bytes, metadata: dict) -> None:
    """Decrypt a file using Triple-DES in CBC mode."""
    iv = metadata["iv"]
    cipher = DES3.new(key, DES3.MODE_CBC, iv=iv)

    with open(input_path, "rb") as fin:
        ciphertext = fin.read()

    plaintext = unpad(cipher.decrypt(ciphertext), BLOCK_SIZE)

    with open(output_path, "wb") as fout:
        fout.write(plaintext)


if __name__ == "__main__":
    import tempfile

    print("⚠  Triple-DES is DEPRECATED — this is for educational purposes only.")
    key = generate_key()
    print(f"Key: {key.hex()}")

    with tempfile.NamedTemporaryFile(delete=False, suffix=".txt") as f:
        f.write(b"Hello from Triple-DES (legacy)!")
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
