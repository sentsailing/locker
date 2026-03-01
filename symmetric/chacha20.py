"""
ChaCha20-Poly1305 (Authenticated Encryption)
=============================================
Category: Symmetric (AEAD)
Security Level: 256-bit key, 128-bit Poly1305 tag
Use Case: High-performance authenticated encryption, especially on platforms
          without AES hardware acceleration (mobile, embedded).
Trade-offs:
  + Authenticated (Poly1305 MAC)
  + Constant-time in software — no timing side-channels
  + Faster than AES on devices without AES-NI
  - Less hardware acceleration on x86 vs AES-GCM
  - Nonce reuse is catastrophic
"""

import os

from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305


KEY_SIZE = 32    # 256 bits
NONCE_SIZE = 12  # 96 bits


def generate_key() -> bytes:
    """Generate a random 256-bit ChaCha20 key."""
    return ChaCha20Poly1305.generate_key()


def encrypt_file(input_path: str, output_path: str, key: bytes) -> dict:
    """
    Encrypt a file using ChaCha20-Poly1305.

    Returns metadata dict with 'nonce'. The Poly1305 tag is appended
    to the ciphertext automatically.
    """
    nonce = os.urandom(NONCE_SIZE)
    chacha = ChaCha20Poly1305(key)

    with open(input_path, "rb") as f:
        plaintext = f.read()

    ciphertext = chacha.encrypt(nonce, plaintext, None)

    with open(output_path, "wb") as f:
        f.write(ciphertext)

    return {"nonce": nonce}


def decrypt_file(input_path: str, output_path: str, key: bytes, metadata: dict) -> None:
    """Decrypt a file using ChaCha20-Poly1305. Raises on tampered data."""
    nonce = metadata["nonce"]
    chacha = ChaCha20Poly1305(key)

    with open(input_path, "rb") as f:
        ciphertext = f.read()

    plaintext = chacha.decrypt(nonce, ciphertext, None)

    with open(output_path, "wb") as f:
        f.write(plaintext)


if __name__ == "__main__":
    import tempfile

    key = generate_key()
    print(f"Key: {key.hex()}")

    with tempfile.NamedTemporaryFile(delete=False, suffix=".txt") as f:
        f.write(b"Hello from ChaCha20-Poly1305!")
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
