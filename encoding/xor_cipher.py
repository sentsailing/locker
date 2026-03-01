"""
XOR Cipher (Why It's Insecure Alone)
====================================
Category: Encoding / Toy Cipher
Security Level: ZERO with short/repeated keys
Use Case: Educational — understanding why XOR alone is not encryption.
Trade-offs:
  + XOR is the fundamental building block of ALL modern ciphers
  + With a truly random, one-time key as long as the message: unbreakable (OTP)
  - With a short/repeated key: trivially broken via frequency analysis
  - Key reuse completely destroys security

Why this matters:
  - AES, ChaCha20, etc. all use XOR internally but add key scheduling,
    permutations, and diffusion to make the effective keystream unpredictable.
  - A raw XOR with a short key just repeats the key — the pattern is visible.
"""

import os


def generate_key(length: int = 32) -> bytes:
    """Generate a random key of the given length."""
    return os.urandom(length)


def xor_bytes(data: bytes, key: bytes) -> bytes:
    """XOR data with a repeating key."""
    key_len = len(key)
    return bytes(b ^ key[i % key_len] for i, b in enumerate(data))


def encrypt_file(input_path: str, output_path: str, key: bytes) -> dict:
    """XOR-encrypt a file with a repeating key."""
    with open(input_path, "rb") as f:
        plaintext = f.read()

    ciphertext = xor_bytes(plaintext, key)

    with open(output_path, "wb") as f:
        f.write(ciphertext)

    return {"key_length": len(key)}


def decrypt_file(input_path: str, output_path: str, key: bytes, metadata: dict = None) -> None:
    """XOR-decrypt a file (identical operation to encrypt)."""
    with open(input_path, "rb") as f:
        ciphertext = f.read()

    plaintext = xor_bytes(ciphertext, key)

    with open(output_path, "wb") as f:
        f.write(plaintext)


if __name__ == "__main__":
    import tempfile

    print("XOR cipher — educational demonstration")
    print("DO NOT use this for real encryption!\n")

    message = b"Hello from XOR cipher! This is insecure."

    # Short key (INSECURE — repeats)
    short_key = b"KEY"
    ct = xor_bytes(message, short_key)
    pt = xor_bytes(ct, short_key)
    print(f"Message:    {message}")
    print(f"Key:        {short_key} (repeating)")
    print(f"Ciphertext: {ct.hex()}")
    print(f"Decrypted:  {pt}")

    # One-time pad (SECURE — but impractical)
    otp_key = os.urandom(len(message))
    ct_otp = xor_bytes(message, otp_key)
    pt_otp = xor_bytes(ct_otp, otp_key)
    print(f"\nOTP key:    {otp_key.hex()[:40]}... ({len(otp_key)} bytes)")
    print(f"OTP cipher: {ct_otp.hex()[:40]}...")
    print(f"OTP decrypt: {pt_otp}")
