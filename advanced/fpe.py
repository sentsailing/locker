"""
Format-Preserving Encryption (Feistel-based)
=============================================
Category: Advanced / Format-Preserving
Security Level: Based on AES/HMAC round function strength
Use Case: Encrypting data while preserving its format — e.g., encrypting a
          credit card number to produce another valid-looking card number,
          encrypting SSNs, phone numbers, etc.
Trade-offs:
  + Output has same format/length as input (no ciphertext expansion)
  + Works with any radix (digits, letters, etc.)
  + Useful for database column encryption without schema changes
  - Smaller domain = weaker security (e.g., 4-digit PIN has only 10000 values)
  - Slower than standard AES modes
  - Complex implementation (Feistel network on small domains)

This implements a balanced Feistel network using HMAC-SHA256 as the round
function. Conceptually similar to NIST FF1/FF3 but simplified for clarity.
"""

import os
import hmac
import hashlib


NUM_ROUNDS = 10  # More rounds = more security


def _feistel_round(block: int, key: bytes, round_num: int, modulus: int) -> int:
    """One round of the Feistel network using HMAC-SHA256."""
    data = round_num.to_bytes(4, "big") + block.to_bytes(32, "big")
    h = hmac.new(key, data, hashlib.sha256).digest()
    return int.from_bytes(h, "big") % modulus


def generate_key() -> bytes:
    """Generate a random 256-bit key."""
    return os.urandom(32)


def encrypt_digits(plaintext: str, key: bytes, tweak: bytes = b"") -> str:
    """
    Format-preserving encryption of a digit string.

    Args:
        plaintext: String of decimal digits (e.g., "4111111111111111").
        key: 32-byte encryption key.
        tweak: Optional additional input (like an IV).

    Returns:
        Encrypted digit string of the same length.
    """
    if not plaintext.isdigit():
        raise ValueError("Plaintext must contain only digits")
    n = len(plaintext)
    if n < 2:
        raise ValueError("Plaintext must be at least 2 digits")

    # Split into left and right halves
    half = n // 2
    left_len = half
    right_len = n - half

    left = int(plaintext[:left_len])
    right = int(plaintext[left_len:])

    left_mod = 10 ** left_len
    right_mod = 10 ** right_len

    # Derive round key incorporating tweak
    round_key = hmac.new(key, tweak, hashlib.sha256).digest()

    # Feistel rounds
    for i in range(NUM_ROUNDS):
        if i % 2 == 0:
            f = _feistel_round(right, round_key, i, left_mod)
            left = (left + f) % left_mod
        else:
            f = _feistel_round(left, round_key, i, right_mod)
            right = (right + f) % right_mod

    # Format back to string with original lengths
    return str(left).zfill(left_len) + str(right).zfill(right_len)


def decrypt_digits(ciphertext: str, key: bytes, tweak: bytes = b"") -> str:
    """
    Format-preserving decryption of a digit string.

    Reverses the Feistel network.
    """
    if not ciphertext.isdigit():
        raise ValueError("Ciphertext must contain only digits")
    n = len(ciphertext)
    if n < 2:
        raise ValueError("Ciphertext must be at least 2 digits")

    half = n // 2
    left_len = half
    right_len = n - half

    left = int(ciphertext[:left_len])
    right = int(ciphertext[left_len:])

    left_mod = 10 ** left_len
    right_mod = 10 ** right_len

    round_key = hmac.new(key, tweak, hashlib.sha256).digest()

    # Reverse Feistel rounds
    for i in range(NUM_ROUNDS - 1, -1, -1):
        if i % 2 == 0:
            f = _feistel_round(right, round_key, i, left_mod)
            left = (left - f) % left_mod
        else:
            f = _feistel_round(left, round_key, i, right_mod)
            right = (right - f) % right_mod

    return str(left).zfill(left_len) + str(right).zfill(right_len)


if __name__ == "__main__":
    print("Format-Preserving Encryption Demo\n")

    key = generate_key()

    # Encrypt a "credit card number"
    cc = "4111111111111111"
    encrypted = encrypt_digits(cc, key)
    decrypted = decrypt_digits(encrypted, key)

    print(f"Original:  {cc}")
    print(f"Encrypted: {encrypted}")
    print(f"Decrypted: {decrypted}")
    print(f"Same length: {len(cc) == len(encrypted)}")
    print(f"All digits:  {encrypted.isdigit()}")
    print(f"Round-trip:  {cc == decrypted}")

    # With tweak
    print("\nWith tweak (like a row ID):")
    tweak = b"row-42"
    enc1 = encrypt_digits(cc, key, tweak=tweak)
    enc2 = encrypt_digits(cc, key, tweak=b"row-43")
    print(f"  Same CC, tweak 'row-42': {enc1}")
    print(f"  Same CC, tweak 'row-43': {enc2}")
    print(f"  Different ciphertexts:   {enc1 != enc2}")
