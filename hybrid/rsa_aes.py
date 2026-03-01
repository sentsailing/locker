"""
RSA + AES Hybrid Encryption (TLS-style)
========================================
Category: Hybrid
Security Level: RSA-2048 key wrapping + AES-256-GCM payload
Use Case: Encrypting files to a recipient's RSA public key — the standard
          pattern used in TLS 1.2 (RSA key exchange), PGP, and S/MIME.
Trade-offs:
  + Best of both worlds: asymmetric convenience + symmetric speed
  + AES-GCM provides authenticated encryption
  - RSA key wrapping is slower than ECDH-based alternatives
  - Larger key material than ECC-based hybrid schemes

Flow:
  1. Generate random AES-256 key
  2. RSA-OAEP encrypt the AES key with recipient's public key
  3. AES-GCM encrypt the file with the AES key
  4. Output: wrapped_key + nonce + ciphertext
"""

import os

from cryptography.hazmat.primitives.asymmetric import rsa, padding as asym_padding
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives import hashes


AES_KEY_SIZE = 32
NONCE_SIZE = 12


def generate_keypair(key_size: int = 2048) -> tuple:
    """Generate an RSA keypair. Returns (private_key, public_key)."""
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=key_size,
    )
    return private_key, private_key.public_key()


def encrypt_file(input_path: str, output_path: str, public_key) -> dict:
    """
    Encrypt a file using RSA+AES hybrid encryption.

    Returns metadata with 'wrapped_key' and 'nonce'.
    """
    # Generate random AES key
    aes_key = AESGCM.generate_key(bit_length=256)

    # RSA-OAEP wrap the AES key
    wrapped_key = public_key.encrypt(
        aes_key,
        asym_padding.OAEP(
            mgf=asym_padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )

    # AES-GCM encrypt the file
    nonce = os.urandom(NONCE_SIZE)
    aesgcm = AESGCM(aes_key)

    with open(input_path, "rb") as f:
        plaintext = f.read()

    ciphertext = aesgcm.encrypt(nonce, plaintext, None)

    with open(output_path, "wb") as f:
        f.write(ciphertext)

    return {"wrapped_key": wrapped_key, "nonce": nonce}


def decrypt_file(input_path: str, output_path: str, private_key, metadata: dict) -> None:
    """Decrypt a file using RSA+AES hybrid encryption."""
    # Unwrap the AES key
    aes_key = private_key.decrypt(
        metadata["wrapped_key"],
        asym_padding.OAEP(
            mgf=asym_padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )

    # AES-GCM decrypt
    nonce = metadata["nonce"]
    aesgcm = AESGCM(aes_key)

    with open(input_path, "rb") as f:
        ciphertext = f.read()

    plaintext = aesgcm.decrypt(nonce, ciphertext, None)

    with open(output_path, "wb") as f:
        f.write(plaintext)


if __name__ == "__main__":
    import tempfile

    priv, pub = generate_keypair()
    print(f"RSA key size: {priv.key_size} bits")

    with tempfile.NamedTemporaryFile(delete=False, suffix=".txt") as f:
        f.write(b"Hello from RSA+AES hybrid encryption!")
        src = f.name

    enc = src + ".enc"
    dec = src + ".dec"

    meta = encrypt_file(src, enc, pub)
    print(f"Wrapped key size: {len(meta['wrapped_key'])} bytes")
    print(f"Encrypted -> {enc}")

    decrypt_file(enc, dec, priv, meta)
    with open(dec, "rb") as f:
        print(f"Decrypted: {f.read().decode()}")

    os.unlink(src)
    os.unlink(enc)
    os.unlink(dec)
