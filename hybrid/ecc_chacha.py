"""
ECDH + ChaCha20-Poly1305 Hybrid Encryption
===========================================
Category: Hybrid
Security Level: SECP256R1 key agreement + ChaCha20-Poly1305 payload
Use Case: Modern hybrid encryption — compact keys, fast software cipher.
          Used in TLS 1.3 (ECDHE + ChaCha20), WireGuard, Signal Protocol.
Trade-offs:
  + Tiny keys (256-bit ECC vs. 2048-bit RSA)
  + ChaCha20 is fast without hardware AES support
  + Forward secrecy when ephemeral keys are used
  - Requires both parties to support ECC

Flow:
  1. Generate ephemeral EC keypair
  2. ECDH with recipient's public key → shared secret
  3. HKDF(shared secret) → ChaCha20 key
  4. ChaCha20-Poly1305 encrypt the file
  5. Output: ephemeral pub key + nonce + ciphertext
"""

import os

from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives import hashes, serialization


CURVE = ec.SECP256R1()
NONCE_SIZE = 12


def generate_keypair() -> tuple:
    """Generate an EC keypair. Returns (private_key, public_key)."""
    private_key = ec.generate_private_key(CURVE)
    return private_key, private_key.public_key()


def _derive_key(shared_secret: bytes) -> bytes:
    """Derive a 256-bit ChaCha20 key from ECDH shared secret."""
    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=b"ecdh-chacha20-poly1305",
    ).derive(shared_secret)


def encrypt_file(input_path: str, output_path: str, recipient_public_key) -> dict:
    """
    Encrypt a file using ECDH + ChaCha20-Poly1305.

    Returns metadata with 'ephemeral_public_key_pem' and 'nonce'.
    """
    ephemeral_private = ec.generate_private_key(CURVE)
    ephemeral_public = ephemeral_private.public_key()

    shared_secret = ephemeral_private.exchange(ec.ECDH(), recipient_public_key)
    chacha_key = _derive_key(shared_secret)

    nonce = os.urandom(NONCE_SIZE)
    chacha = ChaCha20Poly1305(chacha_key)

    with open(input_path, "rb") as f:
        plaintext = f.read()

    ciphertext = chacha.encrypt(nonce, plaintext, None)

    with open(output_path, "wb") as f:
        f.write(ciphertext)

    ephem_pem = ephemeral_public.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )

    return {"ephemeral_public_key_pem": ephem_pem, "nonce": nonce}


def decrypt_file(input_path: str, output_path: str, private_key, metadata: dict) -> None:
    """Decrypt a file using ECDH + ChaCha20-Poly1305."""
    ephemeral_public = serialization.load_pem_public_key(metadata["ephemeral_public_key_pem"])

    shared_secret = private_key.exchange(ec.ECDH(), ephemeral_public)
    chacha_key = _derive_key(shared_secret)

    nonce = metadata["nonce"]
    chacha = ChaCha20Poly1305(chacha_key)

    with open(input_path, "rb") as f:
        ciphertext = f.read()

    plaintext = chacha.decrypt(nonce, ciphertext, None)

    with open(output_path, "wb") as f:
        f.write(plaintext)


if __name__ == "__main__":
    import tempfile

    priv, pub = generate_keypair()
    print(f"Curve: {CURVE.name}")

    with tempfile.NamedTemporaryFile(delete=False, suffix=".txt") as f:
        f.write(b"Hello from ECDH + ChaCha20-Poly1305!")
        src = f.name

    enc = src + ".enc"
    dec = src + ".dec"

    meta = encrypt_file(src, enc, pub)
    print(f"Encrypted -> {enc}")

    decrypt_file(enc, dec, priv, meta)
    with open(dec, "rb") as f:
        print(f"Decrypted: {f.read().decode()}")

    os.unlink(src)
    os.unlink(enc)
    os.unlink(dec)
