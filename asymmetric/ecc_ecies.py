"""
ECC-ECIES (Elliptic Curve Integrated Encryption Scheme)
=======================================================
Category: Asymmetric (hybrid internally)
Security Level: SECP256R1 ≈ 128-bit security
Use Case: Encrypt data to a recipient's public key without prior key exchange.
Trade-offs:
  + Much smaller keys than RSA (256-bit vs. 2048-bit for equivalent security)
  + Faster key generation than RSA
  + ECIES combines ECDH + symmetric encryption in one scheme
  - More complex implementation than RSA
  - Patent concerns historically (mostly resolved now)

ECIES flow:
  1. Generate ephemeral EC keypair
  2. ECDH with recipient's public key → shared secret
  3. KDF(shared secret) → symmetric key
  4. AES-GCM encrypt with that key
  5. Send: ephemeral public key + nonce + ciphertext
"""

import os

from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives import hashes, serialization


CURVE = ec.SECP256R1()
NONCE_SIZE = 12


def generate_keypair() -> tuple:
    """Generate an EC keypair on SECP256R1. Returns (private_key, public_key)."""
    private_key = ec.generate_private_key(CURVE)
    return private_key, private_key.public_key()


def _derive_symmetric_key(shared_secret: bytes) -> bytes:
    """Derive a 256-bit AES key from an ECDH shared secret via HKDF."""
    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=b"ecies-aes-256-gcm",
    ).derive(shared_secret)


def encrypt_file(input_path: str, output_path: str, recipient_public_key) -> dict:
    """
    Encrypt a file using ECIES.

    Returns metadata with 'ephemeral_public_key_pem' and 'nonce'.
    """
    # Generate ephemeral keypair
    ephemeral_private = ec.generate_private_key(CURVE)
    ephemeral_public = ephemeral_private.public_key()

    # ECDH → shared secret → symmetric key
    shared_secret = ephemeral_private.exchange(ec.ECDH(), recipient_public_key)
    aes_key = _derive_symmetric_key(shared_secret)

    # AES-GCM encrypt
    nonce = os.urandom(NONCE_SIZE)
    aesgcm = AESGCM(aes_key)

    with open(input_path, "rb") as f:
        plaintext = f.read()

    ciphertext = aesgcm.encrypt(nonce, plaintext, None)

    with open(output_path, "wb") as f:
        f.write(ciphertext)

    # Serialize ephemeral public key
    ephem_pem = ephemeral_public.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )

    return {"ephemeral_public_key_pem": ephem_pem, "nonce": nonce}


def decrypt_file(input_path: str, output_path: str, private_key, metadata: dict) -> None:
    """Decrypt a file using ECIES."""
    # Load ephemeral public key
    ephemeral_public = serialization.load_pem_public_key(metadata["ephemeral_public_key_pem"])

    # ECDH → shared secret → symmetric key
    shared_secret = private_key.exchange(ec.ECDH(), ephemeral_public)
    aes_key = _derive_symmetric_key(shared_secret)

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
    print(f"Curve: {CURVE.name}")

    with tempfile.NamedTemporaryFile(delete=False, suffix=".txt") as f:
        f.write(b"Hello from ECC-ECIES!")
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
