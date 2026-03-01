"""
RSA-OAEP Encryption
===================
Category: Asymmetric
Security Level: 2048-bit key ≈ 112-bit security; 4096-bit ≈ 128-bit
Use Case: Key exchange, encrypting small payloads (keys, tokens).
          For files, use hybrid encryption (RSA wraps a symmetric key).
Trade-offs:
  + Widely supported (TLS, SSH, PGP)
  + OAEP padding is CCA2-secure
  - Slow compared to symmetric ciphers
  - Can only encrypt data smaller than the key (e.g., ~446 bytes for RSA-4096)
  - Large key sizes (2048–4096 bits vs. 256 bits for ECC)
"""

from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes, serialization


DEFAULT_KEY_SIZE = 2048
# Max plaintext per RSA-OAEP encrypt: key_bytes - 2*hash_bytes - 2
# For 2048-bit key with SHA-256: 256 - 66 = 190 bytes
CHUNK_SIZE_MAP = {
    2048: 190,
    4096: 446,
}


def generate_keypair(key_size: int = DEFAULT_KEY_SIZE) -> tuple:
    """Generate an RSA keypair. Returns (private_key, public_key)."""
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=key_size,
    )
    return private_key, private_key.public_key()


def encrypt_file(input_path: str, output_path: str, public_key) -> dict:
    """
    Encrypt a file using RSA-OAEP.

    Splits plaintext into chunks that fit within RSA's size limit.
    Returns metadata dict with 'key_size'.
    """
    key_size = public_key.key_size
    chunk_size = CHUNK_SIZE_MAP.get(key_size, (key_size // 8) - 66)

    with open(input_path, "rb") as fin:
        plaintext = fin.read()

    encrypted_chunks = []
    for i in range(0, len(plaintext), chunk_size):
        chunk = plaintext[i:i + chunk_size]
        ct = public_key.encrypt(
            chunk,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None,
            ),
        )
        encrypted_chunks.append(ct)

    with open(output_path, "wb") as fout:
        for ct in encrypted_chunks:
            # Prefix each chunk with its 2-byte length
            fout.write(len(ct).to_bytes(2, "big"))
            fout.write(ct)

    return {"key_size": key_size, "num_chunks": len(encrypted_chunks)}


def decrypt_file(input_path: str, output_path: str, private_key, metadata: dict) -> None:
    """Decrypt a file using RSA-OAEP."""
    with open(input_path, "rb") as fin:
        data = fin.read()

    plaintext_parts = []
    offset = 0
    while offset < len(data):
        chunk_len = int.from_bytes(data[offset:offset + 2], "big")
        offset += 2
        ct_chunk = data[offset:offset + chunk_len]
        offset += chunk_len

        pt = private_key.decrypt(
            ct_chunk,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None,
            ),
        )
        plaintext_parts.append(pt)

    with open(output_path, "wb") as fout:
        fout.write(b"".join(plaintext_parts))


def serialize_private_key(private_key, password: bytes = None) -> bytes:
    """Serialize private key to PEM format."""
    enc = serialization.BestAvailableEncryption(password) if password else serialization.NoEncryption()
    return private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=enc,
    )


def serialize_public_key(public_key) -> bytes:
    """Serialize public key to PEM format."""
    return public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )


if __name__ == "__main__":
    import tempfile, os

    priv, pub = generate_keypair()
    print(f"Key size: {priv.key_size} bits")

    with tempfile.NamedTemporaryFile(delete=False, suffix=".txt") as f:
        f.write(b"Hello from RSA-OAEP!")
        src = f.name

    enc = src + ".enc"
    dec = src + ".dec"

    meta = encrypt_file(src, enc, pub)
    print(f"Chunks: {meta['num_chunks']}")
    print(f"Encrypted -> {enc}")

    decrypt_file(enc, dec, priv, meta)
    with open(dec, "rb") as f:
        print(f"Decrypted: {f.read().decode()}")

    os.unlink(src)
    os.unlink(enc)
    os.unlink(dec)
