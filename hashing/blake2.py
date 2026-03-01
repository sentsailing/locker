"""
BLAKE2b File Digest
===================
Category: Cryptographic Hash
Security Level: Up to 512-bit digest
Use Case: Fast integrity checking, keyed hashing (MAC), tree hashing.
Trade-offs:
  + Faster than SHA-256 in software
  + Built-in keyed mode (replaces HMAC)
  + Built-in personalization and salt parameters
  + No length-extension vulnerability
  - Slightly less ubiquitous than SHA-256
"""

import hashlib


CHUNK_SIZE = 64 * 1024
DEFAULT_DIGEST_SIZE = 32  # 256 bits


def hash_file(input_path: str, digest_size: int = DEFAULT_DIGEST_SIZE, key: bytes = b"") -> str:
    """Compute BLAKE2b hex digest of a file."""
    h = hashlib.blake2b(digest_size=digest_size, key=key)
    with open(input_path, "rb") as f:
        while True:
            chunk = f.read(CHUNK_SIZE)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def hash_bytes(data: bytes, digest_size: int = DEFAULT_DIGEST_SIZE, key: bytes = b"") -> str:
    """Compute BLAKE2b hex digest of raw bytes."""
    return hashlib.blake2b(data, digest_size=digest_size, key=key).hexdigest()


def verify_file(input_path: str, expected_hex: str, digest_size: int = DEFAULT_DIGEST_SIZE, key: bytes = b"") -> bool:
    """Verify a file matches the expected BLAKE2b digest."""
    return hash_file(input_path, digest_size=digest_size, key=key) == expected_hex.lower()


if __name__ == "__main__":
    import tempfile, os

    with tempfile.NamedTemporaryFile(delete=False, suffix=".txt") as f:
        f.write(b"Hello from BLAKE2b!")
        src = f.name

    digest = hash_file(src)
    print(f"File:    {src}")
    print(f"BLAKE2b: {digest}")
    print(f"Verify:  {verify_file(src, digest)}")

    keyed = hash_file(src, key=b"secret-key-here!")
    print(f"Keyed:   {keyed}")

    os.unlink(src)
