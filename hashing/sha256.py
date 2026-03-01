"""
SHA-256 File Digest
===================
Category: Cryptographic Hash
Security Level: 256-bit digest, 128-bit collision resistance
Use Case: File integrity verification, digital signatures, blockchain.
Trade-offs:
  + Ubiquitous, well-analyzed (20+ years)
  + Hardware acceleration (SHA-NI on modern CPUs)
  - NOT suitable for password hashing (too fast → brute-forceable)
  - Vulnerable to length-extension attacks (use HMAC or SHA-3 instead)
"""

import hashlib


CHUNK_SIZE = 64 * 1024


def hash_file(input_path: str) -> str:
    """Compute SHA-256 hex digest of a file."""
    h = hashlib.sha256()
    with open(input_path, "rb") as f:
        while True:
            chunk = f.read(CHUNK_SIZE)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def hash_bytes(data: bytes) -> str:
    """Compute SHA-256 hex digest of raw bytes."""
    return hashlib.sha256(data).hexdigest()


def verify_file(input_path: str, expected_hex: str) -> bool:
    """Verify a file matches the expected SHA-256 digest."""
    return hash_file(input_path) == expected_hex.lower()


if __name__ == "__main__":
    import tempfile, os

    with tempfile.NamedTemporaryFile(delete=False, suffix=".txt") as f:
        f.write(b"Hello from SHA-256!")
        src = f.name

    digest = hash_file(src)
    print(f"File:   {src}")
    print(f"SHA-256: {digest}")
    print(f"Verify:  {verify_file(src, digest)}")
    os.unlink(src)
