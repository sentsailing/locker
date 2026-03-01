"""
Base64 Encoding (NOT Encryption!)
=================================
Category: Encoding (NOT cryptography)
Security Level: ZERO — this is reversible without any key
Use Case: Encoding binary data for text-safe transport (email, JSON, URLs).
Trade-offs:
  + Universal support
  + Simple, fast
  - Provides NO confidentiality whatsoever
  - ~33% size overhead

WARNING: Base64 is NOT encryption. Anyone can decode it. It is included here
as an educational contrast to show what encoding vs. encryption means.
"""

import base64


def encode_file(input_path: str, output_path: str) -> dict:
    """Base64-encode a file."""
    with open(input_path, "rb") as f:
        data = f.read()

    encoded = base64.b64encode(data)

    with open(output_path, "wb") as f:
        f.write(encoded)

    return {"original_size": len(data), "encoded_size": len(encoded)}


def decode_file(input_path: str, output_path: str) -> None:
    """Base64-decode a file."""
    with open(input_path, "rb") as f:
        encoded = f.read()

    decoded = base64.b64decode(encoded)

    with open(output_path, "wb") as f:
        f.write(decoded)


def encode_bytes(data: bytes) -> str:
    """Base64-encode bytes to a string."""
    return base64.b64encode(data).decode("ascii")


def decode_bytes(encoded: str) -> bytes:
    """Base64-decode a string to bytes."""
    return base64.b64decode(encoded)


if __name__ == "__main__":
    import tempfile, os

    print("Base64 is ENCODING, not ENCRYPTION!")
    print("Anyone can decode it without a key.\n")

    with tempfile.NamedTemporaryFile(delete=False, suffix=".txt") as f:
        f.write(b"Hello from Base64 encoding!")
        src = f.name

    enc = src + ".b64"
    dec = src + ".dec"

    meta = encode_file(src, enc)
    print(f"Original size:  {meta['original_size']} bytes")
    print(f"Encoded size:   {meta['encoded_size']} bytes (+{meta['encoded_size'] - meta['original_size']} overhead)")

    with open(enc, "rb") as f:
        print(f"Encoded:        {f.read().decode()}")

    decode_file(enc, dec)
    with open(dec, "rb") as f:
        print(f"Decoded:        {f.read().decode()}")

    os.unlink(src)
    os.unlink(enc)
    os.unlink(dec)
