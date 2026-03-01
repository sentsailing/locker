import os

import pytest

from encoding.base64_demo import encode_file, decode_file, encode_bytes, decode_bytes


class TestBase64:
    def test_encode_decode_bytes(self):
        data = b"Hello, World!"
        encoded = encode_bytes(data)
        assert decode_bytes(encoded) == data

    def test_known_encoding(self):
        assert encode_bytes(b"hello") == "aGVsbG8="

    def test_empty_data(self):
        assert encode_bytes(b"") == ""
        assert decode_bytes("") == b""

    def test_file_round_trip(self, tmp_path):
        src = str(tmp_path / "plain.txt")
        enc = str(tmp_path / "encoded.b64")
        dec = str(tmp_path / "decoded.txt")
        with open(src, "wb") as f:
            f.write(b"file content here")
        encode_file(src, enc)
        decode_file(enc, dec)
        with open(src, "rb") as f:
            original = f.read()
        with open(dec, "rb") as f:
            recovered = f.read()
        assert original == recovered

    def test_size_overhead(self, tmp_path):
        src = str(tmp_path / "data.bin")
        enc = str(tmp_path / "data.b64")
        data = os.urandom(300)
        with open(src, "wb") as f:
            f.write(data)
        meta = encode_file(src, enc)
        assert meta["encoded_size"] > meta["original_size"]

    def test_binary_data(self):
        data = bytes(range(256))
        encoded = encode_bytes(data)
        assert decode_bytes(encoded) == data

    def test_not_encryption(self):
        """Base64 is trivially reversible — no key needed."""
        secret = b"super secret password"
        encoded = encode_bytes(secret)
        # Anyone can decode this
        assert decode_bytes(encoded) == secret
