import os

import pytest

from encoding.xor_cipher import generate_key, xor_bytes, encrypt_file, decrypt_file


class TestXORCipher:
    def test_xor_self_inverse(self):
        data = b"Hello, World!"
        key = b"secret"
        encrypted = xor_bytes(data, key)
        decrypted = xor_bytes(encrypted, key)
        assert decrypted == data

    def test_xor_changes_data(self):
        data = b"Hello"
        key = b"K"
        assert xor_bytes(data, key) != data

    def test_key_repeats(self):
        data = b"AAAA"
        key = b"K"
        result = xor_bytes(data, key)
        # All bytes should XOR to the same value since key repeats
        assert len(set(result)) == 1

    def test_one_time_pad(self):
        data = b"secret message"
        key = os.urandom(len(data))  # key as long as message
        ct = xor_bytes(data, key)
        pt = xor_bytes(ct, key)
        assert pt == data

    def test_file_round_trip(self, tmp_path):
        src = str(tmp_path / "plain.txt")
        enc = str(tmp_path / "xor.enc")
        dec = str(tmp_path / "xor.dec")
        with open(src, "wb") as f:
            f.write(b"test data for XOR")
        key = generate_key(16)
        encrypt_file(src, enc, key)
        decrypt_file(enc, dec, key)
        with open(src, "rb") as f:
            original = f.read()
        with open(dec, "rb") as f:
            recovered = f.read()
        assert original == recovered

    def test_empty_data(self):
        assert xor_bytes(b"", b"key") == b""

    def test_generate_key_length(self):
        key = generate_key(64)
        assert len(key) == 64

    def test_different_keys_different_output(self):
        data = b"same data"
        k1 = b"key1"
        k2 = b"key2"
        assert xor_bytes(data, k1) != xor_bytes(data, k2)
