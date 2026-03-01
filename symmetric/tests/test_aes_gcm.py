import os
import tempfile

import pytest

from symmetric.aes_gcm import generate_key, encrypt_file, decrypt_file


@pytest.fixture
def sample_file(tmp_path):
    p = tmp_path / "plain.txt"
    p.write_bytes(b"The quick brown fox jumps over the lazy dog.")
    return str(p)


@pytest.fixture
def key():
    return generate_key()


class TestAESGCM:
    def test_key_length(self, key):
        assert len(key) == 32

    def test_encrypt_creates_file(self, sample_file, key, tmp_path):
        enc = str(tmp_path / "out.enc")
        encrypt_file(sample_file, enc, key)
        assert os.path.exists(enc)
        assert os.path.getsize(enc) > 0

    def test_round_trip(self, sample_file, key, tmp_path):
        enc = str(tmp_path / "out.enc")
        dec = str(tmp_path / "out.dec")
        meta = encrypt_file(sample_file, enc, key)
        decrypt_file(enc, dec, key, meta)
        with open(sample_file, "rb") as f:
            original = f.read()
        with open(dec, "rb") as f:
            recovered = f.read()
        assert original == recovered

    def test_wrong_key_fails(self, sample_file, key, tmp_path):
        enc = str(tmp_path / "out.enc")
        dec = str(tmp_path / "out.dec")
        meta = encrypt_file(sample_file, enc, key)
        wrong_key = generate_key()
        with pytest.raises(Exception):
            decrypt_file(enc, dec, wrong_key, meta)

    def test_tampered_ciphertext_detected(self, sample_file, key, tmp_path):
        enc = str(tmp_path / "out.enc")
        dec = str(tmp_path / "out.dec")
        meta = encrypt_file(sample_file, enc, key)
        # Flip a byte in the ciphertext
        with open(enc, "r+b") as f:
            data = bytearray(f.read())
            data[0] ^= 0xFF
            f.seek(0)
            f.write(data)
        with pytest.raises(Exception):
            decrypt_file(enc, dec, key, meta)

    def test_empty_file(self, key, tmp_path):
        src = str(tmp_path / "empty.txt")
        with open(src, "wb") as f:
            pass
        enc = str(tmp_path / "empty.enc")
        dec = str(tmp_path / "empty.dec")
        meta = encrypt_file(src, enc, key)
        decrypt_file(enc, dec, key, meta)
        assert os.path.getsize(dec) == 0

    def test_large_file(self, key, tmp_path):
        src = str(tmp_path / "large.bin")
        data = os.urandom(1024 * 1024)
        with open(src, "wb") as f:
            f.write(data)
        enc = str(tmp_path / "large.enc")
        dec = str(tmp_path / "large.dec")
        meta = encrypt_file(src, enc, key)
        decrypt_file(enc, dec, key, meta)
        with open(dec, "rb") as f:
            assert f.read() == data

    def test_different_nonces(self, sample_file, key, tmp_path):
        enc1 = str(tmp_path / "out1.enc")
        enc2 = str(tmp_path / "out2.enc")
        meta1 = encrypt_file(sample_file, enc1, key)
        meta2 = encrypt_file(sample_file, enc2, key)
        assert meta1["nonce"] != meta2["nonce"]
