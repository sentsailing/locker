import os

import pytest

from hybrid.rsa_aes import generate_keypair, encrypt_file, decrypt_file


@pytest.fixture
def keypair():
    return generate_keypair(2048)


@pytest.fixture
def sample_file(tmp_path):
    p = tmp_path / "plain.txt"
    p.write_bytes(b"The quick brown fox jumps over the lazy dog.")
    return str(p)


class TestRSAAES:
    def test_round_trip(self, sample_file, keypair, tmp_path):
        priv, pub = keypair
        enc = str(tmp_path / "out.enc")
        dec = str(tmp_path / "out.dec")
        meta = encrypt_file(sample_file, enc, pub)
        decrypt_file(enc, dec, priv, meta)
        with open(sample_file, "rb") as f:
            original = f.read()
        with open(dec, "rb") as f:
            recovered = f.read()
        assert original == recovered

    def test_wrong_key_fails(self, sample_file, keypair, tmp_path):
        _, pub = keypair
        wrong_priv, _ = generate_keypair(2048)
        enc = str(tmp_path / "out.enc")
        dec = str(tmp_path / "out.dec")
        meta = encrypt_file(sample_file, enc, pub)
        with pytest.raises(Exception):
            decrypt_file(enc, dec, wrong_priv, meta)

    def test_tampered_ciphertext(self, sample_file, keypair, tmp_path):
        priv, pub = keypair
        enc = str(tmp_path / "out.enc")
        dec = str(tmp_path / "out.dec")
        meta = encrypt_file(sample_file, enc, pub)
        with open(enc, "r+b") as f:
            data = bytearray(f.read())
            data[0] ^= 0xFF
            f.seek(0)
            f.write(data)
        with pytest.raises(Exception):
            decrypt_file(enc, dec, priv, meta)

    def test_empty_file(self, keypair, tmp_path):
        priv, pub = keypair
        src = str(tmp_path / "empty.txt")
        with open(src, "wb") as f:
            pass
        enc = str(tmp_path / "empty.enc")
        dec = str(tmp_path / "empty.dec")
        meta = encrypt_file(src, enc, pub)
        decrypt_file(enc, dec, priv, meta)
        assert os.path.getsize(dec) == 0

    def test_large_file(self, keypair, tmp_path):
        priv, pub = keypair
        data = os.urandom(1024 * 100)
        src = str(tmp_path / "large.bin")
        with open(src, "wb") as f:
            f.write(data)
        enc = str(tmp_path / "large.enc")
        dec = str(tmp_path / "large.dec")
        meta = encrypt_file(src, enc, pub)
        decrypt_file(enc, dec, priv, meta)
        with open(dec, "rb") as f:
            assert f.read() == data

    def test_wrapped_key_size(self, sample_file, keypair, tmp_path):
        _, pub = keypair
        enc = str(tmp_path / "out.enc")
        meta = encrypt_file(sample_file, enc, pub)
        # RSA-2048 wrapped key should be 256 bytes
        assert len(meta["wrapped_key"]) == 256
