import os

import pytest

from asymmetric.ecc_ecies import generate_keypair, encrypt_file, decrypt_file


@pytest.fixture
def keypair():
    return generate_keypair()


@pytest.fixture
def sample_file(tmp_path):
    p = tmp_path / "plain.txt"
    p.write_bytes(b"The quick brown fox jumps over the lazy dog.")
    return str(p)


class TestECCECIES:
    def test_key_generation(self, keypair):
        priv, pub = keypair
        assert priv.curve.name == "secp256r1"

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
        wrong_priv, _ = generate_keypair()
        enc = str(tmp_path / "out.enc")
        dec = str(tmp_path / "out.dec")
        meta = encrypt_file(sample_file, enc, pub)
        with pytest.raises(Exception):
            decrypt_file(enc, dec, wrong_priv, meta)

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
        data = os.urandom(1024 * 100)  # 100 KB
        src = str(tmp_path / "large.bin")
        with open(src, "wb") as f:
            f.write(data)
        enc = str(tmp_path / "large.enc")
        dec = str(tmp_path / "large.dec")
        meta = encrypt_file(src, enc, pub)
        decrypt_file(enc, dec, priv, meta)
        with open(dec, "rb") as f:
            assert f.read() == data

    def test_different_ephemeral_keys(self, sample_file, keypair, tmp_path):
        _, pub = keypair
        enc1 = str(tmp_path / "out1.enc")
        enc2 = str(tmp_path / "out2.enc")
        meta1 = encrypt_file(sample_file, enc1, pub)
        meta2 = encrypt_file(sample_file, enc2, pub)
        assert meta1["ephemeral_public_key_pem"] != meta2["ephemeral_public_key_pem"]
