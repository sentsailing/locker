import os

import pytest

from asymmetric.rsa_oaep import (
    generate_keypair,
    encrypt_file,
    decrypt_file,
    serialize_private_key,
    serialize_public_key,
)


@pytest.fixture
def keypair():
    return generate_keypair(2048)


@pytest.fixture
def sample_file(tmp_path):
    p = tmp_path / "plain.txt"
    p.write_bytes(b"The quick brown fox jumps over the lazy dog.")
    return str(p)


class TestRSAOAEP:
    def test_key_generation(self, keypair):
        priv, pub = keypair
        assert priv.key_size == 2048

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

    def test_multi_chunk_file(self, keypair, tmp_path):
        priv, pub = keypair
        # 500 bytes > 190-byte chunk size for 2048-bit key
        data = os.urandom(500)
        src = str(tmp_path / "multi.bin")
        with open(src, "wb") as f:
            f.write(data)
        enc = str(tmp_path / "multi.enc")
        dec = str(tmp_path / "multi.dec")
        meta = encrypt_file(src, enc, pub)
        assert meta["num_chunks"] > 1
        decrypt_file(enc, dec, priv, meta)
        with open(dec, "rb") as f:
            assert f.read() == data

    def test_serialize_keys(self, keypair):
        priv, pub = keypair
        priv_pem = serialize_private_key(priv)
        pub_pem = serialize_public_key(pub)
        assert b"BEGIN PRIVATE KEY" in priv_pem
        assert b"BEGIN PUBLIC KEY" in pub_pem

    def test_serialize_private_key_encrypted(self, keypair):
        priv, _ = keypair
        pem = serialize_private_key(priv, password=b"secret")
        assert b"ENCRYPTED" in pem
