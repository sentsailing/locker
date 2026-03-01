"""
Asymmetric / Hybrid Cipher Benchmarks
======================================
Compares key generation, encryption, and decryption timing.
Run with: pytest benchmarks/bench_asymmetric.py --benchmark-only
"""

import os
import tempfile

import pytest

from asymmetric.rsa_oaep import (
    generate_keypair as rsa_keygen,
    encrypt_file as rsa_encrypt,
    decrypt_file as rsa_decrypt,
)
from asymmetric.ecc_ecies import (
    generate_keypair as ecc_keygen,
    encrypt_file as ecc_encrypt,
    decrypt_file as ecc_decrypt,
)
from hybrid.rsa_aes import (
    generate_keypair as rsa_aes_keygen,
    encrypt_file as rsa_aes_encrypt,
    decrypt_file as rsa_aes_decrypt,
)
from hybrid.ecc_chacha import (
    generate_keypair as ecc_chacha_keygen,
    encrypt_file as ecc_chacha_encrypt,
    decrypt_file as ecc_chacha_decrypt,
)


SMALL_DATA = 128  # 128 bytes (fits in one RSA block)
MEDIUM_DATA = 1024 * 100  # 100 KB


@pytest.fixture(scope="module")
def small_file():
    with tempfile.NamedTemporaryFile(delete=False, suffix=".bin") as f:
        f.write(os.urandom(SMALL_DATA))
        src = f.name
    yield src
    os.unlink(src)


@pytest.fixture(scope="module")
def medium_file():
    with tempfile.NamedTemporaryFile(delete=False, suffix=".bin") as f:
        f.write(os.urandom(MEDIUM_DATA))
        src = f.name
    yield src
    os.unlink(src)


class TestKeyGenBenchmarks:
    def test_rsa_2048_keygen(self, benchmark):
        benchmark(rsa_keygen, 2048)

    def test_ecc_keygen(self, benchmark):
        benchmark(ecc_keygen)


class TestAsymmetricBenchmarks:
    def test_rsa_oaep_encrypt_small(self, benchmark, small_file, tmp_path):
        _, pub = rsa_keygen(2048)
        out = str(tmp_path / "rsa.enc")
        benchmark(rsa_encrypt, small_file, out, pub)

    def test_rsa_oaep_decrypt_small(self, benchmark, small_file, tmp_path):
        priv, pub = rsa_keygen(2048)
        enc = str(tmp_path / "rsa.enc")
        dec = str(tmp_path / "rsa.dec")
        meta = rsa_encrypt(small_file, enc, pub)
        benchmark(rsa_decrypt, enc, dec, priv, meta)

    def test_ecc_ecies_encrypt_small(self, benchmark, small_file, tmp_path):
        _, pub = ecc_keygen()
        out = str(tmp_path / "ecc.enc")
        benchmark(ecc_encrypt, small_file, out, pub)

    def test_ecc_ecies_decrypt_small(self, benchmark, small_file, tmp_path):
        priv, pub = ecc_keygen()
        enc = str(tmp_path / "ecc.enc")
        dec = str(tmp_path / "ecc.dec")
        meta = ecc_encrypt(small_file, enc, pub)
        benchmark(ecc_decrypt, enc, dec, priv, meta)


class TestHybridBenchmarks:
    def test_rsa_aes_encrypt(self, benchmark, medium_file, tmp_path):
        _, pub = rsa_aes_keygen(2048)
        out = str(tmp_path / "rsa_aes.enc")
        benchmark(rsa_aes_encrypt, medium_file, out, pub)

    def test_rsa_aes_decrypt(self, benchmark, medium_file, tmp_path):
        priv, pub = rsa_aes_keygen(2048)
        enc = str(tmp_path / "rsa_aes.enc")
        dec = str(tmp_path / "rsa_aes.dec")
        meta = rsa_aes_encrypt(medium_file, enc, pub)
        benchmark(rsa_aes_decrypt, enc, dec, priv, meta)

    def test_ecc_chacha_encrypt(self, benchmark, medium_file, tmp_path):
        _, pub = ecc_chacha_keygen()
        out = str(tmp_path / "ecc_chacha.enc")
        benchmark(ecc_chacha_encrypt, medium_file, out, pub)

    def test_ecc_chacha_decrypt(self, benchmark, medium_file, tmp_path):
        priv, pub = ecc_chacha_keygen()
        enc = str(tmp_path / "ecc_chacha.enc")
        dec = str(tmp_path / "ecc_chacha.dec")
        meta = ecc_chacha_encrypt(medium_file, enc, pub)
        benchmark(ecc_chacha_decrypt, enc, dec, priv, meta)
