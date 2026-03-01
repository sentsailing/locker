"""
Symmetric Cipher Throughput Benchmarks
======================================
Compares encryption/decryption speed across all symmetric ciphers.
Run with: pytest benchmarks/bench_symmetric.py --benchmark-only
"""

import os
import tempfile

import pytest

from symmetric.aes_cbc import (
    generate_key as aes_cbc_keygen,
    encrypt_file as aes_cbc_encrypt,
    decrypt_file as aes_cbc_decrypt,
)
from symmetric.aes_gcm import (
    generate_key as aes_gcm_keygen,
    encrypt_file as aes_gcm_encrypt,
    decrypt_file as aes_gcm_decrypt,
)
from symmetric.chacha20 import (
    generate_key as chacha_keygen,
    encrypt_file as chacha_encrypt,
    decrypt_file as chacha_decrypt,
)
from symmetric.des_3des import (
    generate_key as des3_keygen,
    encrypt_file as des3_encrypt,
    decrypt_file as des3_decrypt,
)


DATA_SIZE = 1024 * 1024  # 1 MB


@pytest.fixture(scope="module")
def test_data():
    """Create a 1MB test file."""
    data = os.urandom(DATA_SIZE)
    with tempfile.NamedTemporaryFile(delete=False, suffix=".bin") as f:
        f.write(data)
        src = f.name
    yield src
    os.unlink(src)


class TestSymmetricBenchmarks:
    def test_aes_cbc_encrypt(self, benchmark, test_data, tmp_path):
        key = aes_cbc_keygen()
        out = str(tmp_path / "aes_cbc.enc")
        benchmark(aes_cbc_encrypt, test_data, out, key)

    def test_aes_cbc_decrypt(self, benchmark, test_data, tmp_path):
        key = aes_cbc_keygen()
        enc = str(tmp_path / "aes_cbc.enc")
        dec = str(tmp_path / "aes_cbc.dec")
        meta = aes_cbc_encrypt(test_data, enc, key)
        benchmark(aes_cbc_decrypt, enc, dec, key, meta)

    def test_aes_gcm_encrypt(self, benchmark, test_data, tmp_path):
        key = aes_gcm_keygen()
        out = str(tmp_path / "aes_gcm.enc")
        benchmark(aes_gcm_encrypt, test_data, out, key)

    def test_aes_gcm_decrypt(self, benchmark, test_data, tmp_path):
        key = aes_gcm_keygen()
        enc = str(tmp_path / "aes_gcm.enc")
        dec = str(tmp_path / "aes_gcm.dec")
        meta = aes_gcm_encrypt(test_data, enc, key)
        benchmark(aes_gcm_decrypt, enc, dec, key, meta)

    def test_chacha20_encrypt(self, benchmark, test_data, tmp_path):
        key = chacha_keygen()
        out = str(tmp_path / "chacha.enc")
        benchmark(chacha_encrypt, test_data, out, key)

    def test_chacha20_decrypt(self, benchmark, test_data, tmp_path):
        key = chacha_keygen()
        enc = str(tmp_path / "chacha.enc")
        dec = str(tmp_path / "chacha.dec")
        meta = chacha_encrypt(test_data, enc, key)
        benchmark(chacha_decrypt, enc, dec, key, meta)

    def test_3des_encrypt(self, benchmark, test_data, tmp_path):
        key = des3_keygen()
        out = str(tmp_path / "3des.enc")
        benchmark(des3_encrypt, test_data, out, key)

    def test_3des_decrypt(self, benchmark, test_data, tmp_path):
        key = des3_keygen()
        enc = str(tmp_path / "3des.enc")
        dec = str(tmp_path / "3des.dec")
        meta = des3_encrypt(test_data, enc, key)
        benchmark(des3_decrypt, enc, dec, key, meta)
