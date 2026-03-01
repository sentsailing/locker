"""
Hash Function Speed Benchmarks
==============================
Compares throughput across hash functions.
Run with: pytest benchmarks/bench_hashing.py --benchmark-only
"""

import os
import tempfile

import pytest

from hashing.sha256 import hash_file as sha256_hash
from hashing.blake2 import hash_file as blake2_hash
from hashing.argon2_hash import hash_password as argon2_hash
from hashing.bcrypt_hash import hash_password as bcrypt_hash


DATA_SIZE = 1024 * 1024  # 1 MB


@pytest.fixture(scope="module")
def test_file():
    with tempfile.NamedTemporaryFile(delete=False, suffix=".bin") as f:
        f.write(os.urandom(DATA_SIZE))
        src = f.name
    yield src
    os.unlink(src)


class TestHashBenchmarks:
    def test_sha256(self, benchmark, test_file):
        benchmark(sha256_hash, test_file)

    def test_blake2b(self, benchmark, test_file):
        benchmark(blake2_hash, test_file)


class TestPasswordHashBenchmarks:
    def test_argon2id(self, benchmark):
        benchmark(argon2_hash, "benchmark-password")

    def test_bcrypt_cost_4(self, benchmark):
        benchmark(bcrypt_hash, "benchmark-password", 4)
