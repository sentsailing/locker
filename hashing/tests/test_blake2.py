import os

import pytest

from hashing.blake2 import hash_file, hash_bytes, verify_file


class TestBLAKE2:
    def test_hash_bytes(self):
        digest = hash_bytes(b"hello")
        assert len(digest) == 64  # 32 bytes = 64 hex chars

    def test_empty_data(self):
        digest = hash_bytes(b"")
        assert len(digest) == 64

    def test_file_hash(self, tmp_path):
        p = tmp_path / "test.txt"
        p.write_bytes(b"hello")
        assert hash_file(str(p)) == hash_bytes(b"hello")

    def test_verify_file_pass(self, tmp_path):
        p = tmp_path / "test.txt"
        p.write_bytes(b"test data")
        digest = hash_file(str(p))
        assert verify_file(str(p), digest)

    def test_verify_file_fail(self, tmp_path):
        p = tmp_path / "test.txt"
        p.write_bytes(b"test data")
        assert not verify_file(str(p), "0" * 64)

    def test_keyed_hash(self):
        key = b"my-secret-key!!!"  # must be <= 64 bytes
        d1 = hash_bytes(b"data", key=key)
        d2 = hash_bytes(b"data", key=b"different-key!!!")
        assert d1 != d2

    def test_keyed_vs_unkeyed(self):
        data = b"same data"
        unkeyed = hash_bytes(data)
        keyed = hash_bytes(data, key=b"some-key-1234567")
        assert unkeyed != keyed

    def test_custom_digest_size(self):
        digest = hash_bytes(b"hello", digest_size=16)
        assert len(digest) == 32  # 16 bytes = 32 hex chars

    def test_deterministic(self):
        assert hash_bytes(b"x") == hash_bytes(b"x")

    def test_different_data_different_hash(self):
        assert hash_bytes(b"a") != hash_bytes(b"b")
