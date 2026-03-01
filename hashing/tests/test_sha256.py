import os

import pytest

from hashing.sha256 import hash_file, hash_bytes, verify_file


class TestSHA256:
    def test_known_hash(self):
        # SHA-256("hello") is well-known
        assert hash_bytes(b"hello") == "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"

    def test_empty_hash(self):
        expected = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        assert hash_bytes(b"") == expected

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

    def test_deterministic(self, tmp_path):
        p = tmp_path / "test.txt"
        p.write_bytes(b"deterministic")
        assert hash_file(str(p)) == hash_file(str(p))

    def test_different_data_different_hash(self):
        assert hash_bytes(b"a") != hash_bytes(b"b")

    def test_large_file(self, tmp_path):
        p = tmp_path / "large.bin"
        data = os.urandom(1024 * 1024)
        p.write_bytes(data)
        digest = hash_file(str(p))
        assert len(digest) == 64
        assert verify_file(str(p), digest)
