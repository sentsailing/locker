import pytest

from hashing.bcrypt_hash import hash_password, verify_password


class TestBcrypt:
    def test_hash_password(self):
        hashed = hash_password("mypassword")
        assert hashed.startswith("$2b$")

    def test_verify_correct(self):
        hashed = hash_password("mypassword")
        assert verify_password(hashed, "mypassword")

    def test_verify_wrong(self):
        hashed = hash_password("mypassword")
        assert not verify_password(hashed, "wrongpassword")

    def test_different_hashes(self):
        h1 = hash_password("same")
        h2 = hash_password("same")
        assert h1 != h2  # different salts

    def test_custom_rounds(self):
        hashed = hash_password("mypassword", rounds=4)
        assert verify_password(hashed, "mypassword")

    def test_empty_password(self):
        hashed = hash_password("")
        assert verify_password(hashed, "")
        assert not verify_password(hashed, "notempty")
