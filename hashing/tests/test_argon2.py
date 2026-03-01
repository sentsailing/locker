import pytest

from hashing.argon2_hash import hash_password, verify_password, derive_key


class TestArgon2:
    def test_hash_password(self):
        hashed = hash_password("mypassword")
        assert hashed.startswith("$argon2id$")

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

    def test_derive_key_length(self):
        key, salt = derive_key("password")
        assert len(key) == 32

    def test_derive_key_reproducible(self):
        key1, salt = derive_key("password")
        key2, _ = derive_key("password", salt=salt)
        assert key1 == key2

    def test_derive_key_different_passwords(self):
        key1, salt = derive_key("password1")
        key2, _ = derive_key("password2", salt=salt)
        assert key1 != key2

    def test_derive_key_custom_length(self):
        key, _ = derive_key("password", key_length=16)
        assert len(key) == 16
