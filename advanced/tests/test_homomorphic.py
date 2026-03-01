import pytest

from advanced.homomorphic import (
    generate_keypair,
    encrypt_value,
    decrypt_value,
    add_encrypted,
    add_plaintext,
    multiply_plaintext,
    encrypted_sum,
)


@pytest.fixture
def keys():
    return generate_keypair(1024)  # smaller for test speed


class TestHomomorphic:
    def test_encrypt_decrypt(self, keys):
        pub, priv = keys
        enc = encrypt_value(pub, 42)
        assert decrypt_value(priv, enc) == 42

    def test_add_encrypted(self, keys):
        pub, priv = keys
        ea = encrypt_value(pub, 10)
        eb = encrypt_value(pub, 20)
        result = decrypt_value(priv, add_encrypted(ea, eb))
        assert result == 30

    def test_add_plaintext(self, keys):
        pub, priv = keys
        ea = encrypt_value(pub, 100)
        result = decrypt_value(priv, add_plaintext(ea, 50))
        assert result == 150

    def test_multiply_plaintext(self, keys):
        pub, priv = keys
        ea = encrypt_value(pub, 7)
        result = decrypt_value(priv, multiply_plaintext(ea, 6))
        assert result == 42

    def test_encrypted_sum(self, keys):
        pub, priv = keys
        values = [1, 2, 3, 4, 5]
        total = encrypted_sum(pub, values)
        assert decrypt_value(priv, total) == 15

    def test_negative_values(self, keys):
        pub, priv = keys
        ea = encrypt_value(pub, -10)
        eb = encrypt_value(pub, 25)
        result = decrypt_value(priv, add_encrypted(ea, eb))
        assert result == 15

    def test_zero(self, keys):
        pub, priv = keys
        enc = encrypt_value(pub, 0)
        assert decrypt_value(priv, enc) == 0

    def test_float_values(self, keys):
        pub, priv = keys
        enc = encrypt_value(pub, 3.14)
        result = decrypt_value(priv, enc)
        assert abs(result - 3.14) < 0.01
