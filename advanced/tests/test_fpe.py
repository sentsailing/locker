import pytest

from advanced.fpe import generate_key, encrypt_digits, decrypt_digits


@pytest.fixture
def key():
    return generate_key()


class TestFPE:
    def test_round_trip(self, key):
        plaintext = "4111111111111111"
        encrypted = encrypt_digits(plaintext, key)
        decrypted = decrypt_digits(encrypted, key)
        assert decrypted == plaintext

    def test_preserves_length(self, key):
        plaintext = "1234567890"
        encrypted = encrypt_digits(plaintext, key)
        assert len(encrypted) == len(plaintext)

    def test_preserves_digit_format(self, key):
        plaintext = "9876543210"
        encrypted = encrypt_digits(plaintext, key)
        assert encrypted.isdigit()

    def test_changes_value(self, key):
        plaintext = "1111111111"
        encrypted = encrypt_digits(plaintext, key)
        assert encrypted != plaintext

    def test_different_keys_different_output(self):
        plaintext = "1234567890"
        k1 = generate_key()
        k2 = generate_key()
        assert encrypt_digits(plaintext, k1) != encrypt_digits(plaintext, k2)

    def test_tweak_changes_output(self, key):
        plaintext = "1234567890"
        enc1 = encrypt_digits(plaintext, key, tweak=b"tweak1")
        enc2 = encrypt_digits(plaintext, key, tweak=b"tweak2")
        assert enc1 != enc2

    def test_tweak_round_trip(self, key):
        plaintext = "5555666677778888"
        tweak = b"row-42"
        encrypted = encrypt_digits(plaintext, key, tweak=tweak)
        decrypted = decrypt_digits(encrypted, key, tweak=tweak)
        assert decrypted == plaintext

    def test_short_input(self, key):
        plaintext = "42"
        encrypted = encrypt_digits(plaintext, key)
        decrypted = decrypt_digits(encrypted, key)
        assert decrypted == plaintext
        assert len(encrypted) == 2

    def test_non_digit_raises(self, key):
        with pytest.raises(ValueError):
            encrypt_digits("abc", key)

    def test_single_digit_raises(self, key):
        with pytest.raises(ValueError):
            encrypt_digits("5", key)

    def test_leading_zeros_preserved(self, key):
        plaintext = "0012345678"
        encrypted = encrypt_digits(plaintext, key)
        decrypted = decrypt_digits(encrypted, key)
        assert decrypted == plaintext
        assert len(encrypted) == len(plaintext)
