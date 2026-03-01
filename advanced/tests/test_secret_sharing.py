import os

import pytest

from advanced.secret_sharing import split_secret, reconstruct_secret, split_key, reconstruct_key


class TestSecretSharing:
    def test_basic_split_reconstruct(self):
        secret = os.urandom(32)
        shares = split_secret(secret, num_shares=5, threshold=3)
        assert len(shares) == 5
        recovered = reconstruct_secret(shares[:3])
        assert recovered == secret

    def test_any_threshold_subset_works(self):
        secret = os.urandom(32)
        shares = split_secret(secret, num_shares=5, threshold=3)
        # Any 3 of 5 should work
        assert reconstruct_secret([shares[0], shares[1], shares[2]]) == secret
        assert reconstruct_secret([shares[0], shares[2], shares[4]]) == secret
        assert reconstruct_secret([shares[1], shares[3], shares[4]]) == secret

    def test_all_shares_work(self):
        secret = os.urandom(32)
        shares = split_secret(secret, num_shares=5, threshold=3)
        recovered = reconstruct_secret(shares)
        assert recovered == secret

    def test_below_threshold_fails(self):
        secret = os.urandom(32)
        shares = split_secret(secret, num_shares=5, threshold=3)
        # 2 shares should NOT reconstruct the secret
        recovered = reconstruct_secret(shares[:2])
        assert recovered != secret

    def test_2_of_2(self):
        secret = os.urandom(32)
        shares = split_secret(secret, num_shares=2, threshold=2)
        assert reconstruct_secret(shares) == secret

    def test_key_convenience_functions(self):
        key = os.urandom(32)
        shares = split_key(key, num_shares=3, threshold=2)
        recovered = reconstruct_key(shares[:2])
        assert recovered == key

    def test_threshold_exceeds_shares_raises(self):
        with pytest.raises(ValueError):
            split_secret(b"secret", num_shares=3, threshold=5)

    def test_threshold_below_2_raises(self):
        with pytest.raises(ValueError):
            split_secret(b"secret", num_shares=3, threshold=1)

    def test_secret_too_long_raises(self):
        with pytest.raises(ValueError):
            split_secret(os.urandom(33), num_shares=3, threshold=2)

    def test_short_secret(self):
        secret = b"\x01"
        shares = split_secret(secret, num_shares=3, threshold=2)
        recovered = reconstruct_secret(shares[:2], secret_length=1)
        assert recovered == secret
