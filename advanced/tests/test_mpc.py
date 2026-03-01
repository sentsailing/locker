import pytest

from advanced.mpc import two_party_addition, multi_party_sum, PRIME


class TestMPC:
    def test_two_party_basic(self):
        result, _ = two_party_addition(42, 58)
        assert result == 100

    def test_two_party_zero(self):
        result, _ = two_party_addition(0, 0)
        assert result == 0

    def test_two_party_large(self):
        result, _ = two_party_addition(10**18, 10**18)
        assert result == 2 * 10**18

    def test_two_party_shares_hide_input(self):
        _, trace = two_party_addition(42, 58)
        # Individual shares don't reveal the secrets
        assert trace["alice_shares"][1] != 42
        assert trace["bob_shares"][1] != 58

    def test_multi_party_sum(self):
        values = [10, 20, 30, 40, 50]
        result, _ = multi_party_sum(values)
        assert result == 150

    def test_multi_party_two_values(self):
        values = [100, 200]
        result, _ = multi_party_sum(values)
        assert result == 300

    def test_multi_party_zeros(self):
        values = [0, 0, 0]
        result, _ = multi_party_sum(values)
        assert result == 0

    def test_multi_party_single_value(self):
        values = [42]
        result, _ = multi_party_sum(values)
        assert result == 42

    def test_determinism(self):
        # Same inputs, different random shares, same result
        r1, _ = two_party_addition(10, 20)
        r2, _ = two_party_addition(10, 20)
        assert r1 == r2 == 30
