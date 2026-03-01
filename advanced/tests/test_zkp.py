import secrets

import pytest

from advanced.zkp import generate_keypair, Prover, Verifier, prove_and_verify, Q


class TestZKP:
    def test_valid_proof(self):
        x, y = generate_keypair()
        assert prove_and_verify(x, y)

    def test_invalid_proof_wrong_secret(self):
        x, y = generate_keypair()
        fake_x = secrets.randbelow(Q - 1) + 1
        # With overwhelming probability, wrong secret fails
        assert not prove_and_verify(fake_x, y)

    def test_multiple_proofs(self):
        x, y = generate_keypair()
        for _ in range(5):
            assert prove_and_verify(x, y)

    def test_different_keypairs(self):
        x1, y1 = generate_keypair()
        x2, y2 = generate_keypair()
        assert prove_and_verify(x1, y1)
        assert prove_and_verify(x2, y2)
        assert not prove_and_verify(x1, y2)  # wrong key combo

    def test_prover_verifier_interaction(self):
        x, y = generate_keypair()
        prover = Prover(x, y)
        verifier = Verifier(y)

        t, _ = prover.commitment()
        c = verifier.challenge(t)
        s = prover.response(c)
        assert verifier.verify(s)

    def test_verifier_rejects_bad_response(self):
        x, y = generate_keypair()
        prover = Prover(x, y)
        verifier = Verifier(y)

        t, _ = prover.commitment()
        c = verifier.challenge(t)
        s = prover.response(c)
        # Tamper with the response
        bad_s = (s + 1) % Q
        assert not verifier.verify(bad_s)
