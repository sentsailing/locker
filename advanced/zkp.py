"""
Zero-Knowledge Proof (Schnorr Protocol Demo)
=============================================
Category: Advanced / Zero-Knowledge Proofs
Security Level: Based on discrete logarithm hardness
Use Case: Proving you know a secret without revealing it — authentication,
          identity verification, blockchain privacy.
Trade-offs:
  + Prover reveals ZERO information about the secret
  + Simple, well-understood protocol
  + Foundation for more complex ZKP systems (zk-SNARKs, zk-STARKs)
  - Interactive (requires back-and-forth, though Fiat-Shamir makes it non-interactive)
  - Only proves knowledge of discrete log, not general statements

Schnorr Protocol (simplified):
  Setup: Generator g, prime p, secret x, public key y = g^x mod p
  1. Prover picks random r, sends commitment t = g^r mod p
  2. Verifier sends random challenge c
  3. Prover sends response s = r + c*x (mod q)
  4. Verifier checks: g^s == t * y^c (mod p)
"""

import secrets
import hashlib


# Safe prime parameters (small for demo; real systems use 2048+ bits)
# Using a well-known safe prime: p = 2q + 1
P = 0xFFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7EDEE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3BE39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF6955817183995497CEA956AE515D2261898FA051015728E5A8AACAA68FFFFFFFFFFFFFFFF
Q = (P - 1) // 2
G = 2  # Generator


def generate_keypair() -> tuple[int, int]:
    """Generate a Schnorr keypair. Returns (secret_x, public_y)."""
    x = secrets.randbelow(Q - 1) + 1  # secret: 1 <= x < q
    y = pow(G, x, P)                   # public: y = g^x mod p
    return x, y


def _hash_challenge(t: int, y: int, message: bytes = b"") -> int:
    """Fiat-Shamir heuristic: hash commitment + public key to get challenge."""
    h = hashlib.sha256()
    h.update(t.to_bytes(256, "big"))
    h.update(y.to_bytes(256, "big"))
    h.update(message)
    return int.from_bytes(h.digest(), "big") % Q


class Prover:
    """Schnorr ZKP prover — knows the secret x."""

    def __init__(self, secret_x: int, public_y: int):
        self.x = secret_x
        self.y = public_y

    def commitment(self) -> tuple[int, int]:
        """Step 1: Generate random r, return commitment t = g^r mod p."""
        self.r = secrets.randbelow(Q - 1) + 1
        self.t = pow(G, self.r, P)
        return self.t, self.y

    def response(self, challenge: int) -> int:
        """Step 3: Compute response s = r + c*x mod q."""
        return (self.r + challenge * self.x) % Q


class Verifier:
    """Schnorr ZKP verifier — knows only the public key y."""

    def __init__(self, public_y: int):
        self.y = public_y

    def challenge(self, t: int) -> int:
        """Step 2: Generate challenge (non-interactive via Fiat-Shamir)."""
        self.t = t
        self.c = _hash_challenge(t, self.y)
        return self.c

    def verify(self, s: int) -> bool:
        """Step 4: Check g^s == t * y^c mod p."""
        lhs = pow(G, s, P)
        rhs = (self.t * pow(self.y, self.c, P)) % P
        return lhs == rhs


def prove_and_verify(secret_x: int, public_y: int) -> bool:
    """Run the full Schnorr protocol. Returns True if proof is valid."""
    prover = Prover(secret_x, public_y)
    verifier = Verifier(public_y)

    # Step 1: commitment
    t, _ = prover.commitment()

    # Step 2: challenge
    c = verifier.challenge(t)

    # Step 3: response
    s = prover.response(c)

    # Step 4: verify
    return verifier.verify(s)


if __name__ == "__main__":
    print("Schnorr Zero-Knowledge Proof Demo\n")

    x, y = generate_keypair()
    print(f"Secret x: {x % (10**20)}... (truncated)")
    print(f"Public y: {y % (10**20)}... (truncated)")

    result = prove_and_verify(x, y)
    print(f"\nProof valid: {result}")

    # Try with wrong secret
    fake_x = secrets.randbelow(Q - 1) + 1
    result_fake = prove_and_verify(fake_x, y)
    print(f"Fake proof: {result_fake}")
