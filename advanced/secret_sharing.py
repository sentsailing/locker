"""
Shamir's Secret Sharing
=======================
Category: Advanced / Secret Sharing
Security Level: Information-theoretically secure (threshold scheme)
Use Case: Split a secret (e.g., encryption key) into N shares where any K
          shares can reconstruct it, but K-1 shares reveal nothing.
Trade-offs:
  + Perfect secrecy (information-theoretic, not just computational)
  + Flexible threshold: choose any K-of-N
  + No single point of failure for key storage
  - Shares must be stored securely themselves
  - Reconstruction requires bringing shares together (trust model)

Implementation uses polynomial interpolation over a prime field.
"""

import os
import secrets


# A large prime for the finite field (256-bit, larger than any 256-bit key)
PRIME = 2**256 - 189


def _eval_poly(coefficients: list[int], x: int, prime: int) -> int:
    """Evaluate a polynomial at x in the given finite field."""
    result = 0
    for coeff in reversed(coefficients):
        result = (result * x + coeff) % prime
    return result


def _mod_inverse(a: int, prime: int) -> int:
    """Compute modular inverse using Fermat's little theorem."""
    return pow(a, prime - 2, prime)


def _lagrange_interpolate(shares: list[tuple[int, int]], prime: int) -> int:
    """Reconstruct the secret (f(0)) using Lagrange interpolation."""
    k = len(shares)
    secret = 0

    for i in range(k):
        xi, yi = shares[i]
        numerator = 1
        denominator = 1

        for j in range(k):
            if i == j:
                continue
            xj, _ = shares[j]
            numerator = (numerator * (-xj)) % prime
            denominator = (denominator * (xi - xj)) % prime

        lagrange = (yi * numerator * _mod_inverse(denominator, prime)) % prime
        secret = (secret + lagrange) % prime

    return secret


def split_secret(secret: bytes, num_shares: int, threshold: int) -> list[tuple[int, int]]:
    """
    Split a secret into shares using Shamir's Secret Sharing.

    Args:
        secret: The secret bytes to split (up to 32 bytes / 256 bits).
        num_shares: Total number of shares to generate (N).
        threshold: Minimum shares needed to reconstruct (K).

    Returns:
        List of (x, y) share tuples.
    """
    if threshold > num_shares:
        raise ValueError("Threshold cannot exceed number of shares")
    if threshold < 2:
        raise ValueError("Threshold must be at least 2")
    if len(secret) > 32:
        raise ValueError("Secret must be at most 32 bytes")

    secret_int = int.from_bytes(secret, "big")

    # Random polynomial: f(x) = secret + a1*x + a2*x^2 + ... + a_{k-1}*x^{k-1}
    coefficients = [secret_int]
    for _ in range(threshold - 1):
        coefficients.append(secrets.randbelow(PRIME))

    shares = []
    for i in range(1, num_shares + 1):
        y = _eval_poly(coefficients, i, PRIME)
        shares.append((i, y))

    return shares


def reconstruct_secret(shares: list[tuple[int, int]], secret_length: int = 32) -> bytes:
    """
    Reconstruct a secret from shares.

    Args:
        shares: At least threshold (x, y) tuples.
        secret_length: Expected byte length of the secret.

    Returns:
        The reconstructed secret bytes.
    """
    secret_int = _lagrange_interpolate(shares, PRIME)
    return secret_int.to_bytes(secret_length, "big")


def split_key(key: bytes, num_shares: int, threshold: int) -> list[tuple[int, int]]:
    """Convenience wrapper: split an encryption key into shares."""
    return split_secret(key, num_shares, threshold)


def reconstruct_key(shares: list[tuple[int, int]], key_length: int = 32) -> bytes:
    """Convenience wrapper: reconstruct an encryption key from shares."""
    return reconstruct_secret(shares, key_length)


if __name__ == "__main__":
    print("Shamir's Secret Sharing Demo\n")

    # Split a secret key into 5 shares, threshold 3
    key = os.urandom(32)
    print(f"Original key: {key.hex()}")

    shares = split_key(key, num_shares=5, threshold=3)
    for i, (x, y) in enumerate(shares):
        print(f"  Share {i + 1}: x={x}, y={y % (10**20)}... (truncated)")

    # Reconstruct with 3 shares (any 3 will work)
    recovered = reconstruct_key(shares[:3])
    print(f"\nRecovered (shares 1-3): {recovered.hex()}")
    assert recovered == key

    recovered2 = reconstruct_key([shares[0], shares[2], shares[4]])
    print(f"Recovered (shares 1,3,5): {recovered2.hex()}")
    assert recovered2 == key

    print("\nBoth reconstructions match the original!")
