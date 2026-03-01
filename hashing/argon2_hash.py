"""
Argon2id (Password Hashing / Key Derivation)
=============================================
Category: Password Hashing / KDF
Security Level: Configurable (memory-hard + CPU-hard)
Use Case: Password storage, deriving encryption keys from passwords.
Trade-offs:
  + Winner of the Password Hashing Competition (2015)
  + Memory-hard — resists GPU/ASIC attacks
  + Argon2id combines side-channel resistance (Argon2i) with GPU resistance (Argon2d)
  - Slower than SHA-256 by design (that's the point)
  - Requires tuning parameters per deployment
"""

import os

from argon2 import PasswordHasher
from argon2.low_level import hash_secret_raw, Type


DEFAULT_TIME_COST = 3
DEFAULT_MEMORY_COST = 65536  # 64 MB
DEFAULT_PARALLELISM = 4


def hash_password(password: str) -> str:
    """Hash a password using Argon2id. Returns a PHC-format string."""
    ph = PasswordHasher(
        time_cost=DEFAULT_TIME_COST,
        memory_cost=DEFAULT_MEMORY_COST,
        parallelism=DEFAULT_PARALLELISM,
        type=Type.ID,
    )
    return ph.hash(password)


def verify_password(password_hash: str, password: str) -> bool:
    """Verify a password against an Argon2id hash."""
    ph = PasswordHasher()
    try:
        return ph.verify(password_hash, password)
    except Exception:
        return False


def derive_key(password: str, salt: bytes = None, key_length: int = 32) -> tuple[bytes, bytes]:
    """
    Derive a fixed-length key from a password using Argon2id.

    Returns (key, salt) tuple. Pass the same salt to reproduce the key.
    """
    if salt is None:
        salt = os.urandom(16)

    key = hash_secret_raw(
        secret=password.encode(),
        salt=salt,
        time_cost=DEFAULT_TIME_COST,
        memory_cost=DEFAULT_MEMORY_COST,
        parallelism=DEFAULT_PARALLELISM,
        hash_len=key_length,
        type=Type.ID,
    )
    return key, salt


if __name__ == "__main__":
    password = "correct-horse-battery-staple"

    hashed = hash_password(password)
    print(f"Hash:   {hashed}")
    print(f"Verify: {verify_password(hashed, password)}")
    print(f"Wrong:  {verify_password(hashed, 'wrong-password')}")

    key, salt = derive_key(password)
    print(f"\nDerived key: {key.hex()}")
    print(f"Salt:        {salt.hex()}")

    key2, _ = derive_key(password, salt=salt)
    print(f"Same key:    {key == key2}")
