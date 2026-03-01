"""
bcrypt Password Hashing
=======================
Category: Password Hashing
Security Level: Configurable work factor (exponential cost)
Use Case: Password storage in databases.
Trade-offs:
  + Time-tested (1999), widely deployed
  + Built-in salt
  + Adaptive cost factor
  - 72-byte password limit (silently truncates)
  - Not memory-hard (vulnerable to GPU/FPGA attacks vs. Argon2)
  - Prefer Argon2id for new systems
"""

import bcrypt as _bcrypt


DEFAULT_ROUNDS = 12


def hash_password(password: str, rounds: int = DEFAULT_ROUNDS) -> str:
    """Hash a password using bcrypt. Returns the hash string."""
    salt = _bcrypt.gensalt(rounds=rounds)
    hashed = _bcrypt.hashpw(password.encode(), salt)
    return hashed.decode()


def verify_password(password_hash: str, password: str) -> bool:
    """Verify a password against a bcrypt hash."""
    try:
        return _bcrypt.checkpw(password.encode(), password_hash.encode())
    except Exception:
        return False


if __name__ == "__main__":
    password = "correct-horse-battery-staple"

    hashed = hash_password(password)
    print(f"Hash:   {hashed}")
    print(f"Verify: {verify_password(hashed, password)}")
    print(f"Wrong:  {verify_password(hashed, 'wrong-password')}")
