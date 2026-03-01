"""
Homomorphic Encryption (Paillier)
=================================
Category: Advanced / Homomorphic
Security Level: Depends on key size (typically 2048+ bits)
Use Case: Computing on encrypted data — e.g., encrypted voting, private
          analytics, federated learning aggregation.
Trade-offs:
  + Can add/multiply encrypted values without decrypting
  + Paillier supports additive homomorphism
  - Very slow compared to normal encryption
  - Paillier is only additively homomorphic (not fully)
  - Ciphertext expansion: each encrypted number is much larger
  - For file encryption, impractical — this is for computation on encrypted values

Note: This module demonstrates the concept rather than file encryption.
Paillier encrypts integers, not arbitrary files.
"""

from phe import paillier


DEFAULT_KEY_SIZE = 2048


def generate_keypair(n_length: int = DEFAULT_KEY_SIZE) -> tuple:
    """Generate a Paillier keypair. Returns (public_key, private_key)."""
    public_key, private_key = paillier.generate_paillier_keypair(n_length=n_length)
    return public_key, private_key


def encrypt_value(public_key, value: int | float) -> paillier.EncryptedNumber:
    """Encrypt a single numeric value."""
    return public_key.encrypt(value)


def decrypt_value(private_key, encrypted: paillier.EncryptedNumber) -> int | float:
    """Decrypt a single encrypted value."""
    return private_key.decrypt(encrypted)


def add_encrypted(a: paillier.EncryptedNumber, b: paillier.EncryptedNumber) -> paillier.EncryptedNumber:
    """Add two encrypted values (homomorphic addition)."""
    return a + b


def add_plaintext(encrypted: paillier.EncryptedNumber, plaintext: int | float) -> paillier.EncryptedNumber:
    """Add a plaintext value to an encrypted value."""
    return encrypted + plaintext


def multiply_plaintext(encrypted: paillier.EncryptedNumber, plaintext: int | float) -> paillier.EncryptedNumber:
    """Multiply an encrypted value by a plaintext scalar."""
    return encrypted * plaintext


def encrypted_sum(public_key, values: list[int | float]) -> paillier.EncryptedNumber:
    """Encrypt a list of values and return their encrypted sum."""
    encrypted_values = [public_key.encrypt(v) for v in values]
    total = encrypted_values[0]
    for ev in encrypted_values[1:]:
        total = total + ev
    return total


if __name__ == "__main__":
    pub, priv = generate_keypair(1024)  # smaller for demo speed
    print("Paillier Homomorphic Encryption Demo\n")

    a, b = 42, 58
    ea = encrypt_value(pub, a)
    eb = encrypt_value(pub, b)

    # Homomorphic addition
    ec = add_encrypted(ea, eb)
    result = decrypt_value(priv, ec)
    print(f"  E({a}) + E({b}) = E({result})  [expected: {a + b}]")

    # Add plaintext
    ed = add_plaintext(ea, 10)
    result2 = decrypt_value(priv, ed)
    print(f"  E({a}) + 10 = E({result2})  [expected: {a + 10}]")

    # Multiply by plaintext
    ee = multiply_plaintext(ea, 3)
    result3 = decrypt_value(priv, ee)
    print(f"  E({a}) * 3 = E({result3})  [expected: {a * 3}]")

    # Encrypted sum
    values = [10, 20, 30, 40]
    total_enc = encrypted_sum(pub, values)
    total_dec = decrypt_value(priv, total_enc)
    print(f"  sum(E({values})) = E({total_dec})  [expected: {sum(values)}]")
