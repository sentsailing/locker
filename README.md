# Locker — Comprehensive File Encryption Reference

A hands-on exploration of every major cryptographic technique applicable to file
encryption. Each technique has a working Python implementation, unit tests, and
benchmark comparisons.

## Taxonomy

```
Cryptography
├── Symmetric (shared key)
│   ├── AES-256-CBC          ← Block cipher, needs separate MAC
│   ├── AES-256-GCM          ← Authenticated encryption (AEAD) ★ recommended
│   ├── ChaCha20-Poly1305    ← AEAD, fast without AES-NI ★ recommended
│   └── Triple-DES           ← Legacy, DEPRECATED
│
├── Asymmetric (public/private key)
│   ├── RSA-OAEP             ← Encrypt small payloads to a public key
│   └── ECC-ECIES            ← Elliptic curve integrated encryption
│
├── Hybrid (asymmetric key wrapping + symmetric bulk encryption)
│   ├── RSA + AES-GCM        ← TLS 1.2 style
│   └── ECDH + ChaCha20      ← TLS 1.3 / WireGuard style ★ recommended
│
├── Hashing & KDFs
│   ├── SHA-256              ← File integrity
│   ├── BLAKE2b              ← Faster, keyed hashing
│   ├── Argon2id             ← Password hashing ★ recommended
│   └── bcrypt               ← Password hashing (legacy)
│
├── Advanced
│   ├── Homomorphic (Paillier)    ← Compute on encrypted data
│   ├── Shamir's Secret Sharing   ← Split keys into threshold shares
│   ├── Zero-Knowledge Proofs     ← Prove knowledge without revealing it
│   ├── Multi-Party Computation   ← Joint computation, private inputs
│   └── Format-Preserving Enc.    ← Encrypt while keeping data format
│
└── Encoding (NOT encryption)
    ├── Base64               ← Encoding, zero security
    └── XOR Cipher           ← Toy cipher, educational contrast
```

## Quick Start

```bash
# Clone and set up
cd ~/Programs/locker
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"

# Run all tests
pytest

# Run benchmarks
pytest benchmarks/ --benchmark-only

# Try a module standalone
python -m symmetric.aes_gcm
python -m hybrid.ecc_chacha
python -m advanced.secret_sharing
```

## Comparison Table

| Technique | Category | Key Size | Security | Speed | Use Case |
|---|---|---|---|---|---|
| AES-256-GCM | Symmetric AEAD | 256-bit | 256-bit | Very fast | General-purpose file encryption |
| ChaCha20-Poly1305 | Symmetric AEAD | 256-bit | 256-bit | Fast (no HW) | Mobile/embedded, software-only |
| AES-256-CBC | Symmetric | 256-bit | 256-bit | Very fast | Legacy, needs separate MAC |
| Triple-DES | Symmetric | 168-bit | 112-bit | Slow | Legacy only, DO NOT use |
| RSA-OAEP | Asymmetric | 2048-bit | 112-bit | Slow | Small payload encryption |
| ECC-ECIES | Asymmetric | 256-bit | 128-bit | Medium | Encrypt to public key |
| RSA + AES | Hybrid | 2048+256 | 112-bit | Fast (bulk) | TLS-style file encryption |
| ECDH + ChaCha20 | Hybrid | 256+256 | 128-bit | Fast (bulk) | Modern hybrid encryption |
| SHA-256 | Hash | — | 128-bit* | Very fast | File integrity |
| BLAKE2b | Hash | — | 128-bit* | Faster | Keyed hashing, integrity |
| Argon2id | KDF | — | Tunable | Slow (by design) | Password → key derivation |
| bcrypt | KDF | — | Tunable | Slow (by design) | Password hashing |
| Paillier | Homomorphic | 2048-bit | ~112-bit | Very slow | Encrypted computation |
| Shamir's SSS | Secret Sharing | — | Info-theoretic | Fast | Key splitting (K-of-N) |
| Schnorr ZKP | Zero-Knowledge | — | DLog-based | Fast | Auth without revealing secret |
| MPC | Multi-Party | — | Info-theoretic | Medium | Private joint computation |
| FPE (Feistel) | Format-Preserving | 256-bit | Domain-dependent | Medium | DB column encryption |

*Collision resistance

## Project Structure

```
locker/
├── symmetric/          # AES-CBC, AES-GCM, ChaCha20, 3DES
├── asymmetric/         # RSA-OAEP, ECC-ECIES
├── hybrid/             # RSA+AES, ECDH+ChaCha20
├── hashing/            # SHA-256, BLAKE2, Argon2, bcrypt
├── advanced/           # Homomorphic, Secret Sharing, ZKP, MPC, FPE
├── encoding/           # Base64, XOR (educational contrast)
└── benchmarks/         # Throughput comparisons
```

## Module Interface

Every encryption module follows a consistent pattern:

```python
def generate_key(...) -> ...:
    """Generate key material."""

def encrypt_file(input_path: str, output_path: str, key, ...) -> dict:
    """Encrypt a file. Returns metadata (nonce, tag, etc.)."""

def decrypt_file(input_path: str, output_path: str, key, metadata: dict) -> None:
    """Decrypt a file."""
```

## What to Use When

- **Encrypting files locally?** → AES-256-GCM or ChaCha20-Poly1305
- **Encrypting for someone else?** → ECDH + ChaCha20 (hybrid) or RSA + AES
- **Storing passwords?** → Argon2id (preferred) or bcrypt
- **Verifying file integrity?** → SHA-256 or BLAKE2b
- **Splitting a master key?** → Shamir's Secret Sharing
- **Database column encryption?** → Format-Preserving Encryption
- **Computing on encrypted data?** → Homomorphic encryption (Paillier)

## References

- [NIST SP 800-38A](https://csrc.nist.gov/publications/detail/sp/800-38a/final) — Block cipher modes (CBC)
- [NIST SP 800-38D](https://csrc.nist.gov/publications/detail/sp/800-38d/final) — GCM mode
- [RFC 8439](https://datatracker.ietf.org/doc/html/rfc8439) — ChaCha20-Poly1305
- [RFC 8017](https://datatracker.ietf.org/doc/html/rfc8017) — RSA-OAEP (PKCS#1 v2.2)
- [SEC 1 v2](https://www.secg.org/sec1-v2.pdf) — ECIES
- [RFC 9106](https://datatracker.ietf.org/doc/html/rfc9106) — Argon2
- [Shamir 1979](https://dl.acm.org/doi/10.1145/359168.359176) — How to Share a Secret
- [Schnorr 1989](https://link.springer.com/chapter/10.1007/0-387-34805-0_22) — Efficient Identification and Signatures
