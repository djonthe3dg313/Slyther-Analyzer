# Hybrid PQC + Classical Authenticated Encryption Engine

## Overview
Combines **ECDH (P-256/X25519)** and **ML-KEM-768** with **HKDF-SHA3-512** to establish quantum-resistant session keys for authenticated encryption.

## Usage
```python
from hybrid_pqc_classical_engine import HybridPQCClassicalEngine

engine = HybridPQCClassicalEngine()
pk, sk = engine.generate_keypair()
header, ciphertext = engine.encrypt(pk, b"Top Secret Payload", aad=b"meta")
plaintext = engine.decrypt(sk, header, ciphertext, aad=b"meta")
```
