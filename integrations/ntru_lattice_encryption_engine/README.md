# NTRU Lattice-Based Post-Quantum Encryption Engine

## Overview
Implementation of the **NTRUEncrypt** lattice-based post-quantum public key encryption scheme over polynomial quotient rings \(R_q = \mathbb{Z}_q[X]/(X^N - 1)\).

## Usage
```python
from ntru_lattice_engine import NTRUEngine

engine = NTRUEngine()
pk, sk = engine.generate_keypair()
ct = engine.encrypt(pk, b"Secret Payload")
decrypted = engine.decrypt(sk, ct)
assert decrypted == b"Secret Payload"
```
