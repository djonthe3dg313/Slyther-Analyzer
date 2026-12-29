# ML-KEM (Kyber) Post-Quantum Key Encapsulation Engine

## Overview
Implementation of the **NIST FIPS 203 ML-KEM** (Module-Lattice-Based Key Encapsulation Mechanism) standard. Supports **ML-KEM-512**, **ML-KEM-768**, and **ML-KEM-1024**.

## Usage
```python
from mlkem_kyber_engine import MLKEMEngine

engine = MLKEMEngine("ML-KEM-768")
pk, sk = engine.generate_keypair()
ciphertext, ss_enc = engine.encapsulate(pk)
ss_dec = engine.decapsulate(sk, ciphertext)
assert ss_enc == ss_dec
```
