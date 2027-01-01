# Classic McEliece Code-Based Post-Quantum Encryption Engine

## Overview
Implementation of **Classic McEliece** Goppa code-based Post-Quantum Key Encapsulation Mechanism.

## Usage
```python
from mceliece_code_engine import ClassicMcElieceEngine

engine = ClassicMcElieceEngine(n=128, k=64, t=4)
pk, sk = engine.generate_keypair()
ciphertext, ss_enc = engine.encapsulate(pk)
ss_dec = engine.decapsulate(sk, ciphertext)
assert ss_enc == ss_dec
```
