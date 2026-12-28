# SQIsign Isogeny Post-Quantum Signature Engine

## Overview
Implementation of **SQIsign** (Short Quaternion and Isogeny Signature), providing the most compact post-quantum public keys and signatures available across NISQ standards.

## Usage
```python
from sqisign_isogeny_engine import SQIsignEngine

engine = SQIsignEngine()
pk, sk = engine.generate_keypair()
sig = engine.sign(sk, b"Signed message")
assert engine.verify(pk, b"Signed message", sig)
```
