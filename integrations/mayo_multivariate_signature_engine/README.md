# MAYO Multivariate Post-Quantum Digital Signature Engine

## Overview
Implementation of **MAYO**, an Oil-and-Vinegar (UOV) multivariate quadratic equation post-quantum signature scheme designed for ultra-fast verification performance.

## Usage
```python
from mayo_multivariate_engine import MAYOEngine

engine = MAYOEngine()
pk, sk = engine.generate_keypair()
sig = engine.sign(sk, b"Document payload")
assert engine.verify(pk, b"Document payload", sig)
```
