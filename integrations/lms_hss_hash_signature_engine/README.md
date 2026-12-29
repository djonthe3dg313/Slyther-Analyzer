# LMS / HSS Hash-Based Post-Quantum Signature Engine

## Overview
Implementation of the **NIST SP 800-208 / RFC 8554 Leighton-Micali Signature (LMS)** stateful hash-based digital signature standard with Winternitz one-time signature (LM-OTS) and Merkle tree verification.

## Usage
```python
from lms_hss_hash_engine import LMSHSSEngine

engine = LMSHSSEngine(height=4)
pk, sk = engine.generate_keypair()
sig = engine.sign(sk, b"Critical system code")
assert engine.verify(pk, b"Critical system code", sig)
```
