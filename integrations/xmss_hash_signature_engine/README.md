# XMSS Hash-Based Post-Quantum Digital Signature Engine

## Overview
Implementation of the **NIST SP 800-208 / RFC 8391 XMSS (eXtended Merkle Signature Scheme)** with WOTS+ bitmask protections.

## Usage
```python
from xmss_hash_engine import XMSSEngine

engine = XMSSEngine(tree_height=4)
pk, sk = engine.generate_keypair()
sig = engine.sign(sk, b"Firmware Binary Payload")
assert engine.verify(pk, b"Firmware Binary Payload", sig)
```
