# ChaCha20-Poly1305 Post-Quantum AEAD Engine

## Overview
High-speed stream encryption engine pairing **ChaCha20** with **Poly1305** MAC authenticated key framing for post-quantum mobile and IoT security.

## Usage
```python
from chacha20_poly1305_pqc_engine import ChaCha20Poly1305PQCEngine

engine = ChaCha20Poly1305PQCEngine()
header, ct = engine.encrypt(b"Stream data", aad=b"frame_header")
pt = engine.decrypt(header, ct, aad=b"frame_header")
```
