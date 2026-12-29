# Ascon NIST Lightweight Cryptography Standard Engine

## Overview
Implementation of the **NIST Lightweight Cryptography standard Ascon-Hash, Ascon-XOF, and Ascon-128 AEAD** for IoT and embedded post-quantum devices.

## Usage
```python
from ascon_lightweight_engine import AsconEngine

engine = AsconEngine()
digest = engine.hash(b"IoT Data")
```
