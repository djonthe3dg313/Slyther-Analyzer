# Dual Quantum-Classical Hybrid Key Exchange Protocol Engine

## Overview
Protocol engine for dual **ECDH + ML-KEM-768** key exchange with HKDF-SHA3-512 transcript authentication, enforcing quantum forward secrecy across network sessions.

## Usage
```python
from hybrid_key_exchange_engine import HybridKeyExchangeEngine

engine = HybridKeyExchangeEngine()
c_state, init_msg = engine.client_initiate()
s_key, resp_msg = engine.server_respond(init_msg)
c_key = engine.client_finalize(c_state, resp_msg)
assert s_key == c_key
```
