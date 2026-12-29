# Rescue-Prime ZK Hash Engine

## Overview
Arithmetization-oriented algebraic hash function for **STARKs and ZK proof compilers** featuring alternating power and inverse-power S-box steps.

## Usage
```python
from rescue_prime_zk_engine import RescuePrimeEngine

engine = RescuePrimeEngine()
digest = engine.hash([b"witness_1", b"witness_2"])
```
