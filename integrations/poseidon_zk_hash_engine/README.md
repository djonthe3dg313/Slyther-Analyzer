# Poseidon Zero-Knowledge Algebraic Hash Engine

## Overview
Algebraic hash function optimized for **ZK-SNARKs** and **STARKs** operating over the Goldilocks prime field \(\mathbb{F}_p\) (\(p = 2^{64} - 2^{32} + 1\)).

## Usage
```python
from poseidon_zk_engine import PoseidonZKEngine

engine = PoseidonZKEngine()
witness_hash = engine.hash([b"circuit_input_1", b"circuit_input_2"])
```
