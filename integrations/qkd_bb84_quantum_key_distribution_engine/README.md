# QKD BB84 / E91 Quantum Key Distribution Simulator Engine

## Overview
Simulates physical photon polarization quantum key distribution, basis sifting, Quantum Bit Error Rate (QBER) estimation, Cascade error reconciliation, and Toeplitz matrix privacy amplification.

## Usage
```python
from qkd_bb84_engine import QKDBB84SimulatorEngine

sim = QKDBB84SimulatorEngine(num_bits=512)
res = sim.simulate_qkd_session(eavesdropping_ratio=0.0)
if res["status"] == "SUCCESS":
    key = res["final_key"]
```
