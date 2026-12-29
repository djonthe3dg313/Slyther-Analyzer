# KangarooTwelve Parallel Tree Hash Engine

## Overview
High-performance tree-hashing scheme using **Keccak-p[1600,12]** over 8192-byte chunks with support for customization tags and extendable output (XOF).

## Usage
```python
from kangarootwelve_parallel_engine import KangarooTwelveEngine

engine = KangarooTwelveEngine(custom_string=b"Tag")
digest = engine.hash(b"Large data payload...", length=64)
```
