# HKDF-SHA512 — Standalone Verified Package

**Author:** Daniel James Reid  
**Standard:** RFC 5869 | **Family:** KDF (Fixed-Capacity) | **Category:** 512-bit  
**Policy:** `ZeroShmPureUserspace` (zero forbidden tokens, no Makefile wrapper)

## Local Build & Run (OpenSSL 3.x)
```bash
g++ -std=c++23 -O3 -Wall -Wextra -Werror -pthread hkdf_sha512.cpp -lcrypto -o hkdf_sha512
./hkdf_sha512 --csv=logs/bench_results.csv
python3 forbidden_token_scan.py .
```
