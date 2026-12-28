# ChaCha20-Poly1305 — Standalone Verified Package

**Author:** Daniel James Reid  
**Standard:** RFC 8439 | **Family:** Symmetric AEAD | **Category:** Grover-resistant 256-bit  
**Policy:** `ZeroShmPureUserspace` (zero forbidden tokens, no Makefile wrapper)

## Local Build & Run (OpenSSL 3.x)
```bash
g++ -std=c++23 -O3 -Wall -Wextra -Werror -pthread chacha20_poly1305.cpp -lcrypto -o chacha20_poly1305
./chacha20_poly1305 --csv=logs/bench_results.csv
python3 forbidden_token_scan.py .
```
