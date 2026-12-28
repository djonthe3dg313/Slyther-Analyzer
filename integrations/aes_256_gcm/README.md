# AES-256-GCM — Standalone Verified Package

**Author:** Daniel James Reid  
**Standard:** NIST SP 800-38D | **Family:** Symmetric AEAD | **Category:** Grover-resistant 256-bit  
**Policy:** `ZeroShmPureUserspace` (zero forbidden tokens, no Makefile wrapper)

## Local Build & Run (OpenSSL 3.x)
```bash
g++ -std=c++23 -O3 -Wall -Wextra -Werror -pthread aes_256_gcm.cpp -lcrypto -o aes_256_gcm
./aes_256_gcm --csv=logs/bench_results.csv
python3 forbidden_token_scan.py .
```
