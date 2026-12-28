# Dual-KEM ML-KEM-1024 + HQC-256 — Standalone Verified Package

**Author:** Daniel James Reid  
**Standard:** Hybrid RFC 5869 | **Family:** Lattice + Code-Based | **Category:** Cat 5  
**Policy:** `ZeroShmPureUserspace` (zero forbidden tokens, no Makefile wrapper)

## Local Build & Run (OpenSSL 3.x)
```bash
g++ -std=c++23 -O3 -Wall -Wextra -Werror -pthread dual_kem_mlkem1024_hqc256.cpp -lcrypto -o dual_kem_mlkem1024_hqc256
./dual_kem_mlkem1024_hqc256 --csv=logs/bench_results.csv
python3 forbidden_token_scan.py .
```

## Target-Host Build (with live liboqs 0.17.0)
```bash
g++ -std=c++23 -O3 -Wall -Wextra -Werror -pthread -DSOVEREIGN_USE_LIBOQS dual_kem_mlkem1024_hqc256.cpp -loqs -lcrypto -o dual_kem_mlkem1024_hqc256
./dual_kem_mlkem1024_hqc256 --csv=logs/bench_results.csv
```
