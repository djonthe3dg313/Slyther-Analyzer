# Hybrid Dual-SIG ML-DSA-87 + SLH-DSA-SHAKE-256f — Standalone Verified Package

**Author:** Daniel James Reid  
**Standard:** FIPS 204 + FIPS 205 | **Family:** Lattice + Hash-Based | **Category:** Cat 5  
**Policy:** `ZeroShmPureUserspace` (zero forbidden tokens, no Makefile wrapper)

## Local Build & Run (OpenSSL 3.x)
```bash
g++ -std=c++23 -O3 -Wall -Wextra -Werror -pthread hybrid_dual_sig_mldsa87_slhdsa.cpp -lcrypto -o hybrid_dual_sig_mldsa87_slhdsa
./hybrid_dual_sig_mldsa87_slhdsa --csv=logs/bench_results.csv
python3 forbidden_token_scan.py .
```

## Target-Host Build (with live liboqs 0.17.0)
```bash
g++ -std=c++23 -O3 -Wall -Wextra -Werror -pthread -DSOVEREIGN_USE_LIBOQS hybrid_dual_sig_mldsa87_slhdsa.cpp -loqs -lcrypto -o hybrid_dual_sig_mldsa87_slhdsa
./hybrid_dual_sig_mldsa87_slhdsa --csv=logs/bench_results.csv
```
