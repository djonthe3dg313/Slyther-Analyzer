# Sovereign Stack v7 — Technical & Certification Report

## Scope & Certification Boundaries
- **Verified Numerical & Cryptographic Scope:** Bounded 8-lane cascade simulation with exact reverse-order adjoint check (max residual <= 1e-12), 18D subspace Givens rotation with inverse recovery and zero-/dev/shm frame checks, FIPS 180-4 SHA-512 Merkle chain integrity, and dual-pass SHA-512 domain envelope checks with volatile scrubbing.
- **Target Host Boundaries:** Full 2^64 Hilbert state-vector simulation is intractable on classical hardware; native liboqs FIPS 203/204/205 keys/signatures require linking liboqs on a target host with that library installed.
