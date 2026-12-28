# Bloch Designer — Forbidden-Token Remediation & Testing Engine

Implements automated detection, atomic `.bak` backup, deterministic sovereign remediation, post-check rollback, and SHA-512 SQLite WAL Merkle auditing for forbidden tokens (`shm_open`, `/dev/shm`, `FUTEX_WAIT`/`FUTEX_WAKE`, `BLAKE3`, `0xDEADBEEF`, `selfdestruct`).

## Run Self-Tests
```bash
python3 forbidden_token_remediator.py
```
