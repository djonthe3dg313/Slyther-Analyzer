# Designated Bloch Designer v2: Pi Network (PI)

- **Chain ID**: `0x50494E31`
- **Native Signature**: Ed25519 (Stellar SCP / RFC 8032)
- **Native Hash**: SHA-256 (SCP Ledger) + SHAKE256-512
- **PQC Signatures**: ML-DSA-87 (FIPS 204) + SLH-DSA-SHAKE-256f (FIPS 205) (ML-DSA PK `2592` B, Sig `4627` B; SLH-DSA PK `64` B, Sig `49,856` B)
- **PQC / Sovereign Hash**: SHAKE256-512 (FIPS 202 XOF) (64-byte digest)
- **Bloch Lotus Geometry**: Adonis Cascading Harmonic F#4 (`369.9944227116344 Hz`) across `18D x 20T x 31G x 2^8Q`, Dual-Plane Split-Time 16-Petal Same-Direction Anti-Spin Lotus inside the Unit Bloch Sphere, starting at SE (`315 deg`) and closing on SE (`315 deg`) with designated phase offset `202.5 deg`.
- **Persistence & CGo**: `go_engine/wal_store.go` (`PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL;`) + `go_engine/cgo_bridge.go` (`-tags cgo_rust`) + `go_engine/engine_test.go` (`go test -race -v ./...`).
- **Sandbox Stress Log**: See `stress_test_report.log` included in this archive.

## Local Build & Stress Test
```bash
chmod +x build_and_test.sh
./build_and_test.sh
```
