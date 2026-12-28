# QFFRF Engine Combo 1: ML-DSA-65 (FIPS 204) + SHA-512 (FIPS 180-4)

- **Signature Type**: ML-DSA-65 (Public Key: 1,952 bytes, Secret Key: 4,032 bytes, Signature: 3,309 bytes)
- **Hash Type**: SHA-512 (64-byte digest, NIST FIPS 180-4)
- **Header Magic**: Dual-locked `0x52454944` ('REID') ^ `0x51505546` ('QPUF') ^ `hw_entropy[0]`
- **Interlock Flags**: `0x00000001` (OPERATIONAL_OK), `0x00000002` (QUARANTINE_LOCK)
- **IPC / State**: Zero `/dev/shm`, zero futexes, in-process `std::sync::OnceLock` (Rust) & `sync.Mutex` (Go)
