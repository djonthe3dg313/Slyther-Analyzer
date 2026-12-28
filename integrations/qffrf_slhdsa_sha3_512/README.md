# QFFRF Engine Combo 3: SLH-DSA (FIPS 205) + SHA3-512 (FIPS 202)

- **Signature Type**: SLH-DSA-SHAKE-256f (stateless hash-based post-quantum backup)
- **Hash Type**: SHA3-512 (64-byte digest, NIST FIPS 202)
- **Header Magic**: Dual-locked `0x52454944` ('REID') ^ `0x51505546` ('QPUF') ^ `hw_entropy[0]`
- **IPC / State**: Zero `/dev/shm`, zero futexes
