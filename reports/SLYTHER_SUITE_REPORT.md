# Slyther Analyzer & Post-Quantum Crypto Suite — Technical Audit, Benchmark & Test Report

**Generated:** 2026-12-30  
**Repository:** `slyther-analyzer` (local `main`)  
**Scope:** Static Security Scanner (`slyther_analyzer`), Native C++23 & Rust PQC Library (`slyther_crypto`), Multi-Chain Reference Integrations (`60` components), and EVM Token Contracts (`PQNFT`, `PQT`, `PQWETH`, `PQWBTC`)

---

## 1. Executive Summary

`slyther-analyzer` combines a deterministic multi-language static security scanner (SARIF v2.1.0) with a benchmark-driven post-quantum cryptographic suite (`slyther_crypto`) and 1:1 asset-backed EVM token contracts. All core test suites, static audits, native C++23/Rust builds, and live Ethereum Sepolia testnet deployments are verified and passing.

| Metric | Result | Status |
| --- | --- | --- |
| Python Unit & Crypto Tests (`pytest`) | **75 passed, 2 skipped** (`4.11s`) | PASS |
| Foundry Smart Contract & Fuzz Tests (`forge test`) | **18 passed, 0 failed** (`256` fuzz runs/suite) | PASS |
| `slyther-analyzer scan src` | **0 findings** (`verified: true`) | CLEAN |
| `slyther-analyzer integrations` | **60 components**, **0 findings** (SARIF v2.1.0) | CLEAN |
| `slyther-analyzer scan contracts` | **1 low-confidence note** (`SLYTHER-EVM-004` on `PQWETH.withdraw`, guarded by `nonReentrant` + CEI) | REVIEWED |
| Bloch Designers Master Workspace v3 (`run_all.sh`) | **10 / 10 chains** passed Rust, Go `-race`, CGo PQC & SQLite WAL tests | PASS |
| C++23 OpenSSL 3.x Crypto Suite | **7 / 7 modules** compiled (`-std=c++23 -O3 -Wall -Wextra -Werror`) & passed | PASS |

---

## 2. Cryptographic Benchmarks (`slyther_crypto`)

### 2.1 Native C++23 / OpenSSL 3.x Benchmarks (`libslyther_crypto.so`)
| Primitive | Payload | p50 Latency | Throughput | Role in `slyther_crypto` |
| --- | --- | --- | --- | --- |
| **AES-256-GCM** | 64 B / 64 KiB | 1,000 ns / 20,000 ns | **~3,000 MiB/s** (`600k ops/s` @ 64B) | Primary hardware-accelerated AEAD |
| **ChaCha20-Poly1305** | 64 B / 64 KiB | 2,000 ns / 50,000 ns | **~1,000 MiB/s** (`600k ops/s` @ 64B) | Constant-time software AEAD fallback |
| **HKDF-SHA512** | 96 B | 7,000 ns | **~100,000 ops/s** | Default KDF (`recommend_suite()`) |
| **HKDF-SHA256** | 96 B | 10,000 ns | ~70,000 ops/s | 32-byte compatibility KDF |
| **HMAC-SHA512** | 64 B / 64 KiB | 3,000 ns / 100,000 ns | **~200,000 ops/s** (`500 MiB/s` @ 64KiB) | Audit log & message MAC |
| **Dual-KEM Combiner** (`ML-KEM-1024` + `HQC-256`) | 96 B | 7,000 ns | ~100,000 ops/s | Hybrid PQC key derivation |
| **Hybrid Dual-Sig Transcript** (`ML-DSA-87` + `SLH-DSA`) | 185 B | 1,000 ns | ~600,000 ops/s | Canonical SHA-512 dual-header transcript |

### 2.2 Signing Engine Benchmarks (`reports/signing_engines_benchmark.csv`)
| Engine | Sign (µs) | Verify (µs) | Total (µs) | Throughput (ops/s) |
| --- | --- | --- | --- | --- |
| **Ed25519 (EdDSA)** *(Default)* | 72.446 | 242.404 | **314.85** | **3,176.1** |
| **RSA-PSS (2048-bit)** | 1,051.018 | 66.315 | 1,117.333 | 895.0 |
| **Quantum-Cayley (64D)** | 779.927 | 805.115 | 1,585.042 | 630.9 |
| **ECDSA (secp256k1)** *(EVM)* | 918.352 | 844.162 | 1,762.514 | 567.4 |
| **EIP-712 Structured** | 3,355.226 | 3,323.106 | 6,678.333 | 149.7 |

### 2.3 Universal Dual-Header Post-Quantum Wrap (`slyther_crypto.token_wrap`)
- **Multi-Hash Header:** `SHA-512` + `KangarooTwelve` + `Ascon` over `std|chain|contract|recipient|value`
- **Dual PQC Signatures:** Live **FIPS 204 ML-DSA-87** (lattice) + **FIPS 205 SLH-DSA-SHAKE-256f** (stateless hash-based) via Rust `libslyther_pqc.so`
- **On-Chain Commitment:** 64-byte (`PQNFT`) and 32-byte (`PQWETH`, `PQWBTC`) commitments with full off-chain verification (`verify_token_wrap`).

---

## 3. Smart Contract & Foundry Verification

### 3.1 Bytecode Sizes (`optimizer = true`, `optimizer_runs = 200`)
| Contract | Runtime Size | Initcode Size | Role |
| --- | --- | --- | --- |
| `PostQuantumERC20` (`PQT`) | 2,106 B | 2,851 B | Owner-minted ERC-20 |
| `PostQuantumERC721` (`PQNFT`) | 4,645 B | 5,446 B | ERC-721 with on-chain PQC signature/commitment |
| `PostQuantumWETH` (`PQWETH`) | — | — | 1:1 ETH-backed Wrapped Ether + `depositWithDualSig` |
| `PostQuantumWBTC` (`PQWBTC`) | — | — | 1:1 WBTC/cbBTC-backed Wrapped BTC + `depositWithDualSig` |

### 3.2 Foundry Test Suites (`forge test`)
- `PostQuantumTokensTest`: **10 / 10 passed** (including `IERC721Receiver`, `OwnershipTransferred`, and 256 ERC-20 fuzz runs)
- `PostQuantumWETHTest`: **4 / 4 passed** (including 1:1 deposit/withdraw, `depositWithDualSig`, reentrancy revert, and 256 fuzz runs)
- `PostQuantumWBTCTest`: **4 / 4 passed** (including 1:1 WBTC wrap/unwrap, `depositWithDualSig`, and 256 fuzz runs)

---

## 4. Live Ethereum Sepolia Deployments (`Chain ID: 11155111`)

- **Deployer:** `0x8A125A9caB9C212786F241A9bF9d948E014663fB`
- **Trust Wallet Recipient:** `0x1c9ea170a32317a69945ce5f0f4b66e3da2e4b8e`
- **`PostQuantumERC721` (`PQNFT`):** `0x900DD95059D51257E067153331fbe2b24d01984E` (`totalSupply = 3`; Token `#3` minted with 64-byte ML-DSA-87 + SLH-DSA dual-header commitment, tx `0x1650fcbdb7c9a9e0ec8bfd202db45db612cbd6ad4bf12b7e4e37478900c8d0d5`)
- **`PostQuantumERC20` (`PQT`):** `0xe1eb32f448327180167d00d4d01E56D586e94414` (`totalSupply = 2,000 PQT`)
- **`PostQuantumWETH` (`PQWETH`):** `0x4B69a81F37bfd1F386fC71316F993e13cD7457ee` (`0.005 ETH` locked 1:1, wrapped via `depositWithDualSig`, transferred to Trust Wallet, tx `0x77d9f782daaf5735d1e262996a96f1c19ac0713df61e18a810762c308eade0cb`)

---

## 5. Maturity Tiers, Architecture Scope & Pre-Mainnet Checklist

### 5.1 Production Native vs. Reference Prototypes (`slyther_crypto.maturity`)
- **`production_native`:** `AES-256-GCM`, `ChaCha20-Poly1305`, `HKDF-SHA512/256`, `HMAC-SHA512` (OpenSSL 3.x via `libslyther_crypto.so`), `ML-DSA-87` (`fips204`), `SLH-DSA-SHAKE-256f` (`fips205` via `libslyther_pqc.so`), `Ed25519` & `secp256k1` (`cryptography`), and `token_wrap`.
- **`reference_prototype`:** `AsconEngine`, `KangarooTwelveEngine`, `RescuePrimeEngine`, `LMSHSSEngine`, `XMSSEngine`, `MLKEMKyberEngine`, `NTRULatticeEngine`, `MAYOMultivariateEngine`, `SQIsignIsogenyEngine`, and `algo_engines` (pure-Python reference/benchmark implementations, not constant-time FIPS-certified C/Rust).

### 5.2 EVM Layer Security Boundary
`PQWETH`, `PQWBTC`, and `PQNFT` are **PQC-attested 1:1 asset wrappers**: they anchor compact 32/64-byte **ML-DSA-87 + SLH-DSA** commitments on-chain for verifiable off-chain auditability, while Ethereum L1/L2 account transactions (`msg.sender`) remain ECDSA.

### 5.3 Pre-Mainnet Operational Checklist
- [ ] Push `main` to GitHub (`Clearanc3turbo/slyther-analyzer` or `dreid666/slyther-analyzer`) to trigger CI workflows.
- [ ] Rotate any RPC API keys shared during testnet development before Mainnet use.
- [ ] Verify contract sources on Etherscan / Basescan (`forge verify-contract`).
- [ ] Complete an independent third-party Solidity security audit before locking Mainnet TVL.
