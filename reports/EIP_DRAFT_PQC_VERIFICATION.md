---
eip: <to be assigned>
title: Post-Quantum Dual-Signature Precompiles (ML-DSA-87 & SLH-DSA) and Commitment Standard
description: Execution-layer precompiles for FIPS 204 (ML-DSA-87) and FIPS 205 (SLH-DSA) verification plus canonical SHA-512 dual-header commitments.
author: Daniel James Reid (@Clearanc3turbo / @dreid666)
discussions-to: <https://ethereum-magicians.org/t/...>
status: Draft
type: Standards Track
category: Core
created: 2026-12-30
---

## Abstract

This proposal introduces two execution-layer precompiled contracts for post-quantum signature verification—**FIPS 204 (`ML-DSA-87`)** and **FIPS 205 (`SLH-DSA-SHAKE-256f`)**—and standardizes a compact 64-byte **SHA-512 dual-header commitment** format (`0x...`) for account abstraction (`EIP-4337` / `EIP-7702`) and 1:1 asset-backed wrappers (`PQWETH`, `PQWBTC`, `PQNFT`).

## Motivation

Ethereum accounts and smart-contract authorizations currently rely on `secp256k1` ECDSA (`ecrecover` precompile `0x01`), which is vulnerable to Shor's algorithm on a fault-tolerant quantum computer. Verifying lattice-based (`ML-DSA-87`, ~4,627 B signature) or stateless hash-based (`SLH-DSA`, ~49,856 B signature) algorithms directly in EVM bytecode is gas-prohibitive. Native precompiles allow smart-contract wallets and token wrappers to enforce real post-quantum verification on-chain at practical gas cost.

## Specification

### 1. Precompiled Contracts (Proposed Addresses)

| Precompile | Algorithm | Standard | Input Encoding | Output |
| --- | --- | --- | --- | --- |
| `0x...10` (TBD) | `ML-DSA-87` Verify | NIST FIPS 204 | `pk (2592 B) \|\| msg_len (32 B) \|\| msg \|\| sig (4627 B)` | `0x01` (32-byte word) if valid, `0x00` otherwise |
| `0x...11` (TBD) | `SLH-DSA-SHAKE-256f` Verify | NIST FIPS 205 | `pk (64 B) \|\| msg_len (32 B) \|\| msg \|\| sig (49856 B)` | `0x01` (32-byte word) if valid, `0x00` otherwise |

*(Exact precompile addresses and gas schedules are to be finalized with AllCoreDevs / execution client benchmarks.)*

### 2. Canonical Dual-Header Transcript & Commitment

For hybrid lattice + hash-based authorization, the signed message `M` is the 64-byte SHA-512 digest:

```text
M = SHA-512(
  "SLYTHER_PQC_HYBRID_SIG_MLDSA87_SLHDSA_V1" ||
  uint32_be(len(header))            || header ||
  uint32_be(len(nonce))             || nonce ||
  uint32_be(len(lane_key_digest))   || lane_key_digest ||
  uint32_be(len(ciphertext_digest)) || ciphertext_digest
)
```

Where `header` binds `std`, `chain_id`, `contract`, `recipient`, and `value`, and `lane_key_digest` / `ciphertext_digest` incorporate `KangarooTwelve` and `Ascon` header digests.

Compact on-chain commitment (for event logging and `bytes32` / `bytes` storage):

```text
commitment64 = SHA-512("SLYTHER_DUAL_COMMIT_V1" || M || sig_mldsa87 || sig_slhdsa)
```

## Rationale

- **Dual-family defense:** Combining **ML-DSA-87** (module-lattice) with **SLH-DSA** (stateless hash-based) ensures security holds unless *both* lattice and hash-based assumptions fail.
- **Account Abstraction compatibility:** Smart-contract accounts (`EIP-4337` / `EIP-7702`) can call the proposed precompiles inside `validateUserOp` without requiring an immediate hard-fork replacement of all EOAs.

## Backwards Compatibility

Additive only; existing `ecrecover` (`0x01`) and ECDSA transactions remain unchanged.

## Reference Implementation & Measured Benchmarks

Working native implementations, Solidity wrappers, and test suites are maintained in `slyther-analyzer`:

- **Rust PQC C-ABI (`fips203`, `fips204`, `fips205`):** `native/slyther_pqc/src/lib.rs`
- **C++23 / OpenSSL 3.x (`AES-256-GCM`, `HKDF-SHA512`, `HMAC-SHA512`):** `native/slyther_crypto/slyther_crypto.cpp`
- **Python Dual-Header Token Wrap:** `src/slyther_crypto/token_wrap.py`, `src/slyther_crypto/pqc.py`
- **Solidity Wrappers & Tests (`forge test`: 18/18 passed):** `contracts/PostQuantumWETH.sol`, `contracts/PostQuantumWBTC.sol`, `contracts/PostQuantumERC721.sol`
- **Python Test Suite (`pytest`: 77 passed, 2 skipped):** `tests/test_slyther_crypto.py`
- **Sepolia Testnet Proof (`Chain ID: 11155111`):**
  - `PostQuantumWETH`: `0x4B69a81F37bfd1F386fC71316F993e13cD7457ee`
  - `PostQuantumERC721`: `0x900DD95059D51257E067153331fbe2b24d01984E`

## Security Considerations

1. **Gas-schedule DoS prevention:** `SLH-DSA-SHAKE-256f` signatures (~49.8 KB) and verification hashing must be priced accurately in execution client benchmarks so precompile calls cannot underprice CPU/calldata resources.
2. **State & Reentrancy:** Asset-backed wrappers (`PQWETH`, `PQWBTC`) enforce Checks-Effects-Interactions ordering and reentrancy guards on `withdraw()`.
3. **Transition boundary:** Until precompiles are active on L1/L2, contracts using `depositWithDualSig` record PQC commitments for off-chain verification while EVM account transactions remain ECDSA.

## Copyright

Copyright and related rights waived via [CC0](https://creativecommons.org/publicdomain/zero/1.0/).
