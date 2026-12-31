# Ecosystem Grant Application — Slyther-Analyzer & Post-Quantum EVM Token Suite

> **Ready for submission to:** Ethereum Foundation Ecosystem Support Program (`esp.ethereum.foundation`), Base Builder Grants, Optimism Grants, or Arbitrum Foundation Grants.

---

## 1. Project Overview

- **Project Name:** Slyther-Analyzer & `slyther_crypto` (Post-Quantum EVM Security & 1:1 Wrapped Token Suite)
- **Repository:** `https://github.com/djonthe3dg313/Slyther-Analyzer`
- **Category:** Security Tooling, Post-Quantum Cryptography (PQC), Developer Infrastructure, Token Standards
- **Applicant Name:** Daniel James Reid
- **Contact Email:** `d.j.reid4137@gmail.com` / `djonthecutting3dge@gmail.com`
- **Phone:** `38533333225`
- **Payout / Grant Wallet (Ethereum Mainnet & EVM L2s):** `0xef661469dfbb32b04195aa124f9c9e0e9bcc188f` *(Rabby self-custody wallet)*

### One-Sentence Summary
An open-source smart-contract security analyzer (`slyther-analyzer`), native NIST-aligned post-quantum cryptographic suite (`slyther_crypto` in C++23 & Rust), and 1:1 asset-backed EVM wrapper contracts (`PQWETH`, `PQWBTC`, `PQUSDT`) with dual-header PQC commitments and encrypted audit notes—already live and verified on Ethereum Sepolia and Hoodi testnets.

---

## 2. Problem Statement

1. **Harvest-Now, Decrypt-Later & Quantum Threat to EVM Assets:** Ethereum L1/L2 accounts and ERC-20/ERC-721 workflows rely on secp256k1 ECDSA. While protocol-level PQC account abstraction and precompiles are being researched, developers currently lack end-to-end tooling to bind on-chain token custody and off-chain audit trails to standardized NIST PQC signatures (`ML-DSA-87`, `SLH-DSA`) and KEMs (`ML-KEM-1024`).
2. **Fragmented Security & PQC Tooling:** Smart-contract static analyzers rarely integrate cryptographic attestation of their own audit logs (`.sarif`, `audit.jsonl`) or benchmarked PQC primitives in one cohesive developer workflow.

---

## 3. What We Have Already Built (Verified Working State)

Unlike early-stage proposals, the core engineering stack is built, tested, and deployed on public Ethereum testnets:

### A. `slyther-analyzer` & `slyther_crypto` Suite
- **60 Integrated Components:** Indexed in `integrations/manifest.json` and scanned cleanly (`0` findings in SARIF verification).
- **Native C++23 / OpenSSL 3.x Library (`libslyther_crypto.so`):** `AES-256-GCM`, `ChaCha20-Poly1305`, `HKDF-SHA256`, `HKDF-SHA512`, `HMAC-SHA512`, and dual-KEM combiner.
- **Native Rust PQC C-ABI Library (`libslyther_pqc.so`):** Live FIPS 203 (`ML-KEM-1024`), FIPS 204 (`ML-DSA-87`), and FIPS 205 (`SLH-DSA-SHAKE-256f`) keygen, signing, verification, and encapsulation.
- **Cryptographic Audit Attestation:** `slyther-analyzer` signs audit logs (`audit.jsonl`) and `.sarif` outputs using `Ed25519`, `HMAC-SHA512`, and `ML-DSA-87`.
- **Test Coverage:** `79 passed, 2 skipped` Python tests (`pytest`) and `22 passed, 0 failed` Foundry fuzz/unit tests (`forge test`, 256 fuzz runs each).

### B. 1:1 Asset-Backed EVM Contracts & Protocol Proposal
- **Contracts Implemented:**
  - `PostQuantumERC721.sol` (PQC-committed NFT with `IERC721Receiver` & `OwnershipTransferred`)
  - `PostQuantumERC20.sol`
  - `PostQuantumWETH.sol` (`PQWETH` — 1:1 ETH-backed, `depositWithDualSig`, `nonReentrant`)
  - `PostQuantumWBTC.sol` (`PQWBTC` — 1:1 8-decimal BTC-backed)
  - `PostQuantumUSDT.sol` (`PQUSDT` — 1:1 6-decimal USDT-backed supporting non-standard `void`-returning `transfer` and `ML-KEM-1024 + AES-256-GCM` `depositWithEncryptedNote`)
- **Draft EIP:** `reports/EIP_DRAFT_PQC_VERIFICATION.md` outlining standardized on-chain PQC commitment & verification interfaces.

### C. Live Testnet Deployments (Publicly Verifiable)
**Ethereum Hoodi Testnet (`Chain ID: 560048`):**
- **`PQWETH`:** [`0x900DD95059D51257E067153331fbe2b24d01984E`](https://hoodi.etherscan.io/address/0x900DD95059D51257E067153331fbe2b24d01984E) — `0.05 PQWETH` backed 1:1 by `0.05` Hoodi ETH
- **`PQWBTC`:** [`0x0F28D97f6cEef8fC29aA33Ee06701dfeE30F1CA7`](https://hoodi.etherscan.io/address/0x0F28D97f6cEef8fC29aA33Ee06701dfeE30F1CA7) — `1.0 PQWBTC` backed 1:1 by `MockWBTC` (`0xA12456969B50660e6586ECd4C0a1ac1c86Ff84b8`)
- **`PQUSDT`:** [`0x8E9E5B8Ba4dbBdCdb5273bC44dACFfdAE35863a4`](https://hoodi.etherscan.io/address/0x8E9E5B8Ba4dbBdCdb5273bC44dACFfdAE35863a4) — `1,000 PQUSDT` backed 1:1 by `NonStandardMockUSDT` (`0xE635a39db519BC706a44157895e1f922DA325e00`) with a 1,679-byte `ML-KEM-1024 + AES-256-GCM` encrypted wrap note (`tx: 0x8c82e69f32ccc088536abd3a4f02fdc2aba3cbe76940e4a9b1a943e4eff98978`)

**Ethereum Sepolia Testnet (`Chain ID: 11155111`):**
- `PostQuantumERC721`: `0x900DD95059D51257E067153331fbe2b24d01984E`
- `PostQuantumERC20`: `0xe1eb32f448327180167d00d4d01E56D586e94414`
- `PostQuantumWETH`: `0x4B69a81F37bfd1F386fC71316F993e13cD7457ee`

*(Transparency note: On L1/L2 today, transaction `msg.sender` remains ECDSA while the contracts anchor dual-header PQC commitments and `ML-KEM-1024` encrypted notes on-chain; full native signature verification on-chain is the target of our Draft EIP and Milestone 2–3 work.)*

---

## 4. Proposed Milestones & Budget

**Requested Grant Amount:** **$25,000 USD** (Ethereum Foundation ESP Small/Standard Grant) or **$5,000 USD** (L2 Builder Micro-Grant, e.g., Base / Arbitrum)

1. **Milestone 1 — Mainnet/L2 Deployment & Block Explorer Verification (25% — $6,250 / $1,250)**
   - Verify all contract sources (`PQWETH`, `PQWBTC`, `PQUSDT`) on Etherscan/Basescan.
   - Deploy `PQWETH`, `PQWBTC` (backed by canonical WBTC), and `PQUSDT` (backed by canonical USDT) on an Ethereum L2 Mainnet (Base / Arbitrum) and/or Ethereum L1 Mainnet.
   - Publish reproducible deployment & verification scripts.
2. **Milestone 2 — Formal Security Audit & EIP Submission (40% — $10,000 / $2,000)**
   - Conduct an independent smart-contract security review of the 1:1 vault contracts (`nonReentrant`, fee-on-transfer/non-standard ERC-20 handling, commitment replay protection).
   - Submit and iterate on the Draft EIP (`EIP_DRAFT_PQC_VERIFICATION.md`) in the Ethereum Magicians / EIPs repository.
3. **Milestone 3 — Open-Source CLI, CI & Developer SDK Release (35% — $8,750 / $1,750)**
   - Publish `slyther-analyzer` + `slyther_crypto` wheels/Docker images with prebuilt `libslyther_crypto.so` and `libslyther_pqc.so`.
   - Provide a 1-command CLI/API for any EVM project to generate PQC-attested `.sarif` security reports and 1:1 PQC-committed token wraps.

---

## 5. Where to Submit
1. **Ethereum Foundation ESP (Small & Standard Grants):** `https://esp.ethereum.foundation/applicants`
2. **Base Builder Grants:** `https://paragraph.xyz/@grants.base.eth` / `base.org/builders`
3. **Optimism Grants / Retro Funding:** `https://app.optimism.io/retropgf`
4. **Gitcoin Grants:** `https://grants.gitcoin.co`
