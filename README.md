# Slyther Analyzer & Slyther Crypto

**Multi-chain smart-contract static security analyzer (SARIF v2.1.0), native Rust FIPS 203/204/205 post-quantum cryptography library, and sub-100 ns C++23 zero-copy `/dev/shm` telemetry suite.**

- **Multi-Chain Static Security & CI/CD:** Scans EVM/Solidity, Vyper, Stellar/Soroban, Solana/Anchor, Bitcoin/UTXO, Move, Cardano, TON, Starknet/Cairo, and Cosmos/CosmWasm; emits SARIF v2.1.0 for GitHub Code Scanning and audits **77** isolated reference integrations.
- **Native Rust Post-Quantum Cryptography (`libslyther_pqc.so`):** Live **ML-KEM-1024** (FIPS 203), **ML-DSA-87** & thread-safe `OnceLock` **ML-DSA-65** (FIPS 204), and **SLH-DSA** (FIPS 205), plus **58** registered cryptographic components (including **The Reid Method** 7-word mandatory-brain-key PQC threshold vault, BLAKE3, Keccak-256, BLS12-381, FALCON, Classic McEliece, Poseidon, 12-chain PQC signers, and SQLite WAL air-gapped verification).
- **The Reid Method (`reid-demo`):** Pure 7-words-only anchor with **Backend `18G` Cayley Gate Guardians** (`G00..G17` F♯₄ CCW, zero Shamir, zero local shares), **Zero-Lockout 6-Stage Harmonic Fractal Tarpit** (`B♭₄ → D₅ → F₅ → G♯₅ → F♯₄ → C♯₅` alternating CW/CCW), publicly viewable dual-signed ledger (`PublicChainLedger`), live Rust FIPS 203/204/205 keys, and SQLite WAL Merkle auditing.
- **Zero-Copy C++23 IPC & Self-Healing Gate:** Lock-free `alignas(64)` SPSC ring buffer + cross-process `MAP_SHARED` `/dev/shm` `FUTEX_WAIT`/`FUTEX_WAKE` pipeline and `AutonomousHealer` (`-std=c++23 -O3 -Wall -Wextra -Werror`).

## Verified Benchmarks & Status

| Metric | Measured Result | Notes |
|---|---|---|
| Test Suite (`pytest`) | **99 passed, 1 skipped** | Includes 6-stage fractal stress test, Reid Method, `OnceLock` & `/dev/shm` soak |
| Static Self-Scan (`src/`) | **0 findings** (`exit_code: 0`) | Verified across `src/` and all **77** `integrations/` |
| The Reid Method (`reid-demo`) | **4/4 attacks `BLOCKED`**, recovery `VERIFIED` | 4-of-7 public words, `0` bits leaked, `0` lockout, `1,548.83 ns/op` 6-stage tarpit *(nodes simulated in-process; crypto live)* |
| C++23 SPSC Ring Buffer | **13.32 Mops/sec**, **36.96 ns p99** | 500,000 iterations @ 2.300 GHz TSC (`< 2,500 ns` budget) |
| Live `/dev/shm` Soak | **29.60 Mframes/sec**, **0 seq errors** | 250,000 18D frames across two OS processes (`seq_cst` futex) |
| 18D KGGCUA / `v4.1` F#₄ CCW | **Fidelity 1.0**, **unitarity ≤ 4.44e-16** | Exact sub-tick Cayley (`2.22e-15` comp err), blind `atan2` phase est. & 100 MHz cycle-budget simulation |

## 60-Second Quickstart

```bash
# 1. Build native Rust FIPS 203/204/205 FFI & C++23 zero-copy IPC binaries
cargo build --release --manifest-path native/slyther_pqc/Cargo.toml
make -C native/slyther_qlnn

# 2. Run full test suite & static security scan
PYTHONPATH=src python3 -m pytest -q
PYTHONPATH=src python3 -m slyther_analyzer scan src --format sarif --output results.sarif

# 3. Run The Reid Method mic-drop red-team challenge & inspect components
PYTHONPATH=src python3 -m slyther_analyzer reid-demo
PYTHONPATH=src python3 -m slyther_analyzer components --category algo_kernel

# 4. Run 18D KGGCUA (v3/v4/v4.1 F#4 CCW) simulation & C++23 healer gate
PYTHONPATH=src python3 -m slyther_analyzer qlnn --mode all
PYTHONPATH=src python3 -m slyther_analyzer heal native/slyther_qlnn --build-cmd make -C native/slyther_qlnn

# 5. Run C++23 SPSC ring-buffer latency benchmark
./native/slyther_qlnn/kagome_spsc_bench
```

## Install & Run (PyPI / CLI)

```bash
pip install slyther-analyzer
slyther-analyzer scan benchmarks --format sarif --output results.sarif
# Optional production-only scan
slyther-analyzer scan . --exclude-tests --format sarif --output production.sarif
pytest
```

For MCP support:

```bash
pip install "slyther-analyzer[mcp]"
```

Python 3.10 through 3.14 are supported and tested runtimes. The CLI uses exit code `0`
for a clean scan, `1` when findings are present, and `2` for invalid targets.
Directory scans include tests, fixtures, and benchmarks by default, preserving the
original full-tree coverage. Use `--exclude-tests` for a production-only scan. Rules
cover Solidity, Go, Python, Rust, JavaScript, and TypeScript. Findings are heuristic
review candidates, not proof of exploitability.
Findings in test, fixture, and benchmark paths remain visible but are reported as
low-confidence notes rather than production-severity warnings.
The analyzer also flags raw Solidity value transfers for reentrancy-wrapper review
and wildcard network binds for authentication/firewall review. It reports these
patterns; it does not rewrite contracts or secure a running node or network.

## GitHub Actions Agent

Use the repository as an agent in pull requests or pushes:

```yaml
- uses: Clearanc3turbo/slyther-analyzer@main
  with:
    target: .
    output: slyther-analyzer.sarif
    include-tests: true # Optional: scan tests, fixtures, benchmarks, and testdata
```

The agent scans changed source files on pull requests, writes a GitHub Step Summary,
publishes workflow annotations, and returns the SARIF path plus finding count as outputs.
On each push, the repository workflow uploads the SARIF results and a detailed JSONL
audit log as downloadable artifacts. The MCP test dependency is installed in CI so its
integration test runs rather than being skipped.

## MCP Agent

Install the MCP extra, then use the server from VS Code or another MCP client:

```bash
pip install -e ".[mcp]"
slyther-analyzer-mcp
```

VS Code discovers the workspace server from `.vscode/mcp.json`. The server exposes
`scan_target`, `scan_changed_files`, and `agent_status` tools.

## Verified audit logging

All CLI, GitHub Agent, and MCP scan operations write structured JSON audit records.
Set `SLYTHER_AUDIT_LOG=/path/to/audit.jsonl`, or pass `--log-file` to a CLI command:

```bash
slyther-analyzer scan benchmarks --log-file audit.jsonl
slyther-analyzer agent benchmarks --log-file audit.jsonl
```

Records include UTC timestamps, operation/status, target and output SHA-256 hashes,
finding counts, and a `verified` success marker.

## Local webhook ledger foundation

The optional local foundation for the AegisHeal CI roadmap verifies GitHub's
`X-Hub-Signature-256` header before recording a delivery. It uses a persistent
SQLite database in WAL mode, rejects reused delivery IDs with different content,
and verifies a SHA-256 hash chain over the stored payloads:

```python
from slyther_analyzer.webhook_ledger import SQLiteWebhookLedger

ledger = SQLiteWebhookLedger("aegisheal-webhooks.sqlite3", secret)
is_new = ledger.accept_delivery(
    delivery_id,
    event_type,
    raw_request_body,
    signature_header,
)
ledger.verify_chain()
```

This is a storage and verification library only; it does not start an HTTP server,
exchange GitHub tokens, or publish changes. Keep the webhook secret outside the
repository and the ledger file on persistent local storage.
## Post-quantum ERC-721 mint

The `contracts/PostQuantumERC721.sol` contract provides owner-controlled ERC-721
minting and stores an externally generated SPHINCS+ signature on-chain for each
token. `metadata/post-quantum.json` is the fixed metadata document used by the
contract.

Deployment and minting use Foundry and require a Sepolia RPC URL plus an account
private key supplied through environment variables; private keys are never written
to repository files:

```bash
SEPOLIA_RPC_URL=https://ethereum-sepolia.example \
DEPLOYER_PRIVATE_KEY="$DEPLOYER_PRIVATE_KEY" \
RECIPIENT=0x0000000000000000000000000000000000000000 \
METADATA_URI=https://example.com/post-quantum.json \
SPHINCS_SIGNATURE_HEX=0x00 \
CONTRACT_ADDRESS=0x0000000000000000000000000000000000 \
./scripts/mint-post-quantum.sh
```

Do not use the placeholder recipient or signature values. Generate a real
SPHINCS+ signature off-chain, publish real metadata, and set `CONTRACT_ADDRESS`
after deployment. Omit `CONTRACT_ADDRESS` on the first run to deploy the contract.

## Layout

- `src/slyther_analyzer/` — CLI entry point, heuristic rule scanner, and SARIF v2.1.0 emitter.
- `benchmarks/` — Synthetic EVM and Cosmos benchmark fixtures and expected results.
- `action.yml` and `.github/workflows/slyther-analyzer.yml` — GitHub Action and PR scanning workflow.
- `tests/` — Regression tests for benchmark detection, SARIF structure, and CLI exit codes.
- `integrations/` — Manifest-driven reference integration control plane; audit all registered components with `slyther-analyzer integrations`. See [integrations/README.md](integrations/README.md).

## License

MIT License

Copyright (c) 2026 Daniel James Reid
