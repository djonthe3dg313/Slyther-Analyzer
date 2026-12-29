# Integrated Reference Architecture

These are independent reference bundles supplied for this repository. They are
registered in [manifest.json](manifest.json) and audited through one shared
control plane. The analyzer reads the manifest, scans each registered component
with the same rule engine, and emits a component inventory plus JSON or SARIF
findings:

```bash
slyther-analyzer integrations
slyther-analyzer integrations integrations/manifest.json --format sarif \
  --output integrations-report.sarif
```

The shared flow is:

```text
Reference bundles -> manifest/catalog -> Slyther static analyzer -> JSON/SARIF -> human review
```

This integrates the artifacts for cataloging and consistent security review. It
does not merge their separate runtimes, ledgers, cryptographic assumptions, or
network interfaces into a transaction-processing service.

| Directory | Contents |
| --- | --- |
| `sqbtc-multi-rail/` | Multi-rail Python prototype, source notes, and exchange-readiness roadmap. |
| `sq-net-sovereign/` | 36-limb Python/C++/Rust references, local minting ledger and Solidity guard skeleton, and wallet-key derivation demo. |
| `sqbtc-rust-go-stack-v3/` | Earlier Rust/Go/Python SQBTC stack generation. |
| `sqbtc-rust-go-stack-classical-v6/` | Later classical Rust/Go/Python stack generation, retained separately for comparison. |
| `pi-harmonic-adonis-standalone/` | Earlier standalone `.pi` sandbox and its own notes. |
| `pi-harmonic-adonis-rail-v2/` | Pi v2 rail implementation and manifest. The separately supplied `.py` attachment is byte-identical and is stored once. |
| `sqsp-hqca-64sqsa-userspace/` | Rust/Python userspace pipeline and its manifest. |
| `aes_256_gcm/` | AES-256-GCM C++ reference, forbidden-token Python scanner, and benchmark/build logs. |
| `bloch_designer_ada/` | Bloch Designer ADA Rust/Go engine, C header, WAL store, and stress-test log. |
| `bloch_designer_bnb/` | Bloch Designer BNB Rust/Go engine, C header, WAL store, and stress-test log. |
| `bloch_designer_btc/` | Bloch Designer BTC Rust/Go engine, C header, WAL store, and stress-test log. |
| `bloch_designer_doge/` | Bloch Designer DOGE Rust/Go engine, C header, WAL store, and stress-test log. |
| `bloch_designer_eth/` | Bloch Designer ETH Rust/Go engine, C header, WAL store, and stress-test log. |
| `bloch_designer_ltc/` | Bloch Designer LTC Rust/Go engine, C header, WAL store, and stress-test log. |
| `bloch_designer_pi/` | Bloch Designer PI Rust/Go engine, C header, WAL store, and stress-test log. |
| `bloch_designer_sol/` | Bloch Designer SOL Rust/Go engine, C header, WAL store, and stress-test log. |
| `bloch_designer_xrp/` | Bloch Designer XRP Rust/Go engine, C header, WAL store, and stress-test log. |
| `bloch_designers_master_workspace/` | Master workspace v3 uniting all 9 Bloch Designer chain engines, `run_all.sh`, and `forbidden_token_remediator.py`. |
| `bloch_forbidden_token_remediator/` | Standalone Python forbidden-token remediator tool (upgraded to v3 script). |
| `chacha20_poly1305/` | ChaCha20-Poly1305 C++ reference, forbidden-token scanner, and benchmark/build logs. |
| `dual_kem_mlkem1024_hqc256/` | Dual KEM (ML-KEM-1024 + HQC-256) C++ reference, forbidden-token scanner, and logs. |
| `hkdf_sha256/` | HKDF-SHA256 C++ reference, forbidden-token scanner, and benchmark/build logs. |
| `hkdf_sha512/` | HKDF-SHA512 C++ reference, forbidden-token scanner, and benchmark/build logs. |
| `hmac_sha512/` | HMAC-SHA512 C++ reference, forbidden-token scanner, and benchmark/build logs. |
| `hybrid_dual_sig_mldsa87_slhdsa/` | Hybrid Dual Signature (ML-DSA-87 + SLH-DSA) C++ reference, forbidden-token scanner, and logs. |
| `hybrid_key_exchange_engine/` | Hybrid Key Exchange Engine v2 (ML-KEM + classical) Python reference and tests. |
| `hybrid_pqc_classical_encryption_engine/` | Hybrid PQC + Classical Encryption Engine v2 Python reference and tests. |
| `mayo_multivariate_signature_engine/` | MAYO Multivariate Signature Engine v2 Python reference and tests. |
| `puf_qpuf_sovereign_core_framework_v7/` | PUF/QPUF Sovereign Core Framework v7 (C++23, Rust, Python, SQL schema/DB). |
| `qffrf_mldsa65_sha512/` | QFFRF ML-DSA-65 + SHA-512 Rust/Go engine and C header. |
| `qffrf_slhdsa_sha3_512/` | QFFRF SLH-DSA + SHA3-512 Rust/Go engine and C header. |
| `sqisign_isogeny_signature_engine/` | SQIsign Isogeny Signature Engine v2 Python reference and tests. |
| `combo_dual_core_stack_perfect100/` | Dual-core pipeline (Lotus PQC 6-layer 31-gate + QLNN Adonis hashing/signing). |
| `combo_triple_eigensolver_perfect100/` | Triple eigensolver pipeline (Lotus PQC + VPLE + QLNN Adonis). |
| `combo_triple_sovereign_stack_perfect100/` | Triple sovereign pipeline (HMAE + Lotus PQC + QLNN Adonis). |
| `algo_lotus_pqc_6layer_31gate_engine/` | Lotus PQC 6-layer 31-gate engine, ML-DSA-87 core, and benchmark harness. |
| `algo_qae_variational_option_pricer/` | QAE variational option pricer engine and benchmark results. |
| `algo_qaoa_zeno_lattice/` | QAOA Zeno lattice engine and benchmark results. |
| `algo_qec_surface_braid_syndrome/` | QEC surface braid syndrome engine and benchmark results. |
| `combo_quad_sovereign_defense/` | Quad sovereign defense engine and benchmark results. |
| `combo_star_defense_stack_996/` | Star defense stack 996 pipeline (`pipeline_runner.py`, KGGCUA star lattice, Lotus PQC, QLNN Adonis). |
| `dilithium_mldsa_signature_engine/` | Dilithium / ML-DSA signature engine and tests. |
| `kangarootwelve_parallel_hash_engine/` | KangarooTwelve parallel hash engine and tests. |
| `lms_hss_hash_signature_engine/` | LMS/HSS hash-based signature engine and tests. |
| `sovereign_stack_v7_certified/` | Sovereign Stack v7 Certified (C++23 harness, Go gateway, Python spectral, Rust `no_std`). |
| `ascon_lightweight_hash_engine/` | Ascon lightweight hash engine and tests. |
| `chacha20_poly1305_pqc_symmetric_engine/` | ChaCha20-Poly1305 PQC symmetric engine and tests. |
| `combo_syk_monte_carlo_vault/` | Combo SYK Monte Carlo vault engine and benchmark results. |
| `combo_zeno_grover_fault_tolerant/` | Combo Zeno Grover fault-tolerant engine and benchmark results. |
| `ntru_lattice_encryption_engine/` | NTRU lattice encryption engine and tests. |
| `rescue_prime_zk_hash_engine/` | Rescue-Prime ZK hash engine and tests. |
| `xmss_hash_signature_engine/` | XMSS hash-based signature engine and tests. |
| `algo_cg_tss_cayley_grover/` | CG-TSS Cayley Grover search engine and benchmark results. |
| `algo_qlta_18d_attention/` | QLTA 18D attention engine and benchmark results. |
| `algo_qmc_hmae_amplitude/` | QMC HMAE amplitude engine and benchmark results. |
| `algo_qsvm_topological_kernel/` | QSVM topological kernel engine and benchmark results. |
| `algo_syk_culw_puf_walk/` | SYK CULW PUF walk engine and benchmark results. |
| `algo_zg_vple_eigensolver/` | ZG VPLE eigensolver engine and benchmark results. |
| `mlkem_kyber_encryption_engine/` | ML-KEM / Kyber encryption engine and tests. |

Each bundle retains its internal file layout and documentation. The two SQBTC
stack versions are intentionally not merged because their interfaces and
implementations differ. Their registered `reference_only` status means the
orchestrator statically inspects their source; it does not import Python modules,
build Rust or Go, start HTTP services, access their ledgers, or execute scripts.

## Safety and verification boundary

These are experimental prototypes, not production wallet, custody, cryptography,
or token-issuance implementations. In particular, the wallet demo derives and
prints key material from a fixed demonstration input; never use it with real
funds, secrets, or production credentials. The local minter is not a production
on-chain issuance system. Other bundles include build scripts, shared-memory
components, and HTTP handlers; review those files before running or building
them. Nothing in this directory is automatically executed.

The analyzer inspects supported source files here, but its heuristic findings
are review candidates and do not establish that a bundle is safe or secure.
Transaction dispatch, external network access, and key-material access are
explicitly outside the shared control plane. Components must undergo independent
cryptographic, operational, and product review before any separate deployment.
