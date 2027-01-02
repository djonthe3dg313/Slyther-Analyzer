"""Unified component resource registry for slyther_crypto libraries."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable, Literal

from slyther_crypto.airgapped_verifier import AirGappedChallengeVerifier
from slyther_crypto.algo_engines import UnitNormKernelEngine
from slyther_crypto.chains import CHAIN_SPECS, ChainPQCEngine
from slyther_crypto.hashes import (
    AsconEngine,
    BLAKE2Engine,
    BLAKE3Engine,
    KangarooTwelveEngine,
    Keccak256Engine,
    LegacyHashAuditEngine,
    PoseidonZKEngine,
    RescuePrimeEngine,
    RIPEMD160Engine,
    SHA2Engine,
    SHA3Engine,
    SM3Engine,
)
from slyther_crypto.maturity import MaturityTier, get_maturity_tier
from slyther_crypto.pqc import MLDSA87, MLKEM1024, SLHDSA
from slyther_crypto.pi_pqc import PiPQCBridgeAttestor
from slyther_crypto.pqc_engines import (
    BLSSignatureEngine,
    ClassicMcElieceEngine,
    FalconSignatureEngine,
    MAYOMultivariateEngine,
    MLKEMKyberEngine,
    NTRULatticeEngine,
    RSASignatureEngine,
    SQIsignIsogenyEngine,
)
from slyther_crypto.qkd import QKDBB84Engine
from slyther_crypto.signing import Ed25519Signer, Secp256k1Signer
from slyther_crypto.stateful_sigs import LMSHSSEngine, XMSSEngine
from slyther_crypto.stellar import StellarPQCSigner

ComponentCategory = Literal["pqc", "hash", "stateful_sig", "algo_kernel"]


@dataclass(frozen=True)
class ComponentSpec:
    name: str
    category: ComponentCategory
    maturity: MaturityTier
    backend: str
    description: str
    factory: Callable[..., Any]


def _build_registry() -> dict[str, ComponentSpec]:
    specs = [
        ComponentSpec(
            name="ml-kem-1024",
            category="pqc",
            maturity=get_maturity_tier("ml-kem-1024"),
            backend="native_rust_fips203",
            description="NIST FIPS 203 ML-KEM-1024 key encapsulation",
            factory=lambda: MLKEM1024,
        ),
        ComponentSpec(
            name="ml-dsa-87",
            category="pqc",
            maturity=get_maturity_tier("ml-dsa-87"),
            backend="native_rust_fips204",
            description="NIST FIPS 204 ML-DSA-87 digital signature",
            factory=lambda: MLDSA87,
        ),
        ComponentSpec(
            name="slh-dsa-shake-256f",
            category="pqc",
            maturity=get_maturity_tier("slh-dsa-shake-256f"),
            backend="native_rust_fips205",
            description="NIST FIPS 205 SLH-DSA-SHAKE-256f stateless hash signature",
            factory=lambda: SLHDSA,
        ),
        ComponentSpec(
            name="ascon",
            category="hash",
            maturity=get_maturity_tier("ascon"),
            backend="native_cpp23",
            description="Ascon-Hash and Ascon-128 AEAD (C++23 libslyther_algos.so)",
            factory=AsconEngine,
        ),
        ComponentSpec(
            name="kangarootwelve",
            category="hash",
            maturity=get_maturity_tier("kangarootwelve"),
            backend="native_cpp23",
            description="KangarooTwelve parallel tree hash (C++23/OpenSSL EVP_shake128)",
            factory=KangarooTwelveEngine,
        ),
        ComponentSpec(
            name="rescue-prime",
            category="hash",
            maturity=get_maturity_tier("rescue-prime"),
            backend="native_cpp23",
            description="Rescue-Prime ZK hash over Goldilocks prime field (C++23)",
            factory=RescuePrimeEngine,
        ),
        ComponentSpec(
            name="algo-cg-tss",
            category="algo_kernel",
            maturity=get_maturity_tier("algo-engines"),
            backend="native_cpp23",
            description="Cayley-Grover unit-norm harmonic kernel (C++23)",
            factory=lambda dims=8: UnitNormKernelEngine("algo_cg_tss_cayley_grover", dims=dims),
        ),
        ComponentSpec(
            name="algo-qlta-18d",
            category="algo_kernel",
            maturity=get_maturity_tier("algo-engines"),
            backend="native_cpp23",
            description="QLTA 18D unit-norm attention kernel (C++23)",
            factory=lambda dims=8: UnitNormKernelEngine("algo_qlta_18d_attention", dims=dims),
        ),
        ComponentSpec(
            name="algo-qmc-hmae",
            category="algo_kernel",
            maturity=get_maturity_tier("algo-engines"),
            backend="native_cpp23",
            description="QMC HMAE amplitude kernel (C++23)",
            factory=lambda dims=8: UnitNormKernelEngine("algo_qmc_hmae_amplitude", dims=dims),
        ),
        ComponentSpec(
            name="algo-qsvm-topo",
            category="algo_kernel",
            maturity=get_maturity_tier("algo-engines"),
            backend="native_cpp23",
            description="QSVM topological kernel (C++23)",
            factory=lambda dims=8: UnitNormKernelEngine("algo_qsvm_topological_kernel", dims=dims),
        ),
        ComponentSpec(
            name="algo-syk-culw",
            category="algo_kernel",
            maturity=get_maturity_tier("algo-engines"),
            backend="native_cpp23",
            description="SYK CULW PUF walk kernel (C++23)",
            factory=lambda dims=8: UnitNormKernelEngine("algo_syk_culw_puf_walk", dims=dims),
        ),
        ComponentSpec(
            name="algo-zg-vple",
            category="algo_kernel",
            maturity=get_maturity_tier("algo-engines"),
            backend="native_cpp23",
            description="ZG VPLE eigensolver kernel (C++23)",
            factory=lambda dims=8: UnitNormKernelEngine("algo_zg_vple_eigensolver", dims=dims),
        ),
        ComponentSpec(
            name="algo-qft-syk",
            category="algo_kernel",
            maturity=get_maturity_tier("algo-engines"),
            backend="native_cpp23",
            description="QFT with SYK holographic phase estimation kernel (C++23)",
            factory=lambda dims=8: UnitNormKernelEngine("algo_qft_syk_holographic_phase", dims=dims),
        ),
        ComponentSpec(
            name="algo-qae-vorp",
            category="algo_kernel",
            maturity=get_maturity_tier("algo-engines"),
            backend="native_cpp23",
            description="Variational option & risk pricer kernel (C++23)",
            factory=lambda dims=8: UnitNormKernelEngine("algo_qae_variational_option_pricer", dims=dims),
        ),
        ComponentSpec(
            name="algo-qaoa-zcl",
            category="algo_kernel",
            maturity=get_maturity_tier("algo-engines"),
            backend="native_cpp23",
            description="QAOA with Zeno coherence locking kernel (C++23)",
            factory=lambda dims=8: UnitNormKernelEngine("algo_qaoa_zeno_lattice", dims=dims),
        ),
        ComponentSpec(
            name="algo-qec-sbsd",
            category="algo_kernel",
            maturity=get_maturity_tier("algo-engines"),
            backend="native_cpp23",
            description="Surface code braid syndrome decoder kernel (C++23)",
            factory=lambda dims=8: UnitNormKernelEngine("algo_qec_surface_braid_syndrome", dims=dims),
        ),
        ComponentSpec(
            name="algo-lotus",
            category="algo_kernel",
            maturity=get_maturity_tier("algo-engines"),
            backend="native_cpp23",
            description="Lotus PQC 6-layer 31-gate kernel (C++23)",
            factory=lambda dims=8: UnitNormKernelEngine("algo_lotus_pqc_6layer_31gate_engine", dims=dims),
        ),
        ComponentSpec(
            name="lms-hss",
            category="stateful_sig",
            maturity=get_maturity_tier("lms-hss"),
            backend="native_rust",
            description="Stateful LMS/HSS Merkle signature library (lean Rust libslyther_pqc_extra.so)",
            factory=LMSHSSEngine,
        ),
        ComponentSpec(
            name="xmss",
            category="stateful_sig",
            maturity=get_maturity_tier("xmss"),
            backend="native_rust",
            description="Stateful XMSS WOTS+ Merkle signature library (lean Rust libslyther_pqc_extra.so)",
            factory=XMSSEngine,
        ),
        ComponentSpec(
            name="ml-kem-component",
            category="pqc",
            maturity=get_maturity_tier("ml-kem-reference"),
            backend="native_rust_fips203",
            description="ML-KEM library (delegates ML-KEM-1024 to Rust FIPS 203)",
            factory=MLKEMKyberEngine,
        ),
        ComponentSpec(
            name="ntru-reference",
            category="pqc",
            maturity=get_maturity_tier("ntru-reference"),
            backend="native_rust",
            description="NTRU-701 lattice KEM over Z_8192[x]/(x^701-1) (lean Rust libslyther_pqc_extra.so)",
            factory=NTRULatticeEngine,
        ),
        ComponentSpec(
            name="mayo-reference",
            category="pqc",
            maturity=get_maturity_tier("mayo-reference"),
            backend="native_rust",
            description="MAYO multivariate signature library (lean Rust libslyther_pqc_extra.so)",
            factory=MAYOMultivariateEngine,
        ),
        ComponentSpec(
            name="sqisign-reference",
            category="pqc",
            maturity=get_maturity_tier("sqisign-reference"),
            backend="native_rust",
            description="SQIsign compact signature library (lean Rust libslyther_pqc_extra.so)",
            factory=SQIsignIsogenyEngine,
        ),
        ComponentSpec(
            name="qkd-bb84",
            category="pqc",
            maturity=get_maturity_tier("qkd-bb84"),
            backend="native_rust",
            description="QKD BB84 quantum key distribution protocol library (lean Rust libslyther_pqc_extra.so)",
            factory=QKDBB84Engine,
        ),
        ComponentSpec(
            name="pi-pqc",
            category="pqc",
            maturity=get_maturity_tier("token-wrap"),
            backend="native_rust_fips203_204_205",
            description="Pi Network / Stellar-to-EVM PQPI post-quantum bridge attestor",
            factory=PiPQCBridgeAttestor,
        ),
        ComponentSpec(
            name="stellar-pqc",
            category="pqc",
            maturity=get_maturity_tier("token-wrap"),
            backend="native_ed25519_rust_fips203_204_205",
            description="Stellar & Soroban StrKey + Ed25519 + ML-DSA-87/SLH-DSA hybrid signer",
            factory=StellarPQCSigner,
        ),
        ComponentSpec(name="blake2", category="hash", maturity=get_maturity_tier("blake2"), backend="native_cpp23", description="BLAKE2b/BLAKE2s (OpenSSL 3.x)", factory=BLAKE2Engine),
        ComponentSpec(name="blake3", category="hash", maturity=get_maturity_tier("blake3"), backend="native_rust", description="BLAKE3 parallel tree hash (lean Rust)", factory=BLAKE3Engine),
        ComponentSpec(name="keccak256", category="hash", maturity=get_maturity_tier("keccak256"), backend="native_rust", description="Ethereum/Solidity Keccak-256 (lean Rust)", factory=Keccak256Engine),
        ComponentSpec(name="poseidon", category="hash", maturity=get_maturity_tier("poseidon"), backend="native_cpp23", description="Poseidon ZK Goldilocks hash (C++23)", factory=PoseidonZKEngine),
        ComponentSpec(name="ripemd160", category="hash", maturity=get_maturity_tier("ripemd160"), backend="native_cpp23", description="Bitcoin RIPEMD-160 / HASH160 (C++23)", factory=RIPEMD160Engine),
        ComponentSpec(name="sm3", category="hash", maturity=get_maturity_tier("sm3"), backend="native_cpp23", description="SM3 256-bit hash (OpenSSL 3.x)", factory=SM3Engine),
        ComponentSpec(name="sha2", category="hash", maturity=get_maturity_tier("sha2"), backend="native_cpp23", description="SHA-256/SHA-512 (OpenSSL 3.x)", factory=SHA2Engine),
        ComponentSpec(name="sha3", category="hash", maturity=get_maturity_tier("sha3"), backend="native_cpp23", description="SHA3-256/SHA3-512 (OpenSSL 3.x)", factory=SHA3Engine),
        ComponentSpec(name="legacy-md5-sha1", category="hash", maturity=get_maturity_tier("legacy-md5-sha1"), backend="native_cpp23", description="Legacy MD5/SHA-1 audit-only hash", factory=LegacyHashAuditEngine),
        ComponentSpec(name="bls", category="pqc", maturity=get_maturity_tier("bls"), backend="native_rust", description="BLS12-381 signature library (lean Rust)", factory=BLSSignatureEngine),
        ComponentSpec(name="falcon", category="pqc", maturity=get_maturity_tier("falcon"), backend="native_rust", description="FALCON lattice signature library (lean Rust)", factory=FalconSignatureEngine),
        ComponentSpec(name="mceliece", category="pqc", maturity=get_maturity_tier("mceliece"), backend="native_rust", description="Classic McEliece KEM library (lean Rust)", factory=ClassicMcElieceEngine),
        ComponentSpec(name="rsa", category="pqc", maturity=get_maturity_tier("rsa"), backend="native_cpp23", description="RSA-PSS 2048+ signature library (OpenSSL 3.x)", factory=RSASignatureEngine),
        ComponentSpec(name="ecdsa", category="pqc", maturity=get_maturity_tier("ecdsa"), backend="production_native", description="ECDSA secp256k1 signer", factory=Secp256k1Signer),
        ComponentSpec(name="eddsa", category="pqc", maturity=get_maturity_tier("eddsa"), backend="production_native", description="EdDSA Ed25519 signer", factory=Ed25519Signer),
        ComponentSpec(name="airgapped-verifier", category="pqc", maturity=get_maturity_tier("token-wrap"), backend="native_rust_fips204_205_sqlite_wal", description="Hardened SQ-NET air-gapped challenge-response verifier (PQC + SQLite WAL)", factory=AirGappedChallengeVerifier),
        ComponentSpec(name="qlnn-18d", category="algo_kernel", maturity=get_maturity_tier("algo-engines"), backend="native_numpy_cayley_18x18x12", description="18D x 18G x 12T Holographic Star KGGCUA & Adonis Tensor Engine (v4.0)", factory=lambda: __import__("slyther_crypto.qlnn_18d", fromlist=["Qlnn18x18x12Engine"]).Qlnn18x18x12Engine()),
        ComponentSpec(name="kggcua-18d-star", category="algo_kernel", maturity=get_maturity_tier("algo-engines"), backend="native_numpy_cayley_18d", description="18-Dimensional, 18-Gate KGGCUA Holographic Star Adonis Engine (v3.0)", factory=lambda: __import__("slyther_crypto.qlnn_18d", fromlist=["Kggcua18DStarEngine"]).Kggcua18DStarEngine()),
        ComponentSpec(name="reid-method-vault", category="pqc", maturity=get_maturity_tier("reid-method-vault"), backend="native_rust_fips203_204_205_shamir_wal", description="The Reid Method: 7-Word Mandatory-Brain-Key Post-Quantum Threshold Vault & Mic-Drop Harness", factory=lambda: __import__("slyther_crypto.seven_word_vault", fromlist=["ReidMethodVault"]).ReidMethodVault),
        ComponentSpec(name="qlnn-fsharp-ccw", category="algo_kernel", maturity=get_maturity_tier("algo-engines"), backend="native_numpy_cayley_fsharp_ccw_18x18x12", description="18D x 18G x 12T Harmonic F#4 CCW Adonis Engine with Blind Quadrature Estimator (v4.1)", factory=lambda: __import__("slyther_crypto.qlnn_18d", fromlist=["QlnnFSharpCcwAdonisEngine"]).QlnnFSharpCcwAdonisEngine()),
    ]
    for ticker, cspec in CHAIN_SPECS.items():
        slug = ticker.lower().replace("_", "-")
        specs.append(
            ComponentSpec(
                name=f"chain-{slug}",
                category="pqc",
                maturity=get_maturity_tier("token-wrap"),
                backend="native_rust_fips203_204_205_cpp23",
                description=f"{cspec.name} ({cspec.family}) PQC signer & ML-KEM-1024 backup library",
                factory=lambda t=ticker: ChainPQCEngine(t),
            )
        )
    return {s.name: s for s in specs}


COMPONENT_REGISTRY: dict[str, ComponentSpec] = _build_registry()


def list_components(
    *,
    category: ComponentCategory | None = None,
    maturity: MaturityTier | None = None,
) -> list[ComponentSpec]:
    """List registered slyther_crypto component libraries, optionally filtered."""
    items = list(COMPONENT_REGISTRY.values())
    if category is not None:
        items = [s for s in items if s.category == category]
    if maturity is not None:
        items = [s for s in items if s.maturity == maturity]
    return items


def get_component(name: str) -> ComponentSpec:
    """Look up a registered component spec by name."""
    key = name.lower()
    if key not in COMPONENT_REGISTRY:
        raise ValueError(f"Unknown component in registry: {name}")
    return COMPONENT_REGISTRY[key]


def instantiate_component(name: str, *args: Any, **kwargs: Any) -> Any:
    """Instantiate a registered component library by name."""
    return get_component(name).factory(*args, **kwargs)
