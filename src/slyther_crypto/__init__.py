"""Benchmark-driven cryptographic library for slyther-analyzer."""

from slyther_crypto import algo_engines, chains, hashes, pqc_engines, registry, stateful_sigs, stellar, token_wrap
from slyther_crypto._native import backend_name
from slyther_crypto.aead import decrypt, encrypt, generate_key
from slyther_crypto.chains import CHAIN_SPECS, ChainPQCEngine
from slyther_crypto.benchmarks import (
    BENCHMARK_SUMMARY,
    CryptoSuite,
    load_signing_benchmarks,
    recommend_suite,
)
from slyther_crypto.kdf import hkdf_sha256, hkdf_sha512, hmac_sha512, verify_hmac_sha512
from slyther_crypto.maturity import MATURITY_TIERS, MaturityTier, get_maturity_tier
from slyther_crypto.pqc import (
    MLDSA87,
    MLKEM1024,
    SLHDSA,
    build_hybrid_dual_sig_transcript,
    combine_dual_kem_secrets,
    dual_sign_and_commit,
    pqc_backend_available,
    verify_dual_signature_commitment,
)
from slyther_crypto.registry import (
    COMPONENT_REGISTRY,
    ComponentSpec,
    get_component,
    instantiate_component,
    list_components,
)
from slyther_crypto.signing import Ed25519Signer, Secp256k1Signer
from slyther_crypto.stellar import (
    StellarPQCSigner,
    is_valid_soroban_contract_id,
    is_valid_stellar_address,
)
from slyther_crypto.seven_word_vault import (
    ImmutableWALVault,
    ReidMethodVault,
    SevenWordPQCVault,
    run_mic_drop_challenge,
    run_reid_method_challenge,
    shamir_reconstruct,
    shamir_split,
)
from slyther_crypto.token_wrap import (
    TokenWrapEnvelope,
    decrypt_token_wrap_note,
    encrypt_token_wrap_note,
    verify_token_wrap,
    wrap_token_payload,
)

__all__ = [
    "BENCHMARK_SUMMARY",
    "COMPONENT_REGISTRY",
    "ComponentSpec",
    "CryptoSuite",
    "Ed25519Signer",
    "ImmutableWALVault",
    "MATURITY_TIERS",
    "MLDSA87",
    "MLKEM1024",
    "MaturityTier",
    "ReidMethodVault",
    "SLHDSA",
    "Secp256k1Signer",
    "SevenWordPQCVault",
    "TokenWrapEnvelope",
    "algo_engines",
    "backend_name",
    "build_hybrid_dual_sig_transcript",
    "combine_dual_kem_secrets",
    "decrypt",
    "decrypt_token_wrap_note",
    "dual_sign_and_commit",
    "encrypt",
    "encrypt_token_wrap_note",
    "generate_key",
    "get_component",
    "get_maturity_tier",
    "hashes",
    "hkdf_sha256",
    "hkdf_sha512",
    "hmac_sha512",
    "instantiate_component",
    "list_components",
    "load_signing_benchmarks",
    "pqc_backend_available",
    "pqc_engines",
    "recommend_suite",
    "registry",
    "run_mic_drop_challenge",
    "run_reid_method_challenge",
    "shamir_reconstruct",
    "shamir_split",
    "stateful_sigs",
    "token_wrap",
    "verify_dual_signature_commitment",
    "verify_hmac_sha512",
    "verify_token_wrap",
    "wrap_token_payload",
]
