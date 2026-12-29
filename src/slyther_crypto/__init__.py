"""Benchmark-driven cryptographic library for slyther-analyzer."""

from slyther_crypto._native import backend_name
from slyther_crypto.aead import decrypt, encrypt, generate_key
from slyther_crypto.benchmarks import (
    BENCHMARK_SUMMARY,
    CryptoSuite,
    load_signing_benchmarks,
    recommend_suite,
)
from slyther_crypto.kdf import hkdf_sha256, hkdf_sha512, hmac_sha512, verify_hmac_sha512
from slyther_crypto.pqc import build_hybrid_dual_sig_transcript, combine_dual_kem_secrets
from slyther_crypto.signing import Ed25519Signer, Secp256k1Signer

__all__ = [
    "BENCHMARK_SUMMARY",
    "CryptoSuite",
    "Ed25519Signer",
    "Secp256k1Signer",
    "backend_name",
    "build_hybrid_dual_sig_transcript",
    "combine_dual_kem_secrets",
    "decrypt",
    "encrypt",
    "generate_key",
    "hkdf_sha256",
    "hkdf_sha512",
    "hmac_sha512",
    "load_signing_benchmarks",
    "recommend_suite",
    "verify_hmac_sha512",
]
