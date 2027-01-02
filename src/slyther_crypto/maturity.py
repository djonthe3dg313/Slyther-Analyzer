"""Explicit maturity classification for slyther_crypto components."""

from __future__ import annotations

from typing import Literal

MaturityTier = Literal["production_native", "native_library", "reference_prototype"]

MATURITY_TIERS: dict[str, MaturityTier] = {
    # Production-grade native OpenSSL 3.x & Rust FIPS 203/204/205 primitives
    "aes-256-gcm": "production_native",
    "chacha20-poly1305": "production_native",
    "hkdf-sha512": "production_native",
    "hkdf-sha256": "production_native",
    "hmac-sha512": "production_native",
    "ed25519": "production_native",
    "secp256k1": "production_native",
    "ml-kem-1024": "production_native",
    "ml-dsa-87": "production_native",
    "slh-dsa-shake-256f": "production_native",
    "dual-kem-combiner": "production_native",
    "dual-sig-transcript": "production_native",
    "token-wrap": "production_native",
    "reid-method-vault": "production_native",
    # Compiled C++23 / OpenSSL 3.x native component libraries (libslyther_algos.so & libslyther_pqc_extra.so)
    "ascon": "native_library",
    "kangarootwelve": "native_library",
    "rescue-prime": "native_library",
    "algo-engines": "native_library",
    "lms-hss": "native_library",
    "xmss": "native_library",
    "ml-kem-reference": "native_library",
    "ntru-reference": "native_library",
    "mayo-reference": "native_library",
    "sqisign-reference": "native_library",
    "qkd-bb84": "native_library",
    "blake2": "native_library",
    "blake3": "native_library",
    "keccak256": "native_library",
    "poseidon": "native_library",
    "ripemd160": "native_library",
    "sm3": "native_library",
    "sha2": "native_library",
    "sha3": "native_library",
    "legacy-md5-sha1": "native_library",
    "bls": "native_library",
    "falcon": "native_library",
    "mceliece": "native_library",
    "rsa": "native_library",
    "ecdsa": "production_native",
    "eddsa": "production_native",
}


def get_maturity_tier(component: str) -> MaturityTier:
    """Return 'production_native', 'native_library', or 'reference_prototype'."""
    key = component.lower()
    if key not in MATURITY_TIERS:
        raise ValueError(f"Unknown component: {component}")
    return MATURITY_TIERS[key]
