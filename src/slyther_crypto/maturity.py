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
    # Compiled C++23 / OpenSSL 3.x native component libraries (libslyther_algos.so)
    "ascon": "native_library",
    "kangarootwelve": "native_library",
    "rescue-prime": "native_library",
    "algo-engines": "native_library",
    # Structured Python component libraries (stateful & non-FIPS PQC prototypes)
    "lms-hss": "reference_prototype",
    "xmss": "reference_prototype",
    "ml-kem-reference": "reference_prototype",
    "ntru-reference": "reference_prototype",
    "mayo-reference": "reference_prototype",
    "sqisign-reference": "reference_prototype",
}


def get_maturity_tier(component: str) -> MaturityTier:
    """Return 'production_native', 'native_library', or 'reference_prototype'."""
    key = component.lower()
    if key not in MATURITY_TIERS:
        raise ValueError(f"Unknown component: {component}")
    return MATURITY_TIERS[key]
