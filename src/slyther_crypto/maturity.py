"""Explicit maturity classification separating production native primitives from reference prototypes."""

from __future__ import annotations

from typing import Literal

MaturityTier = Literal["production_native", "reference_prototype"]

MATURITY_TIERS: dict[str, MaturityTier] = {
    # Production-grade native OpenSSL 3.x & Rust FIPS 204/205 primitives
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
    # Pure-Python reference / simulation prototypes (not constant-time FIPS-certified)
    "ascon": "reference_prototype",
    "kangarootwelve": "reference_prototype",
    "rescue-prime": "reference_prototype",
    "lms-hss": "reference_prototype",
    "xmss": "reference_prototype",
    "ml-kem-reference": "reference_prototype",
    "ntru-reference": "reference_prototype",
    "mayo-reference": "reference_prototype",
    "sqisign-reference": "reference_prototype",
    "algo-engines": "reference_prototype",
}


def get_maturity_tier(component: str) -> MaturityTier:
    """Return whether a component is 'production_native' or 'reference_prototype'."""
    key = component.lower()
    if key not in MATURITY_TIERS:
        raise ValueError(f"Unknown component: {component}")
    return MATURITY_TIERS[key]
