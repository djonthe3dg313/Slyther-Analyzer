"""Post-quantum hybrid combiners and canonical transcripts."""

from __future__ import annotations

import ctypes
import hashlib
import struct

from slyther_crypto._native import NATIVE_LIB, as_u8_ptr
from slyther_crypto.kdf import hkdf_sha512

DUAL_KEM_DOMAIN = b"SLYTHER_PQC_DUAL_KEM_MLKEM1024_HQC256_V1"
DUAL_SIG_DOMAIN = b"SLYTHER_PQC_HYBRID_SIG_MLDSA87_SLHDSA_V1"


def combine_dual_kem_secrets(
    mlkem1024_ss32: bytes,
    hqc256_ss64: bytes,
    *,
    salt: bytes = b"",
    context: bytes = b"",
) -> bytes:
    """Combine ML-KEM-1024 (32B) and HQC-256 (64B) shared secrets into a 64B hybrid key."""
    if len(mlkem1024_ss32) != 32:
        raise ValueError("mlkem1024_ss32 must be exactly 32 bytes")
    if len(hqc256_ss64) != 64:
        raise ValueError("hqc256_ss64 must be exactly 64 bytes")

    if NATIVE_LIB is not None:
        _m, m_ptr = as_u8_ptr(mlkem1024_ss32)
        _h, h_ptr = as_u8_ptr(hqc256_ss64)
        _s, s_ptr = as_u8_ptr(salt)
        _c, c_ptr = as_u8_ptr(context)
        out_buf = (ctypes.c_uint8 * 64)()
        rc = NATIVE_LIB.sc_dual_kem_combine(
            m_ptr, h_ptr, s_ptr, len(salt), c_ptr, len(context), out_buf
        )
        if rc != 0:
            raise RuntimeError("native dual-KEM combiner failed")
        return bytes(out_buf)

    return hkdf_sha512(
        mlkem1024_ss32 + hqc256_ss64,
        length=64,
        salt=salt,
        info=DUAL_KEM_DOMAIN + context,
    )


def build_hybrid_dual_sig_transcript(
    *,
    header: bytes,
    nonce: bytes,
    lane_key_digest: bytes,
    ciphertext_digest: bytes,
) -> bytes:
    """Build a length-delimited SHA-512 transcript for ML-DSA-87 + SLH-DSA dual signing."""
    h = hashlib.sha512()
    h.update(DUAL_SIG_DOMAIN)
    for part in (header, nonce, lane_key_digest, ciphertext_digest):
        h.update(struct.pack(">I", len(part)))
        h.update(part)
    return h.digest()
