"""Post-quantum hybrid combiners, canonical transcripts, and live FIPS 204/205 signatures."""

from __future__ import annotations

import ctypes
import hashlib
import struct
from pathlib import Path

from slyther_crypto._native import NATIVE_LIB, as_u8_ptr
from slyther_crypto.kdf import hkdf_sha512

DUAL_KEM_DOMAIN = b"SLYTHER_PQC_DUAL_KEM_MLKEM1024_HQC256_V1"
DUAL_SIG_DOMAIN = b"SLYTHER_PQC_HYBRID_SIG_MLDSA87_SLHDSA_V1"

_REPO_ROOT = Path(__file__).resolve().parents[2]
_DEFAULT_PQC_LIB = _REPO_ROOT / "native" / "slyther_pqc" / "target" / "release" / "libslyther_pqc.so"


def _load_pqc_lib() -> ctypes.CDLL | None:
    if not _DEFAULT_PQC_LIB.exists():
        return None
    lib = ctypes.CDLL(str(_DEFAULT_PQC_LIB))
    u8_ptr = ctypes.POINTER(ctypes.c_uint8)

    for fn in (
        "spqc_mldsa87_pk_len",
        "spqc_mldsa87_sk_len",
        "spqc_mldsa87_sig_len",
        "spqc_slhdsa_pk_len",
        "spqc_slhdsa_sk_len",
        "spqc_slhdsa_sig_len",
        "spqc_mlkem1024_ek_len",
        "spqc_mlkem1024_dk_len",
        "spqc_mlkem1024_ct_len",
    ):
        getattr(lib, fn).argtypes = []
        getattr(lib, fn).restype = ctypes.c_size_t

    for fn in ("spqc_mldsa87_keygen", "spqc_slhdsa_keygen", "spqc_mlkem1024_keygen"):
        getattr(lib, fn).argtypes = [u8_ptr, u8_ptr]
        getattr(lib, fn).restype = ctypes.c_int

    for fn in ("spqc_mldsa87_sign", "spqc_slhdsa_sign"):
        getattr(lib, fn).argtypes = [u8_ptr, u8_ptr, ctypes.c_size_t, u8_ptr]
        getattr(lib, fn).restype = ctypes.c_int

    for fn in ("spqc_mldsa87_verify", "spqc_slhdsa_verify"):
        getattr(lib, fn).argtypes = [u8_ptr, u8_ptr, ctypes.c_size_t, u8_ptr, ctypes.c_size_t]
        getattr(lib, fn).restype = ctypes.c_int

    for fn in ("spqc_mlkem1024_encaps", "spqc_mlkem1024_decaps"):
        getattr(lib, fn).argtypes = [u8_ptr, u8_ptr, u8_ptr]
        getattr(lib, fn).restype = ctypes.c_int

    lib.sq_crypto_mldsa65_sig_len.argtypes = []
    lib.sq_crypto_mldsa65_sig_len.restype = ctypes.c_size_t

    lib.sq_crypto_export_mldsa_pk.argtypes = [u8_ptr, ctypes.c_size_t]
    lib.sq_crypto_export_mldsa_pk.restype = ctypes.c_ssize_t

    lib.sq_crypto_mldsa65_sign.argtypes = [u8_ptr, ctypes.c_size_t, u8_ptr]
    lib.sq_crypto_mldsa65_sign.restype = ctypes.c_int

    lib.sq_crypto_mldsa65_verify.argtypes = [
        u8_ptr,
        u8_ptr,
        ctypes.c_size_t,
        u8_ptr,
        ctypes.c_size_t,
    ]
    lib.sq_crypto_mldsa65_verify.restype = ctypes.c_int

    return lib


PQC_LIB: ctypes.CDLL | None = _load_pqc_lib()


def pqc_backend_available() -> bool:
    return PQC_LIB is not None


class MLDSA87:
    """Live FIPS 204 ML-DSA-87 (Category 5) signer backed by Rust fips204."""

    @staticmethod
    def keypair() -> tuple[bytes, bytes]:
        if PQC_LIB is None:
            raise RuntimeError("libslyther_pqc.so not built; run cargo build --release in native/slyther_pqc")
        pk_len = PQC_LIB.spqc_mldsa87_pk_len()
        sk_len = PQC_LIB.spqc_mldsa87_sk_len()
        pk_buf = (ctypes.c_uint8 * pk_len)()
        sk_buf = (ctypes.c_uint8 * sk_len)()
        if PQC_LIB.spqc_mldsa87_keygen(pk_buf, sk_buf) != 0:
            raise RuntimeError("ML-DSA-87 keygen failed")
        return bytes(pk_buf), bytes(sk_buf)

    @staticmethod
    def sign(sk: bytes, message: bytes) -> bytes:
        if PQC_LIB is None:
            raise RuntimeError("libslyther_pqc.so not built")
        sig_len = PQC_LIB.spqc_mldsa87_sig_len()
        _sk, sk_ptr = as_u8_ptr(sk)
        _m, m_ptr = as_u8_ptr(message)
        sig_buf = (ctypes.c_uint8 * sig_len)()
        if PQC_LIB.spqc_mldsa87_sign(sk_ptr, m_ptr, len(message), sig_buf) != 0:
            raise RuntimeError("ML-DSA-87 sign failed")
        return bytes(sig_buf)

    @staticmethod
    def verify(pk: bytes, message: bytes, signature: bytes) -> bool:
        if PQC_LIB is None:
            raise RuntimeError("libslyther_pqc.so not built")
        _pk, pk_ptr = as_u8_ptr(pk)
        _m, m_ptr = as_u8_ptr(message)
        _s, s_ptr = as_u8_ptr(signature)
        return PQC_LIB.spqc_mldsa87_verify(pk_ptr, m_ptr, len(message), s_ptr, len(signature)) == 1


class SLHDSA:
    """Live FIPS 205 SLH-DSA-SHAKE-256f (SPHINCS+) signer backed by Rust fips205."""

    @staticmethod
    def keypair() -> tuple[bytes, bytes]:
        if PQC_LIB is None:
            raise RuntimeError("libslyther_pqc.so not built; run cargo build --release in native/slyther_pqc")
        pk_len = PQC_LIB.spqc_slhdsa_pk_len()
        sk_len = PQC_LIB.spqc_slhdsa_sk_len()
        pk_buf = (ctypes.c_uint8 * pk_len)()
        sk_buf = (ctypes.c_uint8 * sk_len)()
        if PQC_LIB.spqc_slhdsa_keygen(pk_buf, sk_buf) != 0:
            raise RuntimeError("SLH-DSA keygen failed")
        return bytes(pk_buf), bytes(sk_buf)

    @staticmethod
    def sign(sk: bytes, message: bytes) -> bytes:
        if PQC_LIB is None:
            raise RuntimeError("libslyther_pqc.so not built")
        sig_len = PQC_LIB.spqc_slhdsa_sig_len()
        _sk, sk_ptr = as_u8_ptr(sk)
        _m, m_ptr = as_u8_ptr(message)
        sig_buf = (ctypes.c_uint8 * sig_len)()
        if PQC_LIB.spqc_slhdsa_sign(sk_ptr, m_ptr, len(message), sig_buf) != 0:
            raise RuntimeError("SLH-DSA sign failed")
        return bytes(sig_buf)

    @staticmethod
    def verify(pk: bytes, message: bytes, signature: bytes) -> bool:
        if PQC_LIB is None:
            raise RuntimeError("libslyther_pqc.so not built")
        _pk, pk_ptr = as_u8_ptr(pk)
        _m, m_ptr = as_u8_ptr(message)
        _s, s_ptr = as_u8_ptr(signature)
        return PQC_LIB.spqc_slhdsa_verify(pk_ptr, m_ptr, len(message), s_ptr, len(signature)) == 1


class MLKEM1024:
    """Live FIPS 203 ML-KEM-1024 (Category 5) KEM backed by Rust fips203."""

    @staticmethod
    def keypair() -> tuple[bytes, bytes]:
        if PQC_LIB is None:
            raise RuntimeError("libslyther_pqc.so not built; run cargo build --release in native/slyther_pqc")
        ek_len = PQC_LIB.spqc_mlkem1024_ek_len()
        dk_len = PQC_LIB.spqc_mlkem1024_dk_len()
        ek_buf = (ctypes.c_uint8 * ek_len)()
        dk_buf = (ctypes.c_uint8 * dk_len)()
        if PQC_LIB.spqc_mlkem1024_keygen(ek_buf, dk_buf) != 0:
            raise RuntimeError("ML-KEM-1024 keygen failed")
        return bytes(ek_buf), bytes(dk_buf)

    @staticmethod
    def encapsulate(ek: bytes) -> tuple[bytes, bytes]:
        if PQC_LIB is None:
            raise RuntimeError("libslyther_pqc.so not built")
        ct_len = PQC_LIB.spqc_mlkem1024_ct_len()
        _ek, ek_ptr = as_u8_ptr(ek)
        ct_buf = (ctypes.c_uint8 * ct_len)()
        ss_buf = (ctypes.c_uint8 * 32)()
        if PQC_LIB.spqc_mlkem1024_encaps(ek_ptr, ct_buf, ss_buf) != 0:
            raise RuntimeError("ML-KEM-1024 encapsulate failed")
        return bytes(ct_buf), bytes(ss_buf)

    @staticmethod
    def decapsulate(dk: bytes, ct: bytes) -> bytes:
        if PQC_LIB is None:
            raise RuntimeError("libslyther_pqc.so not built")
        _dk, dk_ptr = as_u8_ptr(dk)
        _ct, ct_ptr = as_u8_ptr(ct)
        ss_buf = (ctypes.c_uint8 * 32)()
        if PQC_LIB.spqc_mlkem1024_decaps(dk_ptr, ct_ptr, ss_buf) != 0:
            raise RuntimeError("ML-KEM-1024 decapsulate failed")
        return bytes(ss_buf)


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


def dual_sign_and_commit(
    *,
    header: bytes,
    nonce: bytes,
    lane_key_digest: bytes,
    ciphertext_digest: bytes,
    mldsa87_sk: bytes,
    slhdsa_sk: bytes,
) -> tuple[bytes, bytes, bytes, bytes]:
    """Sign a canonical dual-header SHA-512 transcript with both ML-DSA-87 and SLH-DSA.

    Returns (transcript64, mldsa87_sig, slhdsa_sig, commitment64).
    """
    transcript = build_hybrid_dual_sig_transcript(
        header=header,
        nonce=nonce,
        lane_key_digest=lane_key_digest,
        ciphertext_digest=ciphertext_digest,
    )
    mldsa_sig = MLDSA87.sign(mldsa87_sk, transcript)
    slh_sig = SLHDSA.sign(slhdsa_sk, transcript)

    c = hashlib.sha512()
    c.update(b"SLYTHER_DUAL_COMMIT_V1")
    c.update(transcript)
    c.update(mldsa_sig)
    c.update(slh_sig)
    return transcript, mldsa_sig, slh_sig, c.digest()


def verify_dual_signature_commitment(
    *,
    header: bytes,
    nonce: bytes,
    lane_key_digest: bytes,
    ciphertext_digest: bytes,
    mldsa87_pk: bytes,
    slhdsa_pk: bytes,
    mldsa87_sig: bytes,
    slhdsa_sig: bytes,
    commitment64: bytes,
) -> bool:
    """Verify both PQC signatures and the 64-byte dual-header commitment."""
    import hmac

    transcript = build_hybrid_dual_sig_transcript(
        header=header,
        nonce=nonce,
        lane_key_digest=lane_key_digest,
        ciphertext_digest=ciphertext_digest,
    )
    if not MLDSA87.verify(mldsa87_pk, transcript, mldsa87_sig):
        return False
    if not SLHDSA.verify(slhdsa_pk, transcript, slhdsa_sig):
        return False

    c = hashlib.sha512()
    c.update(b"SLYTHER_DUAL_COMMIT_V1")
    c.update(transcript)
    c.update(mldsa87_sig)
    c.update(slhdsa_sig)
    return hmac.compare_digest(c.digest(), commitment64)


class MLDSA65Session:
    """Thread-safe OnceLock-backed FIPS 204 ML-DSA-65 session signer via Rust FFI."""

    @staticmethod
    def export_pk() -> bytes:
        if PQC_LIB is None:
            raise RuntimeError("libslyther_pqc.so not built; run cargo build --release in native/slyther_pqc")
        buf = (ctypes.c_uint8 * 1952)()
        written = PQC_LIB.sq_crypto_export_mldsa_pk(buf, len(buf))
        if written < 0:
            raise RuntimeError(f"sq_crypto_export_mldsa_pk failed with code {written}")
        return bytes(buf[:written])

    @staticmethod
    def sign(message: bytes) -> bytes:
        if PQC_LIB is None:
            raise RuntimeError("libslyther_pqc.so not built")
        sig_len = PQC_LIB.sq_crypto_mldsa65_sig_len()
        _m, m_ptr = as_u8_ptr(message)
        sig_buf = (ctypes.c_uint8 * sig_len)()
        rc = PQC_LIB.sq_crypto_mldsa65_sign(m_ptr, len(message), sig_buf)
        if rc != 0:
            raise RuntimeError(f"sq_crypto_mldsa65_sign failed with code {rc}")
        return bytes(sig_buf)

    @staticmethod
    def verify(pk: bytes, message: bytes, signature: bytes) -> bool:
        if PQC_LIB is None:
            raise RuntimeError("libslyther_pqc.so not built")
        _pk, pk_ptr = as_u8_ptr(pk)
        _m, m_ptr = as_u8_ptr(message)
        _s, s_ptr = as_u8_ptr(signature)
        return PQC_LIB.sq_crypto_mldsa65_verify(pk_ptr, m_ptr, len(message), s_ptr, len(signature)) == 1

