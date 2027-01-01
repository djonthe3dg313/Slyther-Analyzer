"""ctypes loader for native C++23 libslyther_pqc_extra.so (LMS, XMSS, NTRU-701, MAYO, SQIsign)."""

from __future__ import annotations

import ctypes
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parents[2]
_RUST_EXTRA_LIB = _REPO_ROOT / "native" / "slyther_pqc_extra_rs" / "target" / "release" / "libslyther_pqc_extra.so"
_CPP_EXTRA_LIB = _REPO_ROOT / "native" / "slyther_pqc_extra" / "libslyther_pqc_extra.so"
_DEFAULT_EXTRA_LIB = _RUST_EXTRA_LIB if _RUST_EXTRA_LIB.exists() else _CPP_EXTRA_LIB


def _load_extra_lib() -> ctypes.CDLL | None:
    if not _DEFAULT_EXTRA_LIB.exists():
        return None
    lib = ctypes.CDLL(str(_DEFAULT_EXTRA_LIB))
    u8_ptr = ctypes.POINTER(ctypes.c_uint8)
    u16_ptr = ctypes.POINTER(ctypes.c_uint16)

    lib.spe_lms_keygen.argtypes = [ctypes.c_uint32, u8_ptr, u8_ptr, u8_ptr]
    lib.spe_lms_keygen.restype = ctypes.c_int

    lib.spe_lms_sign.argtypes = [
        ctypes.c_uint32,
        ctypes.c_uint32,
        u8_ptr,
        u8_ptr,
        u8_ptr,
        ctypes.c_size_t,
        u8_ptr,
    ]
    lib.spe_lms_sign.restype = ctypes.c_int

    lib.spe_lms_verify.argtypes = [
        ctypes.c_uint32,
        u8_ptr,
        u8_ptr,
        ctypes.c_uint32,
        u8_ptr,
        ctypes.c_size_t,
        u8_ptr,
    ]
    lib.spe_lms_verify.restype = ctypes.c_int

    lib.spe_xmss_keygen.argtypes = [ctypes.c_uint32, u8_ptr, u8_ptr, u8_ptr]
    lib.spe_xmss_keygen.restype = ctypes.c_int

    lib.spe_xmss_sign.argtypes = [
        ctypes.c_uint32,
        ctypes.c_uint32,
        u8_ptr,
        u8_ptr,
        u8_ptr,
        ctypes.c_size_t,
        u8_ptr,
    ]
    lib.spe_xmss_sign.restype = ctypes.c_int

    lib.spe_xmss_verify.argtypes = [
        ctypes.c_uint32,
        u8_ptr,
        u8_ptr,
        ctypes.c_uint32,
        u8_ptr,
        ctypes.c_size_t,
        u8_ptr,
    ]
    lib.spe_xmss_verify.restype = ctypes.c_int

    lib.spe_ntru_keygen.argtypes = [u8_ptr, u8_ptr, u16_ptr, u8_ptr]
    lib.spe_ntru_keygen.restype = ctypes.c_int

    lib.spe_ntru_encaps.argtypes = [u16_ptr, u8_ptr, u16_ptr, u8_ptr]
    lib.spe_ntru_encaps.restype = ctypes.c_int

    lib.spe_ntru_decaps.argtypes = [u8_ptr, u16_ptr, u16_ptr, u8_ptr]
    lib.spe_ntru_decaps.restype = ctypes.c_int

    lib.spe_mayo_keygen.argtypes = [u8_ptr, u8_ptr]
    lib.spe_mayo_keygen.restype = ctypes.c_int

    lib.spe_mayo_sign.argtypes = [u8_ptr, u8_ptr, u8_ptr, ctypes.c_size_t, u8_ptr]
    lib.spe_mayo_sign.restype = ctypes.c_int

    lib.spe_mayo_verify.argtypes = [u8_ptr, u8_ptr, ctypes.c_size_t, u8_ptr]
    lib.spe_mayo_verify.restype = ctypes.c_int

    lib.spe_sqisign_keygen.argtypes = [u8_ptr, u8_ptr]
    lib.spe_sqisign_keygen.restype = ctypes.c_int

    lib.spe_sqisign_sign.argtypes = [u8_ptr, u8_ptr, ctypes.c_size_t, u8_ptr]
    lib.spe_sqisign_sign.restype = ctypes.c_int

    lib.spe_sqisign_verify.argtypes = [u8_ptr, u8_ptr, ctypes.c_size_t, u8_ptr]
    lib.spe_sqisign_verify.restype = ctypes.c_int

    lib.spe_qkd_bb84_simulate.argtypes = [
        ctypes.c_uint32,
        ctypes.c_double,
        u8_ptr,
        ctypes.c_size_t,
        ctypes.POINTER(ctypes.c_double),
        ctypes.POINTER(ctypes.c_uint32),
        u8_ptr,
    ]
    lib.spe_qkd_bb84_simulate.restype = ctypes.c_int

    lib.spe_keccak256.argtypes = [u8_ptr, ctypes.c_size_t, u8_ptr]
    lib.spe_keccak256.restype = ctypes.c_int

    lib.spe_blake3_hash.argtypes = [u8_ptr, ctypes.c_size_t, u8_ptr]
    lib.spe_blake3_hash.restype = ctypes.c_int

    lib.spe_bls_keygen.argtypes = [u8_ptr, u8_ptr]
    lib.spe_bls_keygen.restype = ctypes.c_int
    lib.spe_bls_sign.argtypes = [u8_ptr, u8_ptr, ctypes.c_size_t, u8_ptr]
    lib.spe_bls_sign.restype = ctypes.c_int
    lib.spe_bls_verify.argtypes = [u8_ptr, u8_ptr, ctypes.c_size_t, u8_ptr]
    lib.spe_bls_verify.restype = ctypes.c_int

    lib.spe_falcon_keygen.argtypes = [u8_ptr, u8_ptr]
    lib.spe_falcon_keygen.restype = ctypes.c_int
    lib.spe_falcon_sign.argtypes = [u8_ptr, u8_ptr, u8_ptr, ctypes.c_size_t, u8_ptr]
    lib.spe_falcon_sign.restype = ctypes.c_int
    lib.spe_falcon_verify.argtypes = [u8_ptr, u8_ptr, ctypes.c_size_t, u8_ptr]
    lib.spe_falcon_verify.restype = ctypes.c_int

    lib.spe_mceliece_keygen.argtypes = [u8_ptr, u8_ptr]
    lib.spe_mceliece_keygen.restype = ctypes.c_int
    lib.spe_mceliece_encaps.argtypes = [u8_ptr, u8_ptr, u8_ptr, u8_ptr]
    lib.spe_mceliece_encaps.restype = ctypes.c_int

    return lib


PQC_EXTRA_LIB: ctypes.CDLL | None = _load_extra_lib()


def pqc_extra_backend_name() -> str:
    if PQC_EXTRA_LIB is None:
        return "python_fallback"
    return "native_rust" if _DEFAULT_EXTRA_LIB == _RUST_EXTRA_LIB else "native_cpp23"
