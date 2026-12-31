"""ctypes loader for native C++23 libslyther_algos.so (Ascon, K12, Rescue-Prime, harmonic kernels)."""

from __future__ import annotations

import ctypes
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parents[2]
_DEFAULT_ALGOS_LIB = _REPO_ROOT / "native" / "slyther_algos" / "libslyther_algos.so"


def _load_algos_lib() -> ctypes.CDLL | None:
    if not _DEFAULT_ALGOS_LIB.exists():
        return None
    lib = ctypes.CDLL(str(_DEFAULT_ALGOS_LIB))
    u8_ptr = ctypes.POINTER(ctypes.c_uint8)
    u64_ptr = ctypes.POINTER(ctypes.c_uint64)
    f64_ptr = ctypes.POINTER(ctypes.c_double)

    lib.sa_ascon_hash.argtypes = [u8_ptr, ctypes.c_size_t, u8_ptr, ctypes.c_size_t]
    lib.sa_ascon_hash.restype = ctypes.c_int

    lib.sa_ascon_aead_encrypt.argtypes = [
        u8_ptr,
        u8_ptr,
        u8_ptr,
        ctypes.c_size_t,
        u8_ptr,
        ctypes.c_size_t,
        u8_ptr,
        u8_ptr,
    ]
    lib.sa_ascon_aead_encrypt.restype = ctypes.c_int

    lib.sa_ascon_aead_decrypt.argtypes = [
        u8_ptr,
        u8_ptr,
        u8_ptr,
        ctypes.c_size_t,
        u8_ptr,
        ctypes.c_size_t,
        u8_ptr,
        u8_ptr,
    ]
    lib.sa_ascon_aead_decrypt.restype = ctypes.c_int

    lib.sa_k12_hash.argtypes = [
        u8_ptr,
        ctypes.c_size_t,
        u8_ptr,
        ctypes.c_size_t,
        u8_ptr,
        ctypes.c_size_t,
    ]
    lib.sa_k12_hash.restype = ctypes.c_int

    lib.sa_rescue_prime_perm.argtypes = [u64_ptr, ctypes.c_size_t, ctypes.c_size_t]
    lib.sa_rescue_prime_perm.restype = ctypes.c_int

    lib.sa_rescue_prime_hash.argtypes = [
        u64_ptr,
        ctypes.c_size_t,
        u64_ptr,
        ctypes.c_size_t,
        ctypes.c_size_t,
        ctypes.c_size_t,
    ]
    lib.sa_rescue_prime_hash.restype = ctypes.c_int

    lib.sa_algo_unit_norm_step.argtypes = [ctypes.c_uint64, ctypes.c_size_t, f64_ptr]
    lib.sa_algo_unit_norm_step.restype = ctypes.c_int

    lib.sa_algo_batch_unit_norm.argtypes = [
        ctypes.c_uint64,
        ctypes.c_size_t,
        ctypes.c_size_t,
        f64_ptr,
    ]
    lib.sa_algo_batch_unit_norm.restype = ctypes.c_int

    return lib


ALGOS_LIB: ctypes.CDLL | None = _load_algos_lib()


def algos_backend_name() -> str:
    return "native_cpp23" if ALGOS_LIB is not None else "python_fallback"
