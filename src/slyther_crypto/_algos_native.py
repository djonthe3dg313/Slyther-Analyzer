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

    for fn in ("sa_blake2b", "sa_blake2s", "sa_legacy_md5", "sa_legacy_sha1", "sa_sm3", "sa_sha256", "sa_sha512", "sa_sha3_256", "sa_sha3_512", "sa_ripemd160"):
        getattr(lib, fn).argtypes = [u8_ptr, ctypes.c_size_t, u8_ptr]
        getattr(lib, fn).restype = ctypes.c_int

    lib.sa_poseidon_hash.argtypes = [
        u64_ptr,
        ctypes.c_size_t,
        u64_ptr,
        ctypes.c_size_t,
        ctypes.c_size_t,
        ctypes.c_size_t,
        ctypes.c_size_t,
    ]
    lib.sa_poseidon_hash.restype = ctypes.c_int

    sz_ptr = ctypes.POINTER(ctypes.c_size_t)
    lib.sa_rsa_keygen_der.argtypes = [ctypes.c_uint32, u8_ptr, sz_ptr, u8_ptr, sz_ptr]
    lib.sa_rsa_keygen_der.restype = ctypes.c_int

    lib.sa_rsa_sign.argtypes = [u8_ptr, ctypes.c_size_t, u8_ptr, ctypes.c_size_t, u8_ptr, sz_ptr]
    lib.sa_rsa_sign.restype = ctypes.c_int

    lib.sa_rsa_verify.argtypes = [u8_ptr, ctypes.c_size_t, u8_ptr, ctypes.c_size_t, u8_ptr, ctypes.c_size_t]
    lib.sa_rsa_verify.restype = ctypes.c_int

    return lib


ALGOS_LIB: ctypes.CDLL | None = _load_algos_lib()


def algos_backend_name() -> str:
    return "native_cpp23" if ALGOS_LIB is not None else "python_fallback"
