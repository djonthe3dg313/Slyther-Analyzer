"""Optional ctypes bridge to native OpenSSL 3.x C++23 library (libslyther_crypto.so)."""

from __future__ import annotations

import ctypes
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parents[2]
_DEFAULT_LIB_PATH = _REPO_ROOT / "native" / "slyther_crypto" / "libslyther_crypto.so"


def _load_native() -> ctypes.CDLL | None:
    if not _DEFAULT_LIB_PATH.exists():
        return None
    lib = ctypes.CDLL(str(_DEFAULT_LIB_PATH))

    u8_ptr = ctypes.POINTER(ctypes.c_uint8)

    for fn_name in ("sc_aes256_gcm_encrypt", "sc_chacha20_poly1305_encrypt"):
        fn = getattr(lib, fn_name)
        fn.argtypes = [
            u8_ptr, u8_ptr,
            u8_ptr, ctypes.c_size_t,
            u8_ptr, ctypes.c_size_t,
            u8_ptr, u8_ptr,
        ]
        fn.restype = ctypes.c_int

    for fn_name in ("sc_aes256_gcm_decrypt", "sc_chacha20_poly1305_decrypt"):
        fn = getattr(lib, fn_name)
        fn.argtypes = [
            u8_ptr, u8_ptr,
            u8_ptr, ctypes.c_size_t,
            u8_ptr, ctypes.c_size_t,
            u8_ptr, u8_ptr,
        ]
        fn.restype = ctypes.c_int

    for fn_name in ("sc_hkdf_sha512", "sc_hkdf_sha256"):
        fn = getattr(lib, fn_name)
        fn.argtypes = [
            u8_ptr, ctypes.c_size_t,
            u8_ptr, ctypes.c_size_t,
            u8_ptr, ctypes.c_size_t,
            u8_ptr, ctypes.c_size_t,
        ]
        fn.restype = ctypes.c_int

    lib.sc_hmac_sha512.argtypes = [
        u8_ptr, ctypes.c_size_t,
        u8_ptr, ctypes.c_size_t,
        u8_ptr,
    ]
    lib.sc_hmac_sha512.restype = ctypes.c_int

    lib.sc_dual_kem_combine.argtypes = [
        u8_ptr, u8_ptr,
        u8_ptr, ctypes.c_size_t,
        u8_ptr, ctypes.c_size_t,
        u8_ptr,
    ]
    lib.sc_dual_kem_combine.restype = ctypes.c_int
    return lib


NATIVE_LIB: ctypes.CDLL | None = _load_native()


def as_u8_ptr(data: bytes) -> tuple[ctypes.Array[ctypes.c_uint8], ctypes.POINTER(ctypes.c_uint8)]:
    if not data:
        buf = (ctypes.c_uint8 * 1)()
        return buf, ctypes.cast(buf, ctypes.POINTER(ctypes.c_uint8))
    buf = (ctypes.c_uint8 * len(data)).from_buffer_copy(data)
    return buf, ctypes.cast(buf, ctypes.POINTER(ctypes.c_uint8))


def backend_name() -> str:
    return "native-openssl3" if NATIVE_LIB is not None else "python-cryptography"
