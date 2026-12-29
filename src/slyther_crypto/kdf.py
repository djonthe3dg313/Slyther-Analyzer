"""Key derivation (HKDF-SHA512 / HKDF-SHA256) and message authentication (HMAC-SHA512)."""

from __future__ import annotations

import ctypes
import hashlib
import hmac

from slyther_crypto._native import NATIVE_LIB, as_u8_ptr


def hkdf_sha512(
    ikm: bytes,
    length: int = 64,
    *,
    salt: bytes = b"",
    info: bytes = b"",
) -> bytes:
    """Derive key material using RFC 5869 HKDF-SHA512."""
    if not ikm:
        raise ValueError("ikm must be non-empty")
    if length <= 0 or length > 255 * 64:
        raise ValueError("invalid HKDF-SHA512 output length")

    if NATIVE_LIB is not None:
        _i, i_ptr = as_u8_ptr(ikm)
        _s, s_ptr = as_u8_ptr(salt)
        _n, n_ptr = as_u8_ptr(info)
        out_buf = (ctypes.c_uint8 * length)()
        rc = NATIVE_LIB.sc_hkdf_sha512(i_ptr, len(ikm), s_ptr, len(salt), n_ptr, len(info), out_buf, length)
        if rc != 0:
            raise RuntimeError("native HKDF-SHA512 failed")
        return bytes(out_buf)

    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF

    return HKDF(
        algorithm=hashes.SHA512(),
        length=length,
        salt=salt or None,
        info=info or None,
    ).derive(ikm)


def hkdf_sha256(
    ikm: bytes,
    length: int = 32,
    *,
    salt: bytes = b"",
    info: bytes = b"",
) -> bytes:
    """Derive key material using RFC 5869 HKDF-SHA256."""
    if not ikm:
        raise ValueError("ikm must be non-empty")
    if length <= 0 or length > 255 * 32:
        raise ValueError("invalid HKDF-SHA256 output length")

    if NATIVE_LIB is not None:
        _i, i_ptr = as_u8_ptr(ikm)
        _s, s_ptr = as_u8_ptr(salt)
        _n, n_ptr = as_u8_ptr(info)
        out_buf = (ctypes.c_uint8 * length)()
        rc = NATIVE_LIB.sc_hkdf_sha256(i_ptr, len(ikm), s_ptr, len(salt), n_ptr, len(info), out_buf, length)
        if rc != 0:
            raise RuntimeError("native HKDF-SHA256 failed")
        return bytes(out_buf)

    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF

    return HKDF(
        algorithm=hashes.SHA256(),
        length=length,
        salt=salt or None,
        info=info or None,
    ).derive(ikm)


def hmac_sha512(key: bytes, message: bytes) -> bytes:
    """Compute 64-byte RFC 2104 HMAC-SHA512 tag."""
    if not key:
        raise ValueError("key must be non-empty")

    if NATIVE_LIB is not None:
        _k, k_ptr = as_u8_ptr(key)
        _m, m_ptr = as_u8_ptr(message)
        out_buf = (ctypes.c_uint8 * 64)()
        rc = NATIVE_LIB.sc_hmac_sha512(k_ptr, len(key), m_ptr, len(message), out_buf)
        if rc != 0:
            raise RuntimeError("native HMAC-SHA512 failed")
        return bytes(out_buf)

    return hmac.new(key, message, hashlib.sha512).digest()


def verify_hmac_sha512(key: bytes, message: bytes, tag: bytes) -> bool:
    """Constant-time verification of an HMAC-SHA512 tag."""
    if len(tag) != 64:
        return False
    expected = hmac_sha512(key, message)
    return hmac.compare_digest(expected, tag)
