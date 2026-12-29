"""Authenticated Encryption with Associated Data (AEAD): AES-256-GCM and ChaCha20-Poly1305."""

from __future__ import annotations

import ctypes
import os
from typing import Literal

from slyther_crypto._native import NATIVE_LIB, as_u8_ptr

Algorithm = Literal["aes-256-gcm", "chacha20-poly1305"]
KEY_LEN = 32
NONCE_LEN = 12
TAG_LEN = 16


def generate_key() -> bytes:
    """Generate a cryptographically random 256-bit AEAD key."""
    return os.urandom(KEY_LEN)


def encrypt(
    key: bytes,
    plaintext: bytes,
    *,
    aad: bytes = b"",
    nonce: bytes | None = None,
    algorithm: Algorithm = "aes-256-gcm",
) -> tuple[bytes, bytes, bytes]:
    """Encrypt plaintext and return (nonce12, ciphertext, tag16)."""
    if len(key) != KEY_LEN:
        raise ValueError(f"key must be {KEY_LEN} bytes")
    if nonce is None:
        nonce = os.urandom(NONCE_LEN)
    elif len(nonce) != NONCE_LEN:
        raise ValueError(f"nonce must be {NONCE_LEN} bytes")

    if NATIVE_LIB is not None:
        _k, k_ptr = as_u8_ptr(key)
        _n, n_ptr = as_u8_ptr(nonce)
        _a, a_ptr = as_u8_ptr(aad)
        _p, p_ptr = as_u8_ptr(plaintext)
        ct_buf = (ctypes.c_uint8 * max(1, len(plaintext)))()
        tag_buf = (ctypes.c_uint8 * TAG_LEN)()
        fn = (
            NATIVE_LIB.sc_aes256_gcm_encrypt
            if algorithm == "aes-256-gcm"
            else NATIVE_LIB.sc_chacha20_poly1305_encrypt
        )
        rc = fn(k_ptr, n_ptr, a_ptr, len(aad), p_ptr, len(plaintext), ct_buf, tag_buf)
        if rc != 0:
            raise RuntimeError(f"native {algorithm} encryption failed")
        return nonce, bytes(ct_buf[: len(plaintext)]), bytes(tag_buf)

    from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305

    cipher = AESGCM(key) if algorithm == "aes-256-gcm" else ChaCha20Poly1305(key)
    combined = cipher.encrypt(nonce, plaintext, aad or None)
    return nonce, combined[:-TAG_LEN], combined[-TAG_LEN:]


def decrypt(
    key: bytes,
    nonce: bytes,
    ciphertext: bytes,
    tag: bytes,
    *,
    aad: bytes = b"",
    algorithm: Algorithm = "aes-256-gcm",
) -> bytes:
    """Decrypt and authenticate ciphertext+tag, raising ValueError on tamper."""
    if len(key) != KEY_LEN:
        raise ValueError(f"key must be {KEY_LEN} bytes")
    if len(nonce) != NONCE_LEN:
        raise ValueError(f"nonce must be {NONCE_LEN} bytes")
    if len(tag) != TAG_LEN:
        raise ValueError(f"tag must be {TAG_LEN} bytes")

    if NATIVE_LIB is not None:
        _k, k_ptr = as_u8_ptr(key)
        _n, n_ptr = as_u8_ptr(nonce)
        _a, a_ptr = as_u8_ptr(aad)
        _c, c_ptr = as_u8_ptr(ciphertext)
        _t, t_ptr = as_u8_ptr(tag)
        pt_buf = (ctypes.c_uint8 * max(1, len(ciphertext)))()
        fn = (
            NATIVE_LIB.sc_aes256_gcm_decrypt
            if algorithm == "aes-256-gcm"
            else NATIVE_LIB.sc_chacha20_poly1305_decrypt
        )
        rc = fn(k_ptr, n_ptr, a_ptr, len(aad), c_ptr, len(ciphertext), t_ptr, pt_buf)
        if rc != 0:
            raise ValueError(f"{algorithm} authentication failed")
        return bytes(pt_buf[: len(ciphertext)])

    from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305

    cipher = AESGCM(key) if algorithm == "aes-256-gcm" else ChaCha20Poly1305(key)
    try:
        return cipher.decrypt(nonce, ciphertext + tag, aad or None)
    except Exception as exc:
        raise ValueError(f"{algorithm} authentication failed") from exc
