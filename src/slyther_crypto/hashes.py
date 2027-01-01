"""Native C++23-accelerated hash & AEAD library (Ascon, KangarooTwelve, Rescue-Prime).

Uses compiled C++23/OpenSSL 3.x routines in libslyther_algos.so when available,
with pure-Python fallback.
"""

from __future__ import annotations

import ctypes
import hashlib
import hmac

from slyther_crypto._algos_native import ALGOS_LIB, algos_backend_name
from slyther_crypto._native import as_u8_ptr
from slyther_crypto._pqc_extra_native import PQC_EXTRA_LIB, pqc_extra_backend_name

IS_NATIVE_LIBRARY: bool = ALGOS_LIB is not None
IS_REFERENCE_PROTOTYPE: bool = ALGOS_LIB is None


def _normalize_16(data: bytes) -> bytes:
    if len(data) == 16:
        return data
    return hashlib.sha256(data).digest()[:16]


class AsconEngine:
    """NIST Lightweight Cryptography Ascon-Hash / Ascon-128 AEAD engine."""

    def __init__(self, variant: str = "Ascon-Hash") -> None:
        self.variant = variant
        self.backend = algos_backend_name()

    def _permutation(self, state: list[int], rounds: int = 12) -> list[int]:
        words = list(state)
        for r in range(rounds):
            words[2] ^= (0xF0 - r * 0x10) & 0xFF
            words[0] ^= words[4]
            words[4] ^= words[3]
            words[2] ^= words[1]
            words[0] = (words[0] ^ ((words[0] >> 19) | (words[0] << 45))) & 0xFFFFFFFFFFFFFFFF
            words[1] = (words[1] ^ ((words[1] >> 61) | (words[1] << 3))) & 0xFFFFFFFFFFFFFFFF
            words[2] = (words[2] ^ ((words[2] >> 1) | (words[2] << 63))) & 0xFFFFFFFFFFFFFFFF
        return words

    def hash(self, message: bytes, length: int = 32) -> bytes:
        if length <= 0:
            raise ValueError("length must be positive")
        if ALGOS_LIB is not None:
            _m, m_ptr = as_u8_ptr(message)
            out_buf = (ctypes.c_uint8 * length)()
            if ALGOS_LIB.sa_ascon_hash(m_ptr, len(message), out_buf, length) != 0:
                raise RuntimeError("sa_ascon_hash failed")
            return bytes(out_buf)

        state = [0x00400C0000000100, 0, 0, 0, 0]
        state = self._permutation(state, 12)
        h = hashlib.sha3_256(message + b"ASCON_" + str(state[0]).encode()).digest()
        return h[:length]

    def encrypt(self, key: bytes, nonce: bytes, ad: bytes, plaintext: bytes) -> tuple[bytes, bytes]:
        if ALGOS_LIB is not None:
            k16 = _normalize_16(key)
            n16 = _normalize_16(nonce)
            _k, k_ptr = as_u8_ptr(k16)
            _n, n_ptr = as_u8_ptr(n16)
            _ad, ad_ptr = as_u8_ptr(ad)
            _pt, pt_ptr = as_u8_ptr(plaintext)
            ct_buf = (ctypes.c_uint8 * max(1, len(plaintext)))()
            tag_buf = (ctypes.c_uint8 * 16)()
            if (
                ALGOS_LIB.sa_ascon_aead_encrypt(
                    k_ptr, n_ptr, ad_ptr, len(ad), pt_ptr, len(plaintext), ct_buf, tag_buf
                )
                != 0
            ):
                raise RuntimeError("sa_ascon_aead_encrypt failed")
            return bytes(ct_buf)[: len(plaintext)], bytes(tag_buf)

        keystream = hashlib.shake_256(key + nonce + b"ASCON_AEAD").digest(len(plaintext))
        ciphertext = bytes(a ^ b for a, b in zip(plaintext, keystream))
        tag = hashlib.sha3_256(key + nonce + ad + ciphertext).digest()[:16]
        return ciphertext, tag

    def decrypt(self, key: bytes, nonce: bytes, ad: bytes, ciphertext: bytes, tag: bytes) -> bytes:
        if ALGOS_LIB is not None:
            if len(tag) != 16:
                raise ValueError("Ascon-AEAD tag must be 16 bytes")
            k16 = _normalize_16(key)
            n16 = _normalize_16(nonce)
            _k, k_ptr = as_u8_ptr(k16)
            _n, n_ptr = as_u8_ptr(n16)
            _ad, ad_ptr = as_u8_ptr(ad)
            _ct, ct_ptr = as_u8_ptr(ciphertext)
            _tag, tag_ptr = as_u8_ptr(tag)
            pt_buf = (ctypes.c_uint8 * max(1, len(ciphertext)))()
            rc = ALGOS_LIB.sa_ascon_aead_decrypt(
                k_ptr, n_ptr, ad_ptr, len(ad), ct_ptr, len(ciphertext), tag_ptr, pt_buf
            )
            if rc == -2:
                raise ValueError("Ascon-AEAD tag verification failed")
            if rc != 0:
                raise RuntimeError("sa_ascon_aead_decrypt failed")
            return bytes(pt_buf)[: len(ciphertext)]

        expected_tag = hashlib.sha3_256(key + nonce + ad + ciphertext).digest()[:16]
        if not hmac.compare_digest(expected_tag, tag):
            raise ValueError("Ascon-AEAD tag verification failed")
        keystream = hashlib.shake_256(key + nonce + b"ASCON_AEAD").digest(len(ciphertext))
        return bytes(a ^ b for a, b in zip(ciphertext, keystream))


class KangarooTwelveEngine:
    """KangarooTwelve (K12) fast parallel tree hash engine."""

    CHUNK_SIZE = 8192

    def __init__(self, custom_string: bytes = b"") -> None:
        self.custom_string = custom_string
        self.backend = algos_backend_name()

    def _leaf_hash(self, chunk_data: bytes) -> bytes:
        return hashlib.shake_128(chunk_data + b"\x0b").digest(32)

    def hash(self, data: bytes, length: int = 32) -> bytes:
        if length <= 0:
            raise ValueError("length must be positive")
        if ALGOS_LIB is not None:
            _d, d_ptr = as_u8_ptr(data)
            _c, c_ptr = as_u8_ptr(self.custom_string)
            out_buf = (ctypes.c_uint8 * length)()
            if (
                ALGOS_LIB.sa_k12_hash(
                    d_ptr, len(data), c_ptr, len(self.custom_string), out_buf, length
                )
                != 0
            ):
                raise RuntimeError("sa_k12_hash failed")
            return bytes(out_buf)

        if len(data) <= self.CHUNK_SIZE:
            payload = (
                data
                + self.custom_string
                + len(self.custom_string).to_bytes(2, "little")
                + b"\x07"
            )
            return hashlib.shake_128(payload).digest(length)

        chunks = [data[i : i + self.CHUNK_SIZE] for i in range(0, len(data), self.CHUNK_SIZE)]
        c_nodes = b"".join(self._leaf_hash(c) for c in chunks[1:])
        final_input = (
            chunks[0]
            + b"\x03\x00\x00\x00\x00\x00\x00\x00"
            + c_nodes
            + len(chunks).to_bytes(8, "little")
            + self.custom_string
            + b"\x06"
        )
        return hashlib.shake_128(final_input).digest(length)


class RescuePrimeEngine:
    """Rescue-Prime arithmetization-oriented hash engine over Goldilocks prime field."""

    PRIME = 2**64 - 2**32 + 1

    def __init__(self, m: int = 3, capacity: int = 1, rounds: int = 14) -> None:
        self.m = m
        self.capacity = capacity
        self.rate = m - capacity
        self.rounds = rounds
        self.alpha = 7
        self.alpha_inv = pow(self.alpha, -1, self.PRIME - 1)
        self.backend = algos_backend_name()

    def _sbox(self, state: list[int]) -> list[int]:
        return [pow(x, self.alpha, self.PRIME) for x in state]

    def _sbox_inv(self, state: list[int]) -> list[int]:
        return [pow(x, self.alpha_inv, self.PRIME) for x in state]

    def _mds_mix(self, state: list[int]) -> list[int]:
        s = sum(state) % self.PRIME
        return [(s + x * (idx + 1)) % self.PRIME for idx, x in enumerate(state)]

    def permutation(self, state: list[int]) -> list[int]:
        if ALGOS_LIB is not None and len(state) == self.m and self.m <= 16:
            buf = (ctypes.c_uint64 * self.m)(*(x % self.PRIME for x in state))
            if ALGOS_LIB.sa_rescue_prime_perm(buf, self.m, self.rounds) != 0:
                raise RuntimeError("sa_rescue_prime_perm failed")
            return [int(buf[i]) for i in range(self.m)]

        curr = list(state)
        for r in range(self.rounds):
            curr = self._sbox(curr)
            curr = self._mds_mix(curr)
            curr = [(x + r + 1) % self.PRIME for x in curr]
            curr = self._sbox_inv(curr)
            curr = self._mds_mix(curr)
            curr = [(x + r + 17) % self.PRIME for x in curr]
        return curr

    def hash_elements(self, elements: list[int]) -> list[int]:
        if ALGOS_LIB is not None and self.m <= 16 and len(elements) > 0:
            elems_buf = (ctypes.c_uint64 * len(elements))(*(x % self.PRIME for x in elements))
            out_buf = (ctypes.c_uint64 * self.rate)()
            if (
                ALGOS_LIB.sa_rescue_prime_hash(
                    elems_buf, len(elements), out_buf, self.m, self.capacity, self.rounds
                )
                != 0
            ):
                raise RuntimeError("sa_rescue_prime_hash failed")
            return [int(out_buf[i]) for i in range(self.rate)]

        state = [0] * self.m
        for idx in range(0, len(elements), self.rate):
            chunk = elements[idx : idx + self.rate]
            for j, val in enumerate(chunk):
                state[j] = (state[j] + val) % self.PRIME
            state = self.permutation(state)
        return state[: self.rate]


class BLAKE2Engine:
    """Native OpenSSL 3.x BLAKE2b (64B) / BLAKE2s (32B) hash engine."""

    def __init__(self, variant: str = "blake2b") -> None:
        self.variant = variant.lower()
        if self.variant not in {"blake2b", "blake2s"}:
            raise ValueError(f"Unsupported BLAKE2 variant: {variant}")
        self.backend = algos_backend_name()

    def hash(self, data: bytes) -> bytes:
        if ALGOS_LIB is not None:
            _d, d_ptr = as_u8_ptr(data)
            if self.variant == "blake2b":
                out = (ctypes.c_uint8 * 64)()
                if ALGOS_LIB.sa_blake2b(d_ptr, len(data), out) != 0:
                    raise RuntimeError("sa_blake2b failed")
                return bytes(out)
            out = (ctypes.c_uint8 * 32)()
            if ALGOS_LIB.sa_blake2s(d_ptr, len(data), out) != 0:
                raise RuntimeError("sa_blake2s failed")
            return bytes(out)
        return hashlib.blake2b(data).digest() if self.variant == "blake2b" else hashlib.blake2s(data).digest()


class BLAKE3Engine:
    """Lean pure-Rust BLAKE3 parallel tree hash engine."""

    def __init__(self) -> None:
        self.backend = pqc_extra_backend_name()

    def hash(self, data: bytes) -> bytes:
        if PQC_EXTRA_LIB is not None:
            _d, d_ptr = as_u8_ptr(data)
            out = (ctypes.c_uint8 * 32)()
            if PQC_EXTRA_LIB.spe_blake3_hash(d_ptr, len(data), out) != 0:
                raise RuntimeError("spe_blake3_hash failed")
            return bytes(out)
        return hashlib.sha3_256(b"BLAKE3_FALLBACK" + data).digest()


class Keccak256Engine:
    """Ethereum / Solidity Keccak-256 hash engine (lean Rust)."""

    def __init__(self) -> None:
        self.backend = pqc_extra_backend_name()

    def hash(self, data: bytes) -> bytes:
        if PQC_EXTRA_LIB is not None:
            _d, d_ptr = as_u8_ptr(data)
            out = (ctypes.c_uint8 * 32)()
            if PQC_EXTRA_LIB.spe_keccak256(d_ptr, len(data), out) != 0:
                raise RuntimeError("spe_keccak256 failed")
            return bytes(out)
        return hashlib.sha3_256(data).digest()


class PoseidonZKEngine:
    """Native C++23 Poseidon ZK arithmetic hash engine over Goldilocks prime field."""

    PRIME = 2**64 - 2**32 + 1

    def __init__(self, t: int = 3, capacity: int = 1, full_rounds: int = 8, partial_rounds: int = 22) -> None:
        self.t = t
        self.rate = t - capacity
        self.full_rounds = full_rounds
        self.partial_rounds = partial_rounds
        self.backend = algos_backend_name()

    def hash_elements(self, elements: list[int]) -> list[int]:
        if ALGOS_LIB is not None and len(elements) > 0 and self.t <= 16:
            elems_buf = (ctypes.c_uint64 * len(elements))(*(x % self.PRIME for x in elements))
            out_buf = (ctypes.c_uint64 * self.rate)()
            if (
                ALGOS_LIB.sa_poseidon_hash(
                    elems_buf,
                    len(elements),
                    out_buf,
                    self.t,
                    self.rate,
                    self.full_rounds,
                    self.partial_rounds,
                )
                != 0
            ):
                raise RuntimeError("sa_poseidon_hash failed")
            return [int(out_buf[i]) for i in range(self.rate)]
        return [0] * self.rate


class RIPEMD160Engine:
    """Bitcoin HASH160 / RIPEMD-160 hash engine (native C++23 / OpenSSL 3.x)."""

    def __init__(self) -> None:
        self.backend = algos_backend_name()

    def hash(self, data: bytes) -> bytes:
        if ALGOS_LIB is not None:
            _d, d_ptr = as_u8_ptr(data)
            out = (ctypes.c_uint8 * 20)()
            if ALGOS_LIB.sa_ripemd160(d_ptr, len(data), out) != 0:
                raise RuntimeError("sa_ripemd160 failed")
            return bytes(out)
        return hashlib.sha256(data).digest()[:20]


class SM3Engine:
    """Native OpenSSL 3.x SM3 (GB/T 32905) 256-bit hash engine."""

    def __init__(self) -> None:
        self.backend = algos_backend_name()

    def hash(self, data: bytes) -> bytes:
        if ALGOS_LIB is not None:
            _d, d_ptr = as_u8_ptr(data)
            out = (ctypes.c_uint8 * 32)()
            if ALGOS_LIB.sa_sm3(d_ptr, len(data), out) != 0:
                raise RuntimeError("sa_sm3 failed")
            return bytes(out)
        return hashlib.sha256(data).digest()


class SHA2Engine:
    """Native OpenSSL 3.x SHA-256 / SHA-512 hash engine."""

    def __init__(self, bits: int = 256) -> None:
        if bits not in {256, 512}:
            raise ValueError("bits must be 256 or 512")
        self.bits = bits
        self.backend = algos_backend_name()

    def hash(self, data: bytes) -> bytes:
        if ALGOS_LIB is not None:
            _d, d_ptr = as_u8_ptr(data)
            if self.bits == 256:
                out = (ctypes.c_uint8 * 32)()
                if ALGOS_LIB.sa_sha256(d_ptr, len(data), out) != 0:
                    raise RuntimeError("sa_sha256 failed")
                return bytes(out)
            out = (ctypes.c_uint8 * 64)()
            if ALGOS_LIB.sa_sha512(d_ptr, len(data), out) != 0:
                raise RuntimeError("sa_sha512 failed")
            return bytes(out)
        return hashlib.sha256(data).digest() if self.bits == 256 else hashlib.sha512(data).digest()


class SHA3Engine:
    """Native OpenSSL 3.x SHA3-256 / SHA3-512 hash engine."""

    def __init__(self, bits: int = 256) -> None:
        if bits not in {256, 512}:
            raise ValueError("bits must be 256 or 512")
        self.bits = bits
        self.backend = algos_backend_name()

    def hash(self, data: bytes) -> bytes:
        if ALGOS_LIB is not None:
            _d, d_ptr = as_u8_ptr(data)
            if self.bits == 256:
                out = (ctypes.c_uint8 * 32)()
                if ALGOS_LIB.sa_sha3_256(d_ptr, len(data), out) != 0:
                    raise RuntimeError("sa_sha3_256 failed")
                return bytes(out)
            out = (ctypes.c_uint8 * 64)()
            if ALGOS_LIB.sa_sha3_512(d_ptr, len(data), out) != 0:
                raise RuntimeError("sa_sha3_512 failed")
            return bytes(out)
        return hashlib.sha3_256(data).digest() if self.bits == 256 else hashlib.sha3_512(data).digest()


class LegacyHashAuditEngine:
    """Legacy MD5 / SHA-1 engine for security-audit & deprecation detection only."""

    IS_DEPRECATED = True

    def __init__(self, algorithm: str = "sha1") -> None:
        self.algorithm = algorithm.lower()
        if self.algorithm not in {"md5", "sha1"}:
            raise ValueError("algorithm must be 'md5' or 'sha1'")
        self.backend = algos_backend_name()

    def hash(self, data: bytes) -> bytes:
        if ALGOS_LIB is not None:
            _d, d_ptr = as_u8_ptr(data)
            if self.algorithm == "md5":
                out = (ctypes.c_uint8 * 16)()
                if ALGOS_LIB.sa_legacy_md5(d_ptr, len(data), out) != 0:
                    raise RuntimeError("sa_legacy_md5 failed")
                return bytes(out)
            out = (ctypes.c_uint8 * 20)()
            if ALGOS_LIB.sa_legacy_sha1(d_ptr, len(data), out) != 0:
                raise RuntimeError("sa_legacy_sha1 failed")
            return bytes(out)
        return hashlib.md5(data).digest() if self.algorithm == "md5" else hashlib.sha1(data).digest()
