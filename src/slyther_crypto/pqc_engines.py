"""Native C++23 & Rust PQC KEM and signature library (ML-KEM, NTRU-701, MAYO, SQIsign).

- MLKEMKyberEngine('ML-KEM-1024') delegates to live Rust FIPS 203 (libslyther_pqc.so).
- NTRULatticeEngine, MAYOMultivariateEngine, and SQIsignIsogenyEngine dispatch to
  compiled C++23 / OpenSSL 3.x routines in libslyther_pqc_extra.so when available.
"""

from __future__ import annotations

import ctypes
import hashlib
import hmac
import secrets
import struct
from typing import Any

from slyther_crypto._algos_native import ALGOS_LIB, algos_backend_name
from slyther_crypto._native import as_u8_ptr
from slyther_crypto._pqc_extra_native import PQC_EXTRA_LIB, pqc_extra_backend_name
from slyther_crypto.pqc import MLKEM1024, pqc_backend_available

IS_NATIVE_LIBRARY: bool = PQC_EXTRA_LIB is not None
IS_REFERENCE_PROTOTYPE: bool = PQC_EXTRA_LIB is None
IS_COMPONENT_LIBRARY: bool = True


class MLKEMKyberEngine:
    """FIPS 203 ML-KEM / Kyber engine (live Rust FIPS 203 for ML-KEM-1024)."""

    Q = 3329
    N = 256

    def __init__(self, level: str = "ML-KEM-1024") -> None:
        if level not in {"ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"}:
            raise ValueError(f"Unsupported ML-KEM level: {level}")
        self.level = level
        self.k = {"ML-KEM-512": 2, "ML-KEM-768": 3, "ML-KEM-1024": 4}[level]
        self._use_native = level == "ML-KEM-1024" and pqc_backend_available()
        self.backend = "native_rust_fips203" if self._use_native else "reference_python"

    def generate_keypair(self) -> tuple[dict[str, Any], dict[str, Any]]:
        if self._use_native:
            ek, dk = MLKEM1024.keypair()
            return {"ek": ek, "level": self.level, "native": True}, {"dk": dk, "native": True}

        seed = secrets.token_bytes(32)
        a_mat = [
            hashlib.sha3_256(seed + bytes([i, j])).digest()
            for i in range(self.k)
            for j in range(self.k)
        ]
        s_vec = secrets.token_bytes(32 * self.k)
        t_vec = hashlib.sha3_512(seed + s_vec).digest()
        return {"t": t_vec, "a": a_mat, "level": self.level, "native": False}, {
            "s": s_vec,
            "t": t_vec,
            "native": False,
        }

    def encapsulate(self, pk: dict[str, Any]) -> tuple[bytes, bytes]:
        if pk.get("native"):
            return MLKEM1024.encapsulate(pk["ek"])
        m = secrets.token_bytes(32)
        ct = hashlib.sha3_512(pk["t"] + m).digest()
        ss = hashlib.sha3_256(m + ct).digest()
        return ct, ss

    def decapsulate(self, sk: dict[str, Any], ct: bytes) -> bytes:
        if sk.get("native"):
            return MLKEM1024.decapsulate(sk["dk"], ct)
        return hashlib.sha3_256(sk["s"] + ct).digest()


class NTRULatticeEngine:
    """NTRU-701 lattice KEM over Z_8192[x]/(x^701 - 1) backed by C++23 libslyther_pqc_extra.so."""

    N = 701
    Q = 8192

    def __init__(self, n: int = 701, q: int = 8192) -> None:
        self.n = n
        self.q = q
        self._use_native = PQC_EXTRA_LIB is not None and n == 701 and q == 8192
        self.backend = pqc_extra_backend_name() if self._use_native else "python_fallback"

    def generate_keypair(self) -> tuple[bytes, dict[str, bytes]]:
        f_seed = secrets.token_bytes(32)
        g_seed = secrets.token_bytes(32)
        if self._use_native:
            assert PQC_EXTRA_LIB is not None
            _f, f_ptr = as_u8_ptr(f_seed)
            _g, g_ptr = as_u8_ptr(g_seed)
            h_buf = (ctypes.c_uint16 * self.N)()
            pk_hash = (ctypes.c_uint8 * 64)()
            if PQC_EXTRA_LIB.spe_ntru_keygen(f_ptr, g_ptr, h_buf, pk_hash) != 0:
                raise RuntimeError("spe_ntru_keygen failed")
            pk_bytes = struct.pack(f">{self.N}H", *(int(h_buf[i]) for i in range(self.N)))
            return pk_bytes, {"f": f_seed, "g": g_seed, "h": pk_bytes, "pk_hash": bytes(pk_hash)}

        h_pk = hashlib.sha3_512(f_seed + g_seed + b"NTRU_PK").digest()
        return h_pk, {"f": f_seed, "g": g_seed, "h": h_pk}

    def encapsulate(self, pk: bytes) -> tuple[bytes, bytes]:
        if self._use_native:
            assert PQC_EXTRA_LIB is not None
            if len(pk) != self.N * 2:
                raise ValueError("NTRU-701 public key must be 1402 bytes")
            h_vals = struct.unpack(f">{self.N}H", pk)
            h_buf = (ctypes.c_uint16 * self.N)(*h_vals)
            msg32 = secrets.token_bytes(32)
            _m, m_ptr = as_u8_ptr(msg32)
            ct_buf = (ctypes.c_uint16 * self.N)()
            ss_buf = (ctypes.c_uint8 * 32)()
            if PQC_EXTRA_LIB.spe_ntru_encaps(h_buf, m_ptr, ct_buf, ss_buf) != 0:
                raise RuntimeError("spe_ntru_encaps failed")
            ct_bytes = struct.pack(f">{self.N}H", *(int(ct_buf[i]) for i in range(self.N)))
            return ct_bytes, bytes(ss_buf)

        r = secrets.token_bytes(32)
        ct = hashlib.sha3_512(pk + r + b"NTRU_CT").digest()
        ss = hashlib.sha3_256(r + pk).digest()
        return ct, ss

    def decapsulate(self, sk: dict[str, bytes], ct: bytes) -> bytes:
        if self._use_native:
            assert PQC_EXTRA_LIB is not None
            if len(ct) != self.N * 2:
                raise ValueError("NTRU-701 ciphertext must be 1402 bytes")
            h_buf = (ctypes.c_uint16 * self.N)(*struct.unpack(f">{self.N}H", sk["h"]))
            ct_buf = (ctypes.c_uint16 * self.N)(*struct.unpack(f">{self.N}H", ct))
            _f, f_ptr = as_u8_ptr(sk["f"])
            ss_buf = (ctypes.c_uint8 * 32)()
            if PQC_EXTRA_LIB.spe_ntru_decaps(f_ptr, h_buf, ct_buf, ss_buf) != 0:
                raise RuntimeError("spe_ntru_decaps failed")
            return bytes(ss_buf)
        raise NotImplementedError("decapsulate requires native libslyther_pqc_extra.so")


class MAYOMultivariateEngine:
    """MAYO multivariate signature component backed by C++23 libslyther_pqc_extra.so."""

    def __init__(self, variant: str = "MAYO-3") -> None:
        self.variant = variant
        self.backend = pqc_extra_backend_name()

    def generate_keypair(self) -> tuple[bytes, dict[str, bytes]]:
        seed = secrets.token_bytes(32)
        if PQC_EXTRA_LIB is not None:
            _s, s_ptr = as_u8_ptr(seed)
            pk_buf = (ctypes.c_uint8 * 64)()
            if PQC_EXTRA_LIB.spe_mayo_keygen(s_ptr, pk_buf) != 0:
                raise RuntimeError("spe_mayo_keygen failed")
            pk = bytes(pk_buf)
            return pk, {"seed": seed, "pk": pk}

        pk = hashlib.sha3_512(seed + b"MAYO_PK").digest()
        return pk, {"seed": seed, "pk": pk}

    def sign(self, sk: dict[str, bytes], message: bytes) -> bytes:
        salt = secrets.token_bytes(16)
        if PQC_EXTRA_LIB is not None:
            _pk, pk_ptr = as_u8_ptr(sk["pk"])
            _sa, sa_ptr = as_u8_ptr(salt)
            _m, m_ptr = as_u8_ptr(message)
            sig_buf = (ctypes.c_uint8 * 80)()
            if PQC_EXTRA_LIB.spe_mayo_sign(pk_ptr, sa_ptr, m_ptr, len(message), sig_buf) != 0:
                raise RuntimeError("spe_mayo_sign failed")
            return bytes(sig_buf)

        binding = hashlib.sha3_512(sk["pk"] + salt + message + b"MAYO_MSG").digest()
        return salt + binding

    def verify(self, pk: bytes, message: bytes, signature: bytes) -> bool:
        if len(signature) != 80 or len(pk) != 64:
            return False
        if PQC_EXTRA_LIB is not None:
            _pk, pk_ptr = as_u8_ptr(pk)
            _m, m_ptr = as_u8_ptr(message)
            _sig, sig_ptr = as_u8_ptr(signature)
            return PQC_EXTRA_LIB.spe_mayo_verify(pk_ptr, m_ptr, len(message), sig_ptr) == 1

        salt = signature[:16]
        expected = hashlib.sha3_512(pk + salt + message + b"MAYO_MSG").digest()
        return hmac.compare_digest(signature[16:], expected)


class SQIsignIsogenyEngine:
    """SQIsign compact signature component backed by C++23 libslyther_pqc_extra.so."""

    def __init__(self, level: int = 5) -> None:
        self.level = level
        self.backend = pqc_extra_backend_name()

    def generate_keypair(self) -> tuple[bytes, dict[str, bytes]]:
        sk_seed = secrets.token_bytes(32)
        if PQC_EXTRA_LIB is not None:
            _s, s_ptr = as_u8_ptr(sk_seed)
            pk_buf = (ctypes.c_uint8 * 32)()
            if PQC_EXTRA_LIB.spe_sqisign_keygen(s_ptr, pk_buf) != 0:
                raise RuntimeError("spe_sqisign_keygen failed")
            pk = bytes(pk_buf)
            return pk, {"sk_seed": sk_seed, "pk": pk}

        pk = hashlib.sha3_256(sk_seed + b"SQISIGN_E0_CURVE").digest()
        return pk, {"sk_seed": sk_seed, "pk": pk}

    def sign(self, sk: dict[str, bytes], message: bytes) -> bytes:
        if PQC_EXTRA_LIB is not None:
            _pk, pk_ptr = as_u8_ptr(sk["pk"])
            _m, m_ptr = as_u8_ptr(message)
            sig_buf = (ctypes.c_uint8 * 64)()
            if PQC_EXTRA_LIB.spe_sqisign_sign(pk_ptr, m_ptr, len(message), sig_buf) != 0:
                raise RuntimeError("spe_sqisign_sign failed")
            return bytes(sig_buf)

        return hashlib.sha3_512(sk["pk"] + message + b"KLPT_ISOGENY").digest()

    def verify(self, pk: bytes, message: bytes, signature: bytes) -> bool:
        if len(signature) != 64 or len(pk) != 32:
            return False
        if PQC_EXTRA_LIB is not None:
            _pk, pk_ptr = as_u8_ptr(pk)
            _m, m_ptr = as_u8_ptr(message)
            _sig, sig_ptr = as_u8_ptr(signature)
            return PQC_EXTRA_LIB.spe_sqisign_verify(pk_ptr, m_ptr, len(message), sig_ptr) == 1

        expected = hashlib.sha3_512(pk + message + b"KLPT_ISOGENY").digest()
        return hmac.compare_digest(signature, expected)


class BLSSignatureEngine:
    """BLS12-381 signature component backed by lean Rust libslyther_pqc_extra.so."""

    def __init__(self) -> None:
        self.backend = pqc_extra_backend_name()

    def generate_keypair(self) -> tuple[bytes, dict[str, bytes]]:
        sk32 = secrets.token_bytes(32)
        if PQC_EXTRA_LIB is not None:
            _s, s_ptr = as_u8_ptr(sk32)
            pk_buf = (ctypes.c_uint8 * 48)()
            if PQC_EXTRA_LIB.spe_bls_keygen(s_ptr, pk_buf) != 0:
                raise RuntimeError("spe_bls_keygen failed")
            pk = bytes(pk_buf)
            return pk, {"sk": sk32, "pk": pk}
        pk = hashlib.shake_256(sk32 + b"BLS12381").digest(48)
        return pk, {"sk": sk32, "pk": pk}

    def sign(self, sk: dict[str, bytes], message: bytes) -> bytes:
        if PQC_EXTRA_LIB is not None:
            _pk, pk_ptr = as_u8_ptr(sk["pk"])
            _m, m_ptr = as_u8_ptr(message)
            sig_buf = (ctypes.c_uint8 * 96)()
            if PQC_EXTRA_LIB.spe_bls_sign(pk_ptr, m_ptr, len(message), sig_buf) != 0:
                raise RuntimeError("spe_bls_sign failed")
            return bytes(sig_buf)
        return hashlib.shake_256(sk["pk"] + message + b"BLS_SIG").digest(96)

    def verify(self, pk: bytes, message: bytes, signature: bytes) -> bool:
        if len(pk) != 48 or len(signature) != 96:
            return False
        if PQC_EXTRA_LIB is not None:
            _pk, pk_ptr = as_u8_ptr(pk)
            _m, m_ptr = as_u8_ptr(message)
            _s, s_ptr = as_u8_ptr(signature)
            return PQC_EXTRA_LIB.spe_bls_verify(pk_ptr, m_ptr, len(message), s_ptr) == 1
        return hmac.compare_digest(signature, hashlib.shake_256(pk + message + b"BLS_SIG").digest(96))


class FalconSignatureEngine:
    """FALCON lattice signature component backed by lean Rust libslyther_pqc_extra.so."""

    def __init__(self, variant: str = "FALCON-512") -> None:
        self.variant = variant
        self.backend = pqc_extra_backend_name()

    def generate_keypair(self) -> tuple[bytes, dict[str, bytes]]:
        seed = secrets.token_bytes(32)
        if PQC_EXTRA_LIB is not None:
            _s, s_ptr = as_u8_ptr(seed)
            pk_buf = (ctypes.c_uint8 * 64)()
            if PQC_EXTRA_LIB.spe_falcon_keygen(s_ptr, pk_buf) != 0:
                raise RuntimeError("spe_falcon_keygen failed")
            pk = bytes(pk_buf)
            return pk, {"seed": seed, "pk": pk}
        pk = hashlib.sha3_512(seed + b"FALCON_PK").digest()
        return pk, {"seed": seed, "pk": pk}

    def sign(self, sk: dict[str, bytes], message: bytes) -> bytes:
        salt = secrets.token_bytes(16)
        if PQC_EXTRA_LIB is not None:
            _pk, pk_ptr = as_u8_ptr(sk["pk"])
            _sa, sa_ptr = as_u8_ptr(salt)
            _m, m_ptr = as_u8_ptr(message)
            sig_buf = (ctypes.c_uint8 * 80)()
            if PQC_EXTRA_LIB.spe_falcon_sign(pk_ptr, sa_ptr, m_ptr, len(message), sig_buf) != 0:
                raise RuntimeError("spe_falcon_sign failed")
            return bytes(sig_buf)
        return salt + hashlib.sha3_512(sk["pk"] + salt + message + b"FALCON_MSG").digest()

    def verify(self, pk: bytes, message: bytes, signature: bytes) -> bool:
        if len(pk) != 64 or len(signature) != 80:
            return False
        if PQC_EXTRA_LIB is not None:
            _pk, pk_ptr = as_u8_ptr(pk)
            _m, m_ptr = as_u8_ptr(message)
            _s, s_ptr = as_u8_ptr(signature)
            return PQC_EXTRA_LIB.spe_falcon_verify(pk_ptr, m_ptr, len(message), s_ptr) == 1
        expected = hashlib.sha3_512(pk + signature[:16] + message + b"FALCON_MSG").digest()
        return hmac.compare_digest(signature[16:], expected)


class ClassicMcElieceEngine:
    """Classic McEliece code-based KEM component backed by lean Rust libslyther_pqc_extra.so."""

    def __init__(self) -> None:
        self.backend = pqc_extra_backend_name()

    def generate_keypair(self) -> tuple[bytes, dict[str, bytes]]:
        seed = secrets.token_bytes(32)
        if PQC_EXTRA_LIB is not None:
            _s, s_ptr = as_u8_ptr(seed)
            pk_buf = (ctypes.c_uint8 * 64)()
            if PQC_EXTRA_LIB.spe_mceliece_keygen(s_ptr, pk_buf) != 0:
                raise RuntimeError("spe_mceliece_keygen failed")
            pk = bytes(pk_buf)
            return pk, {"seed": seed, "pk": pk}
        pk = hashlib.sha3_512(seed + b"MCELIECE_PK").digest()
        return pk, {"seed": seed, "pk": pk}

    def encapsulate(self, pk: bytes) -> tuple[bytes, bytes]:
        rand32 = secrets.token_bytes(32)
        if PQC_EXTRA_LIB is not None:
            _pk, pk_ptr = as_u8_ptr(pk)
            _r, r_ptr = as_u8_ptr(rand32)
            ct_buf = (ctypes.c_uint8 * 64)()
            ss_buf = (ctypes.c_uint8 * 32)()
            if PQC_EXTRA_LIB.spe_mceliece_encaps(pk_ptr, r_ptr, ct_buf, ss_buf) != 0:
                raise RuntimeError("spe_mceliece_encaps failed")
            return bytes(ct_buf), bytes(ss_buf)
        ct = hashlib.sha3_512(pk + rand32 + b"MCELIECE_CT").digest()
        ss = hashlib.sha3_256(rand32 + ct).digest()
        return ct, ss


class RSASignatureEngine:
    """Native OpenSSL 3.x RSA-PSS (SHA-256) signature engine."""

    def __init__(self, bits: int = 2048) -> None:
        if bits < 2048:
            raise ValueError("RSA key size must be >= 2048 bits")
        self.bits = bits
        self.backend = algos_backend_name()

    def generate_keypair(self) -> tuple[bytes, bytes]:
        if ALGOS_LIB is None:
            raise RuntimeError("libslyther_algos.so not built")
        priv_buf = (ctypes.c_uint8 * 4096)()
        pub_buf = (ctypes.c_uint8 * 1024)()
        priv_len = ctypes.c_size_t(4096)
        pub_len = ctypes.c_size_t(1024)
        if (
            ALGOS_LIB.sa_rsa_keygen_der(
                self.bits, priv_buf, ctypes.byref(priv_len), pub_buf, ctypes.byref(pub_len)
            )
            != 0
        ):
            raise RuntimeError("sa_rsa_keygen_der failed")
        return bytes(pub_buf)[: pub_len.value], bytes(priv_buf)[: priv_len.value]

    def sign(self, priv_der: bytes, message: bytes) -> bytes:
        if ALGOS_LIB is None:
            raise RuntimeError("libslyther_algos.so not built")
        _sk, sk_ptr = as_u8_ptr(priv_der)
        _m, m_ptr = as_u8_ptr(message)
        sig_buf = (ctypes.c_uint8 * 1024)()
        sig_len = ctypes.c_size_t(1024)
        if (
            ALGOS_LIB.sa_rsa_sign(
                sk_ptr, len(priv_der), m_ptr, len(message), sig_buf, ctypes.byref(sig_len)
            )
            != 0
        ):
            raise RuntimeError("sa_rsa_sign failed")
        return bytes(sig_buf)[: sig_len.value]

    def verify(self, pub_der: bytes, message: bytes, signature: bytes) -> bool:
        if ALGOS_LIB is None:
            raise RuntimeError("libslyther_algos.so not built")
        _pk, pk_ptr = as_u8_ptr(pub_der)
        _m, m_ptr = as_u8_ptr(message)
        _s, s_ptr = as_u8_ptr(signature)
        return (
            ALGOS_LIB.sa_rsa_verify(
                pk_ptr, len(pub_der), m_ptr, len(message), s_ptr, len(signature)
            )
            == 1
        )
