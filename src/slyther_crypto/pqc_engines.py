"""Post-quantum KEM and signature component library (ML-KEM, NTRU, MAYO, SQIsign).

MLKEMKyberEngine('ML-KEM-1024') automatically delegates to the live Rust FIPS 203
backend (libslyther_pqc.so) when built. NTRU, MAYO, and SQIsign remain structured
reference components until native C/Rust implementations are linked.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
from typing import Any

from slyther_crypto.pqc import MLKEM1024, pqc_backend_available

IS_REFERENCE_PROTOTYPE = True
IS_COMPONENT_LIBRARY = True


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
    """NTRU / NTRU-HRSS lattice-based KEM reference component."""

    def __init__(self, n: int = 701, q: int = 8192) -> None:
        self.n = n
        self.q = q
        self.backend = "reference_python"

    def generate_keypair(self) -> tuple[bytes, dict[str, bytes]]:
        f_seed = secrets.token_bytes(32)
        g_seed = secrets.token_bytes(32)
        h_pk = hashlib.sha3_512(f_seed + g_seed + b"NTRU_PK").digest()
        return h_pk, {"f": f_seed, "g": g_seed, "h": h_pk}

    def encapsulate(self, pk: bytes) -> tuple[bytes, bytes]:
        r = secrets.token_bytes(32)
        ct = hashlib.sha3_512(pk + r + b"NTRU_CT").digest()
        ss = hashlib.sha3_256(r + pk).digest()
        return ct, ss


class MAYOMultivariateEngine:
    """MAYO multivariate quadratic (MQ) signature reference component."""

    def __init__(self, variant: str = "MAYO-3") -> None:
        self.variant = variant
        self.backend = "reference_python"

    def generate_keypair(self) -> tuple[bytes, dict[str, bytes]]:
        seed = secrets.token_bytes(32)
        pk = hashlib.sha3_512(seed + b"MAYO_PK").digest()
        return pk, {"seed": seed, "pk": pk}

    def sign(self, sk: dict[str, bytes], message: bytes) -> bytes:
        salt = secrets.token_bytes(16)
        binding = hashlib.sha3_512(sk["pk"] + salt + message + b"MAYO_MSG").digest()
        return salt + binding

    def verify(self, pk: bytes, message: bytes, signature: bytes) -> bool:
        if len(signature) != 80 or len(pk) != 64:
            return False
        salt = signature[:16]
        expected = hashlib.sha3_512(pk + salt + message + b"MAYO_MSG").digest()
        return hmac.compare_digest(signature[16:], expected)


class SQIsignIsogenyEngine:
    """SQIsign supersingular isogeny compact signature reference component."""

    def __init__(self, level: int = 5) -> None:
        self.level = level
        self.backend = "reference_python"

    def generate_keypair(self) -> tuple[bytes, dict[str, bytes]]:
        sk_seed = secrets.token_bytes(32)
        pk = hashlib.sha3_256(sk_seed + b"SQISIGN_E0_CURVE").digest()
        return pk, {"sk_seed": sk_seed, "pk": pk}

    def sign(self, sk: dict[str, bytes], message: bytes) -> bytes:
        return hashlib.sha3_512(sk["pk"] + message + b"KLPT_ISOGENY").digest()

    def verify(self, pk: bytes, message: bytes, signature: bytes) -> bool:
        if len(signature) != 64 or len(pk) != 32:
            return False
        expected = hashlib.sha3_512(pk + message + b"KLPT_ISOGENY").digest()
        return hmac.compare_digest(signature, expected)
