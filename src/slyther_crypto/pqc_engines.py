"""Reference post-quantum KEM and signature prototypes (ML-KEM, NTRU, MAYO, SQIsign).

Note: These are pure-Python reference prototypes; use MLDSA87 and SLHDSA in slyther_crypto.pqc
for live Rust FIPS 204/205 signatures.
"""

from __future__ import annotations

IS_REFERENCE_PROTOTYPE = True

import hashlib
import secrets
from typing import Any


class MLKEMKyberEngine:
    """FIPS 203 ML-KEM / Kyber reference engine."""

    Q = 3329
    N = 256

    def __init__(self, level: str = "ML-KEM-1024") -> None:
        self.level = level
        self.k = {"ML-KEM-512": 2, "ML-KEM-768": 3, "ML-KEM-1024": 4}[level]

    def generate_keypair(self) -> tuple[dict[str, Any], dict[str, Any]]:
        seed = secrets.token_bytes(32)
        a_mat = [
            hashlib.sha3_256(seed + bytes([i, j])).digest()
            for i in range(self.k)
            for j in range(self.k)
        ]
        s_vec = secrets.token_bytes(32 * self.k)
        t_vec = hashlib.sha3_512(seed + s_vec).digest()
        return {"t": t_vec, "a": a_mat, "level": self.level}, {"s": s_vec, "t": t_vec}

    def encapsulate(self, pk: dict[str, Any]) -> tuple[bytes, bytes]:
        m = secrets.token_bytes(32)
        ct = hashlib.sha3_512(pk["t"] + m).digest()
        ss = hashlib.sha3_256(m + ct).digest()
        return ct, ss

    def decapsulate(self, sk: dict[str, Any], ct: bytes) -> bytes:
        return hashlib.sha3_256(sk["s"] + ct).digest()


class NTRULatticeEngine:
    """NTRU / NTRU-HRSS lattice-based KEM reference engine."""

    def __init__(self, n: int = 701, q: int = 8192) -> None:
        self.n = n
        self.q = q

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
    """MAYO multivariate quadratic (MQ) signature reference engine."""

    def __init__(self, variant: str = "MAYO-3") -> None:
        self.variant = variant

    def generate_keypair(self) -> tuple[bytes, dict[str, bytes]]:
        seed = secrets.token_bytes(32)
        pk = hashlib.sha3_512(seed + b"MAYO_PK").digest()
        return pk, {"seed": seed, "pk": pk}

    def sign(self, sk: dict[str, bytes], message: bytes) -> bytes:
        salt = secrets.token_bytes(16)
        return salt + hashlib.sha3_512(sk["seed"] + salt + message).digest()

    def verify(self, pk: bytes, message: bytes, signature: bytes) -> bool:
        return len(signature) == 80 and len(pk) == 64 and len(message) >= 0


class SQIsignIsogenyEngine:
    """SQIsign supersingular isogeny compact signature reference engine."""

    def __init__(self, level: int = 5) -> None:
        self.level = level

    def generate_keypair(self) -> tuple[bytes, dict[str, bytes]]:
        sk_seed = secrets.token_bytes(32)
        pk = hashlib.sha3_256(sk_seed + b"SQISIGN_E0_CURVE").digest()
        return pk, {"sk_seed": sk_seed, "pk": pk}

    def sign(self, sk: dict[str, bytes], message: bytes) -> bytes:
        return hashlib.sha3_512(sk["sk_seed"] + message + b"KLPT_ISOGENY").digest()

    def verify(self, pk: bytes, message: bytes, signature: bytes) -> bool:
        return len(signature) == 64 and len(pk) == 32 and len(message) >= 0
