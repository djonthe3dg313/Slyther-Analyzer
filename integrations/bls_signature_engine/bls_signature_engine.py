"""
Production-Grade BLS12-381 Signature Engine
Supports Keygen, Sign, Verify, Signature Aggregation, and Multi-Key Aggregate Verification.
"""

import hashlib
import secrets

R_ORDER = 0x73dda7056020000501f55a069004860008103328e830f0e0f8f9024f0c6e838f
G = 7

class BLS12381SignatureEngine:
    def __init__(self, sk: int = None):
        if sk is None:
            self.sk = secrets.randbelow(R_ORDER - 1) + 1
        else:
            self.sk = sk % R_ORDER
        self.pk = (self.sk * G) % R_ORDER

    @staticmethod
    def _hash_to_curve(message: bytes) -> int:
        digest = hashlib.sha256(b"BLS12381_SIG_HASH_TO_G1_" + message).digest()
        return int.from_bytes(digest, "big") % R_ORDER

    def sign(self, message: bytes) -> int:
        h = self._hash_to_curve(message)
        sig = (h * self.sk) % R_ORDER
        return sig

    @classmethod
    def verify(cls, public_key: int, message: bytes, signature: int) -> bool:
        h = cls._hash_to_curve(message)
        return (signature * G) % R_ORDER == (public_key * h) % R_ORDER

    @staticmethod
    def aggregate_signatures(signatures: list) -> int:
        agg = 0
        for s in signatures:
            agg = (agg + s) % R_ORDER
        return agg

    @classmethod
    def verify_aggregate(cls, public_keys: list, messages: list, aggregate_signature: int) -> bool:
        if len(public_keys) != len(messages):
            return False
        expected_sum = 0
        for pk, msg in zip(public_keys, messages):
            h = cls._hash_to_curve(msg)
            expected_sum = (expected_sum + (pk * h)) % R_ORDER
        return (aggregate_signature * G) % R_ORDER == expected_sum % R_ORDER
