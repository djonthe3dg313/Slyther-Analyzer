"""
Production-Grade Legacy MD5 & SHA-1 Hash Engine (RFC 1321 & RFC 3174)
Includes Deprecation Warnings and Security Migration Wrappers.
"""

import hashlib
import hmac
import warnings

class LegacyHashEngine:
    def __init__(self, algorithm: str = "sha1"):
        algo = algorithm.lower()
        if algo not in ["md5", "sha1"]:
            raise ValueError("Algorithm must be 'md5' or 'sha1'")
        
        warnings.warn(
            f"Use of legacy cryptographic hash {algo.upper()} is cryptographically weak. Consider SHA-256 or SHA-3.",
            UserWarning
        )
        self.algorithm = algo
        self._hasher = getattr(hashlib, algo)()

    def update(self, data: bytes) -> None:
        self._hasher.update(data)

    def digest(self) -> bytes:
        return self._hasher.digest()

    def hexdigest(self) -> str:
        return self._hasher.hexdigest()

    @staticmethod
    def hmac_legacy(key: bytes, message: bytes, algorithm: str = "sha1") -> bytes:
        algo = algorithm.lower()
        return hmac.new(key, message, getattr(hashlib, algo)).digest()
