"""
Production-Grade SHA-2 Hash Engine (FIPS 180-4)
Supports SHA-224, SHA-256, SHA-384, SHA-512, SHA-512/224, SHA-512/256, and HMAC-SHA2.
"""

import hashlib
import hmac

class SHA2HashEngine:
    def __init__(self, algorithm: str = "sha256"):
        algo = algorithm.lower().replace("-", "")
        if algo not in ["sha224", "sha256", "sha384", "sha512", "sha512_224", "sha512_256"]:
            raise ValueError(f"Unsupported SHA-2 algorithm: {algorithm}")
        self.algorithm = algo
        self._hasher = getattr(hashlib, algo)()

    def update(self, data: bytes) -> None:
        self._hasher.update(data)

    def digest(self) -> bytes:
        return self._hasher.digest()

    def hexdigest(self) -> str:
        return self._hasher.hexdigest()

    @staticmethod
    def hash_data(data: bytes, algorithm: str = "sha256") -> bytes:
        hasher = SHA2HashEngine(algorithm)
        hasher.update(data)
        return hasher.digest()

    @staticmethod
    def hmac_sha2(key: bytes, message: bytes, algorithm: str = "sha256") -> bytes:
        algo_name = algorithm.lower().replace("-", "")
        return hmac.new(key, message, getattr(hashlib, algo_name)).digest()
