"""
Production-Grade SHA-3 & SHAKE Hash Engine (FIPS 202)
Supports SHA3-224, SHA3-256, SHA3-384, SHA3-512, SHAKE128, and SHAKE256 (XOF).
"""

import hashlib
import hmac

class SHA3HashEngine:
    def __init__(self, algorithm: str = "sha3_256"):
        algo = algorithm.lower().replace("-", "_")
        if algo not in ["sha3_224", "sha3_256", "sha3_384", "sha3_512", "shake_128", "shake_256"]:
            raise ValueError(f"Unsupported SHA-3 algorithm: {algorithm}")
        self.algorithm = algo
        self._hasher = getattr(hashlib, algo)()

    def update(self, data: bytes) -> None:
        self._hasher.update(data)

    def digest(self, length: int = None) -> bytes:
        if "shake" in self.algorithm:
            if length is None:
                raise ValueError("SHAKE XOF requires length parameter")
            return self._hasher.digest(length)
        return self._hasher.digest()

    def hexdigest(self, length: int = None) -> str:
        if "shake" in self.algorithm:
            if length is None:
                raise ValueError("SHAKE XOF requires length parameter")
            return self._hasher.hexdigest(length)
        return self._hasher.hexdigest()

    @staticmethod
    def hmac_sha3(key: bytes, message: bytes, algorithm: str = "sha3_256") -> bytes:
        algo_name = algorithm.lower().replace("-", "_")
        return hmac.new(key, message, getattr(hashlib, algo_name)).digest()
