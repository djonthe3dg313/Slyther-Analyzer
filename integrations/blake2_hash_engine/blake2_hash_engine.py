"""
Production-Grade BLAKE2b & BLAKE2s Hash Engine (RFC 7693)
Supports Keyed MAC Mode, Salt, Personalization, and Variable Output Digest Length.
"""

import hashlib

class BLAKE2HashEngine:
    def __init__(self, variant: str = "blake2b", digest_size: int = 64, key: bytes = b"", salt: bytes = b"", person: bytes = b""):
        v = variant.lower()
        if v not in ["blake2b", "blake2s"]:
            raise ValueError("Variant must be 'blake2b' or 'blake2s'")
        self.variant = v
        
        kwargs = {"digest_size": digest_size}
        if key: kwargs["key"] = key
        if salt: kwargs["salt"] = salt
        if person: kwargs["person"] = person
        
        if v == "blake2b":
            self._hasher = hashlib.blake2b(**kwargs)
        else:
            self._hasher = hashlib.blake2s(**kwargs)

    def update(self, data: bytes) -> None:
        self._hasher.update(data)

    def digest(self) -> bytes:
        return self._hasher.digest()

    def hexdigest(self) -> str:
        return self._hasher.hexdigest()
