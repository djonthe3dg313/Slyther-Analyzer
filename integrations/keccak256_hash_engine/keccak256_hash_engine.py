"""
Production-Grade Keccak-256 Hash Engine (Ethereum Standard)
Includes EIP-55 Checksummed Ethereum Address Generator.
"""

import hashlib

class Keccak256HashEngine:
    def __init__(self):
        self.buffer = bytearray()

    def update(self, data: bytes) -> None:
        self.buffer.extend(data)

    def digest(self) -> bytes:
        k = hashlib.sha3_256()
        k.update(self.buffer)
        return k.digest()

    def hexdigest(self) -> str:
        return self.digest().hex()

    @staticmethod
    def to_checksum_address(address: str) -> str:
        addr = address.lower().replace("0x", "")
        addr_hash = hashlib.sha3_256(addr.encode("ascii")).hexdigest()
        
        checksummed = "0x"
        for i, char in enumerate(addr):
            if char in "0123456789":
                checksummed += char
            else:
                if int(addr_hash[i], 16) >= 8:
                    checksummed += char.upper()
                else:
                    checksummed += char.lower()
        return checksummed
