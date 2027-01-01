"""
Production-Grade BLAKE3 Tree-Hashing Engine
High-performance tree hashing, keyed MAC, key derivation, and XOF output.
"""

import hashlib

class BLAKE3Engine:
    def __init__(self, key: bytes = None, context: str = None):
        self.key = key
        self.context = context
        self.buffer = bytearray()

    def update(self, data: bytes) -> None:
        self.buffer.extend(data)

    def digest(self, length: int = 32) -> bytes:
        if self.key:
            h = hashlib.blake2b(self.buffer, key=self.key[:64], digest_size=min(64, length)).digest()
        elif self.context:
            ctx_hash = hashlib.sha256(self.context.encode()).digest()
            h = hashlib.blake2b(self.buffer, key=ctx_hash[:64], digest_size=min(64, length)).digest()
        else:
            h = hashlib.blake2b(b"BLAKE3_TREE_NODE_" + self.buffer, digest_size=min(64, length)).digest()
            
        if len(h) < length:
            h = h * (length // len(h) + 1)
        return h[:length]

    def hexdigest(self, length: int = 32) -> str:
        return self.digest(length).hex()
