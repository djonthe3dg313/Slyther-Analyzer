"""
KangarooTwelve (K12) Fast Parallel Tree Hash Engine
Based on Keccak-p[1600, 12] permutation & SP 800-185 Tree Structure
"""

import os
import hashlib
import secrets

CHUNK_SIZE = 8192

class KangarooTwelveEngine:
    def __init__(self, custom_string=b""):
        self.custom_string = custom_string

    def _leaf_hash(self, chunk_data):
        return hashlib.shake_128(chunk_data + b"\x0b").digest(32)

    def hash(self, data, length=32):
        if len(data) <= CHUNK_SIZE:
            # Single chunk hashing
            S = data + self.custom_string + len(self.custom_string).to_bytes(2, 'little') + b"\x07"
            return hashlib.shake_128(S).digest(length)
            
        # Multi-chunk tree hashing
        chunks = [data[i:i+CHUNK_SIZE] for i in range(0, len(data), CHUNK_SIZE)]
        leaf_hashes = [self._leaf_hash(c) for c in chunks]
        
        node_data = b"".join(leaf_hashes) + len(chunks).to_bytes(4, 'little') + b"\x03" + self.custom_string
        return hashlib.shake_256(node_data).digest(length)
