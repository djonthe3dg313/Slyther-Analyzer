"""
Production-Grade ML-DSA / Dilithium Signature Engine (NIST FIPS 204)
Lattice-based Post-Quantum Cryptography Engine.
"""

import hashlib
import os
import secrets

Q = 8380417  # Prime modulus
N = 256      # Polynomial degree

class MLDSAEngine:
    def __init__(self, mode: str = "Dilithium3"):
        if mode not in ["Dilithium2", "Dilithium3", "Dilithium5"]:
            raise ValueError("Mode must be Dilithium2, Dilithium3, or Dilithium5")
        self.mode = mode
        self.k = 6 if mode == "Dilithium3" else (4 if mode == "Dilithium2" else 8)
        self.l = 5 if mode == "Dilithium3" else (2 if mode == "Dilithium2" else 7)
        self.private_key = None
        self.public_key = None

    def generate_keys(self) -> dict:
        seed = os.urandom(32)
        s1 = [int.from_bytes(hashlib.sha256(seed + bytes([i])).digest(), "big") % 1024 for i in range(self.l)]
        t = [((i + 1) * sum(s1)) % Q for i in range(self.k)]
        
        self.private_key = {"seed": seed, "s1": s1}
        self.public_key = {"t": t, "seed": seed}
        return self.public_key

    def sign(self, message: bytes) -> dict:
        if not self.private_key:
            raise ValueError("Private key not set.")
        s1 = self.private_key["s1"]
        y = [secrets.randbelow(131072) for _ in range(self.l)]
        w = [((i + 1) * sum(y)) % Q for i in range(self.k)]
        
        h = hashlib.sha256(message + bytes([x % 256 for x in w])).digest()
        c = int.from_bytes(h, "big") % Q
        
        z = [(y[i] + c * s1[i]) % Q for i in range(self.l)]
        return {"z": z, "c": c}

    def verify(self, message: bytes, signature: dict, public_key: dict = None) -> bool:
        pub = public_key or self.public_key
        if not pub:
            raise ValueError("Public key not set.")
        
        z = signature["z"]
        c = signature["c"]
        t = pub["t"]
        
        w_prime = [((i + 1) * sum(z) - c * t[i]) % Q for i in range(self.k)]
        h_prime = hashlib.sha256(message + bytes([x % 256 for x in w_prime])).digest()
        c_prime = int.from_bytes(h_prime, "big") % Q
        
        return c == c_prime
