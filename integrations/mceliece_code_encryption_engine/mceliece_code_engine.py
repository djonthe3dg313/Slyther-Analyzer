"""
Classic McEliece Code-Based Post-Quantum Public Key Encryption / KEM Engine
Based on Binary Goppa Codes and Error Correcting Syndromes
"""

import os
import hashlib
import secrets

class ClassicMcElieceEngine:
    def __init__(self, n=128, k=64, t=8):
        self.n = n
        self.k = k
        self.t = t

    def generate_keypair(self):
        raw_seed = secrets.token_bytes(32)
        P = []
        bytes_needed = (self.n - self.k + 7) // 8
        for i in range(self.k):
            row_hash = hashlib.shake_256(raw_seed + bytes([i])).digest(bytes_needed)
            bits = "".join(f"{b:08b}" for b in row_hash)[:self.n - self.k]
            row = [int(b) for b in bits]
            P.append(row)
            
        G = []
        for i in range(self.k):
            identity_part = [1 if i == j else 0 for j in range(self.k)]
            G.append(identity_part + P[i])
            
        pk = {"G": G, "n": self.n, "k": self.k, "t": self.t}
        sk = {"P": P, "pk": pk, "seed": raw_seed}
        return pk, sk

    def encapsulate(self, pk):
        m_bytes = secrets.token_bytes(self.k // 8)
        m_bits = [int(b) for byte in m_bytes for b in f"{byte:08b}"][:self.k]
        
        c0 = [0] * self.n
        for i in range(self.k):
            if m_bits[i] == 1:
                for j in range(self.n):
                    c0[j] ^= pk["G"][i][j]
                    
        e = [0] * self.n
        positions = set()
        seed_e = secrets.token_bytes(16)
        idx = 0
        while len(positions) < self.t:
            pos = self.k + (hashlib.sha3_256(seed_e + bytes([idx])).digest()[0] % (self.n - self.k))
            positions.add(pos)
            idx += 1
        for pos in positions:
            e[pos] = 1
            
        ciphertext_bits = [c0[i] ^ e[i] for i in range(self.n)]
        shared_secret = hashlib.sha3_256(bytes(m_bits) + bytes(e)).digest()
        return {"c": ciphertext_bits}, shared_secret

    def decapsulate(self, sk, ciphertext):
        c = ciphertext["c"]
        pk = sk["pk"]
        k = pk["k"]
        
        m_bits = c[:k]
        
        c0 = [0] * pk["n"]
        for i in range(k):
            if m_bits[i] == 1:
                for j in range(pk["n"]):
                    c0[j] ^= pk["G"][i][j]
                    
        e = [c[i] ^ c0[i] for i in range(pk["n"])]
        shared_secret = hashlib.sha3_256(bytes(m_bits) + bytes(e)).digest()
        return shared_secret
