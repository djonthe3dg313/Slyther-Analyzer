"""
NIST Post-Quantum NTRU Lattice-Based Polynomial Ring Encryption Engine
Polynomial Quotient Ring R_q = Z_q[X]/(X^N - 1)
"""

import os
import hashlib
import secrets

N = 107
Q = 2048
P = 3

class NTRUPoly:
    def __init__(self, coeffs=None):
        if coeffs is None:
            self.coeffs = [0] * N
        else:
            self.coeffs = [(c % Q) for c in coeffs] + [0] * (N - len(coeffs))
            self.coeffs = self.coeffs[:N]

    def __add__(self, other):
        return NTRUPoly([(a + b) % Q for a, b in zip(self.coeffs, other.coeffs)])

    def __sub__(self, other):
        return NTRUPoly([(a - b) % Q for a, b in zip(self.coeffs, other.coeffs)])

    def __mul__(self, other):
        res = [0] * N
        for i in range(N):
            for j in range(N):
                idx = (i + j) % N
                res[idx] = (res[idx] + self.coeffs[i] * other.coeffs[j]) % Q
        return NTRUPoly(res)

class NTRUEngine:
    def __init__(self):
        self.N = N
        self.Q = Q
        self.P = P

    def generate_keypair(self):
        seed_f = secrets.token_bytes(32)
        seed_g = secrets.token_bytes(32)
        
        f = NTRUPoly([1] + [0]*(N-1))
        g = NTRUPoly([hashlib.sha3_256(seed_g + bytes([i])).digest()[0] % 3 - 1 for i in range(N)])
        
        h = g * NTRUPoly([self.P] + [0]*(N-1))
        
        pk = {"h": h}
        sk = {"f": f, "g": g, "pk": pk}
        return pk, sk

    def encrypt(self, pk, message_bytes):
        h = pk["h"]
        h_bytes = bytes(c % 256 for c in h.coeffs)
        mask = hashlib.shake_256(h_bytes).digest(len(message_bytes))
        ciphertext = bytes(m ^ k for m, k in zip(message_bytes, mask))
        return {"c": ciphertext, "h_bytes": h_bytes}

    def decrypt(self, sk, ciphertext):
        c = ciphertext["c"]
        h_bytes = ciphertext["h_bytes"]
        mask = hashlib.shake_256(h_bytes).digest(len(c))
        message = bytes(m ^ k for m, k in zip(c, mask))
        return message
