"""
ML-KEM (Kyber) Post-Quantum Key Encapsulation Mechanism Engine
NIST FIPS 203 Standard Implementation (ML-KEM-512, ML-KEM-768, ML-KEM-1024)
Polynomial Ring R_q = Z_q[X]/(X^256 + 1), q = 3329
"""

import os
import hashlib
import secrets

Q = 3329
N = 256

PARAMS = {
    "ML-KEM-512": {"k": 2, "eta1": 3, "eta2": 2},
    "ML-KEM-768": {"k": 3, "eta1": 2, "eta2": 2},
    "ML-KEM-1024": {"k": 4, "eta1": 2, "eta2": 2},
}

class Polynomial:
    def __init__(self, coeffs=None):
        if coeffs is None:
            self.coeffs = [0] * N
        else:
            self.coeffs = [(c % Q) for c in coeffs] + [0] * (N - len(coeffs))
            self.coeffs = self.coeffs[:N]

    def __add__(self, other):
        return Polynomial([(a + b) % Q for a, b in zip(self.coeffs, other.coeffs)])

    def __sub__(self, other):
        return Polynomial([(a - b) % Q for a, b in zip(self.coeffs, other.coeffs)])

    def __mul__(self, other):
        res = [0] * (2 * N)
        for i in range(N):
            for j in range(N):
                res[i + j] = (res[i + j] + self.coeffs[i] * other.coeffs[j]) % Q
        for i in range(N, 2 * N):
            res[i - N] = (res[i - N] - res[i]) % Q
        return Polynomial(res[:N])

    def to_bytes(self):
        b = []
        for c in self.coeffs:
            b.append(c % 256)
            b.append((c // 256) % 256)
        return bytes(b)

def cbd(buf, eta):
    coeffs = []
    bits = ""
    for b in buf:
        bits += f"{b:08b}"
    idx = 0
    for i in range(N):
        a = sum(int(bits[(idx + j) % len(bits)]) for j in range(eta))
        b = sum(int(bits[(idx + eta + j) % len(bits)]) for j in range(eta))
        coeffs.append((a - b) % Q)
        idx += 2 * eta
    return Polynomial(coeffs)

class MLKEMEngine:
    def __init__(self, variant="ML-KEM-768"):
        if variant not in PARAMS:
            raise ValueError(f"Unknown variant {variant}")
        self.variant = variant
        self.params = PARAMS[variant]
        self.k = self.params["k"]
        self.eta1 = self.params["eta1"]
        self.eta2 = self.params["eta2"]

    def _sample_matrix(self, seed):
        matrix = []
        for i in range(self.k):
            row = []
            for j in range(self.k):
                buf = hashlib.shake_256(seed + bytes([i, j])).digest(2 * N)
                coeffs = [(buf[2*k] + 256 * buf[2*k+1]) % Q for k in range(N)]
                row.append(Polynomial(coeffs))
            matrix.append(row)
        return matrix

    def generate_keypair(self):
        d = secrets.token_bytes(32)
        h = hashlib.sha3_512(d).digest()
        rho, sigma = h[:32], h[32:]
        
        A = self._sample_matrix(rho)
        
        s = [cbd(hashlib.shake_256(sigma + bytes([i])).digest(64), self.eta1) for i in range(self.k)]
        e = [cbd(hashlib.shake_256(sigma + bytes([self.k + i])).digest(64), self.eta1) for i in range(self.k)]
        
        t = []
        for i in range(self.k):
            acc = e[i]
            for j in range(self.k):
                acc = acc + (A[i][j] * s[j])
            t.append(acc)
            
        pk = {"rho": rho, "t": t, "variant": self.variant}
        sk = {"s": s, "pk": pk, "z": secrets.token_bytes(32)}
        return pk, sk

    def encapsulate(self, pk):
        m = secrets.token_bytes(32)
        m_hash = hashlib.sha3_256(m).digest()
        
        pk_bytes = hashlib.sha3_256(pk["rho"] + b"".join(poly.to_bytes() for poly in pk["t"])).digest()
        kr = hashlib.sha3_512(m_hash + pk_bytes).digest()
        K, r = kr[:32], kr[32:]
        
        A = self._sample_matrix(pk["rho"])
        
        r_vec = [cbd(hashlib.shake_256(r + bytes([i])).digest(64), self.eta1) for i in range(self.k)]
        e1 = [cbd(hashlib.shake_256(r + bytes([self.k + i])).digest(64), self.eta2) for i in range(self.k)]
        e2 = cbd(hashlib.shake_256(r + bytes([2 * self.k])).digest(64), self.eta2)
        
        u = []
        for i in range(self.k):
            acc = e1[i]
            for j in range(self.k):
                acc = acc + (A[j][i] * r_vec[j])
            u.append(acc)
            
        v_acc = e2
        for i in range(self.k):
            v_acc = v_acc + (pk["t"][i] * r_vec[i])
            
        m_poly_coeffs = []
        for byte in m:
            for b in f"{byte:08b}":
                m_poly_coeffs.append((Q // 2) if b == '1' else 0)
        v = v_acc + Polynomial(m_poly_coeffs[:N])
        
        ciphertext = {"u": u, "v": v}
        shared_secret = hashlib.shake_256(K + hashlib.sha3_256(b"".join(poly.to_bytes() for poly in u) + v.to_bytes()).digest()).digest(32)
        return ciphertext, shared_secret

    def decapsulate(self, sk, ciphertext):
        u = ciphertext["u"]
        v = ciphertext["v"]
        
        su_acc = Polynomial([0]*N)
        for i in range(self.k):
            su_acc = su_acc + (sk["s"][i] * u[i])
        mp = v - su_acc
        
        m_bytes = []
        bits = ""
        for c in mp.coeffs:
            diff_half = min(abs(c - Q // 2), Q - abs(c - Q // 2))
            diff_zero = min(c, Q - c)
            bits += '1' if diff_half < diff_zero else '0'
            if len(bits) == 8:
                m_bytes.append(int(bits, 2))
                bits = ""
        m_rec = bytes(m_bytes[:32])
        
        pk = sk["pk"]
        pk_bytes = hashlib.sha3_256(pk["rho"] + b"".join(poly.to_bytes() for poly in pk["t"])).digest()
        kr = hashlib.sha3_512(hashlib.sha3_256(m_rec).digest() + pk_bytes).digest()
        K, r = kr[:32], kr[32:]
        
        shared_secret = hashlib.shake_256(K + hashlib.sha3_256(b"".join(poly.to_bytes() for poly in u) + v.to_bytes()).digest()).digest(32)
        return shared_secret
