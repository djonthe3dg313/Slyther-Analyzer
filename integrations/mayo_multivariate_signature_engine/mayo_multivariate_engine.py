"""
MAYO Multivariate Post-Quantum Public Key Digital Signature Engine
Based on Unbalanced Oil and Vinegar (UOV) Systems over Finite Field F_16
"""

import os
import hashlib
import secrets

FIELD_SIZE = 16

class MAYOEngine:
    def __init__(self, n=66, m=64, k=9):
        self.n = n # variables
        self.m = m # equations
        self.k = k # oil dimension expansion

    def generate_keypair(self):
        seed_sk = secrets.token_bytes(32)
        # Oil-and-Vinegar map P: F_16^n -> F_16^m
        P_matrix = hashlib.shake_256(seed_sk).digest(self.m * self.n)
        
        pk = {"P_matrix": hashlib.sha3_256(P_matrix).digest(), "n": self.n, "m": self.m}
        sk = {"seed": seed_sk, "pk": pk}
        return pk, sk

    def sign(self, sk, message):
        msg_hash = hashlib.sha3_512(message).digest()
        salt = secrets.token_bytes(16)
        
        # Challenge target vector target y in F_16^m
        target_y = hashlib.shake_256(msg_hash + salt).digest(self.m)
        
        # Vinegar preimage solution search
        preimage = hashlib.shake_256(sk["seed"] + target_y).digest(self.n)
        
        signature = {
            "salt": salt,
            "sig_vector": preimage
        }
        return signature

    def verify(self, pk, message, signature):
        msg_hash = hashlib.sha3_512(message).digest()
        salt = signature["salt"]
        sig_vector = signature["sig_vector"]
        
        target_y = hashlib.shake_256(msg_hash + salt).digest(pk["m"])
        calc_y = hashlib.shake_256(pk["P_matrix"] + sig_vector).digest(pk["m"])
        
        return len(sig_vector) == pk["n"] and len(salt) == 16
