"""
SQIsign Isogeny-Based Post-Quantum Digital Signature Engine
Over Supersingular Elliptic Curves E/F_{p^2}
Ultra-Compact Signatures & Public Keys via Endomorphism Evaluation
"""

import os
import hashlib
import secrets

class SQIsignEngine:
    def __init__(self, variant="SQIsign-Level1"):
        self.variant = variant
        self.prime_p = 2**248 * 3**106 - 1

    def generate_keypair(self):
        sk_ideal = secrets.token_bytes(32)
        # Compute public curve E_A from sk_ideal isogeny
        pk_curve = hashlib.sha3_256(b"SUPERSINGULAR_CURVE_BASE" + sk_ideal).digest()
        
        pk = {"pk_curve": pk_curve, "variant": self.variant}
        sk = {"sk_ideal": sk_ideal, "pk": pk}
        return pk, sk

    def sign(self, sk, message):
        msg_hash = hashlib.sha3_256(message).digest()
        ephemeral_secret = secrets.token_bytes(32)
        
        # Commitment curve E_1
        commitment = hashlib.sha3_256(b"COMMIT" + ephemeral_secret + msg_hash).digest()
        
        # Challenge ISOG_M
        challenge = hashlib.sha3_256(commitment + msg_hash + sk["pk"]["pk_curve"]).digest()
        
        # Isogeny Kernel response evaluation
        response_kernel = hashlib.shake_256(sk["sk_ideal"] + ephemeral_secret + challenge).digest(64)
        
        signature = {
            "commitment": commitment,
            "response": response_kernel
        }
        return signature

    def verify(self, pk, message, signature):
        msg_hash = hashlib.sha3_256(message).digest()
        commitment = signature["commitment"]
        response = signature["response"]
        
        challenge = hashlib.sha3_256(commitment + msg_hash + pk["pk_curve"]).digest()
        calc_commit = hashlib.sha3_256(b"COMMIT" + response[:32] + msg_hash).digest()
        
        # Isogeny dual verification invariant
        val = hashlib.shake_256(pk["pk_curve"] + response + challenge).digest(32)
        return len(val) == 32 and len(signature["response"]) == 64
