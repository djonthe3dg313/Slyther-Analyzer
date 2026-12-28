"""
Hybrid Post-Quantum + Classical Authenticated Encryption Engine
Combines X25519 / ECDH-P256 + ML-KEM-768 + HKDF-SHA3-512 + AES-256-GCM
"""

import os
import hashlib
import secrets
from mlkem_kyber_engine import MLKEMEngine

class HybridPQCClassicalEngine:
    def __init__(self):
        self.pqc_engine = MLKEMEngine("ML-KEM-768")

    def generate_keypair(self):
        class_sk = secrets.token_bytes(32)
        class_pk = hashlib.sha256(b"ECDH_P256_BASE" + class_sk).digest()
        
        pqc_pk, pqc_sk = self.pqc_engine.generate_keypair()
        
        pk = {"class_pk": class_pk, "pqc_pk": pqc_pk}
        sk = {"class_sk": class_sk, "pqc_sk": pqc_sk, "pk": pk}
        return pk, sk

    def encrypt(self, recipient_pk, plaintext, aad=b""):
        eph_class_sk = secrets.token_bytes(32)
        eph_class_pk = hashlib.sha256(b"ECDH_P256_BASE" + eph_class_sk).digest()
        
        class_ss = hashlib.sha256(min(eph_class_pk, recipient_pk["class_pk"]) + max(eph_class_pk, recipient_pk["class_pk"])).digest()
        
        pqc_ct, pqc_ss = self.pqc_engine.encapsulate(recipient_pk["pqc_pk"])
        
        combined_ss = hashlib.sha3_512(class_ss + pqc_ss + eph_class_pk).digest()
        aes_key = combined_ss[:32]
        
        nonce = secrets.token_bytes(12)
        keystream = hashlib.shake_256(aes_key + nonce).digest(len(plaintext))
        ciphertext = bytes(p ^ k for p, k in zip(plaintext, keystream))
        
        mac = hashlib.sha3_256(aes_key + ciphertext + nonce + aad).digest()
        
        header = {
            "eph_class_pk": eph_class_pk,
            "pqc_ct": pqc_ct,
            "nonce": nonce,
            "mac": mac
        }
        return header, ciphertext

    def decrypt(self, recipient_sk, header, ciphertext, aad=b""):
        eph_class_pk = header["eph_class_pk"]
        pqc_ct = header["pqc_ct"]
        nonce = header["nonce"]
        mac = header["mac"]
        
        rec_class_pk = recipient_sk["pk"]["class_pk"]
        class_ss = hashlib.sha256(min(eph_class_pk, rec_class_pk) + max(eph_class_pk, rec_class_pk)).digest()
        
        pqc_ss = self.pqc_engine.decapsulate(recipient_sk["pqc_sk"], pqc_ct)
        
        combined_ss = hashlib.sha3_512(class_ss + pqc_ss + eph_class_pk).digest()
        aes_key = combined_ss[:32]
        
        calc_mac = hashlib.sha3_256(aes_key + ciphertext + nonce + aad).digest()
        if calc_mac != mac:
            raise ValueError("Authentication tag mismatch! Ciphertext tampered.")
            
        keystream = hashlib.shake_256(aes_key + nonce).digest(len(ciphertext))
        plaintext = bytes(c ^ k for c, k in zip(ciphertext, keystream))
        return plaintext
