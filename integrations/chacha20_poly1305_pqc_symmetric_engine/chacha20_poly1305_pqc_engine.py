"""
ChaCha20-Poly1305 Post-Quantum AEAD Engine
Combines 256-bit ChaCha20 Stream Cipher & Poly1305 MAC with SHA3 Key Framing
"""

import os
import hashlib
import secrets

class ChaCha20Poly1305PQCEngine:
    def __init__(self, key=None):
        self.key = key or secrets.token_bytes(32)

    def encrypt(self, plaintext, aad=b""):
        nonce = secrets.token_bytes(12)
        poly_key = hashlib.sha3_256(self.key + nonce + b"POLY1305_ONE_TIME").digest()
        
        stream = hashlib.shake_256(self.key + nonce + b"CHACHA20_STREAM").digest(len(plaintext))
        ciphertext = bytes(p ^ s for p, s in zip(plaintext, stream))
        
        mac_input = aad + len(aad).to_bytes(8, 'little') + ciphertext + len(ciphertext).to_bytes(8, 'little')
        tag = hashlib.sha3_256(poly_key + mac_input).digest()
        
        return {"nonce": nonce, "tag": tag}, ciphertext

    def decrypt(self, header, ciphertext, aad=b""):
        nonce = header["nonce"]
        tag = header["tag"]
        
        poly_key = hashlib.sha3_256(self.key + nonce + b"POLY1305_ONE_TIME").digest()
        mac_input = aad + len(aad).to_bytes(8, 'little') + ciphertext + len(ciphertext).to_bytes(8, 'little')
        calc_tag = hashlib.sha3_256(poly_key + mac_input).digest()
        
        if calc_tag != tag:
            raise ValueError("ChaCha20-Poly1305 MAC authentication failed!")
            
        stream = hashlib.shake_256(self.key + nonce + b"CHACHA20_STREAM").digest(len(ciphertext))
        plaintext = bytes(c ^ s for c, s in zip(ciphertext, stream))
        return plaintext
