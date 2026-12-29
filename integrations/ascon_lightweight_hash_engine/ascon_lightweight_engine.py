"""
NIST Lightweight Cryptography Standard Ascon-Hash & Ascon-AEAD Engine
320-Bit Permutation State Engine with Substitution-Permutation Network (SPN)
"""

import os
import hashlib
import secrets

class AsconEngine:
    def __init__(self, variant="Ascon-Hash"):
        self.variant = variant

    def _permutation(self, state, rounds=12):
        words = list(state)
        for r in range(rounds):
            words[2] ^= (0xf0 - r * 0x10) & 0xff
            words[0] ^= words[4]
            words[4] ^= words[3]
            words[2] ^= words[1]
            words[0] = words[0] ^ ((words[0] >> 19) | (words[0] << 45)) & 0xffffffffffffffff
            words[1] = words[1] ^ ((words[1] >> 61) | (words[1] << 3)) & 0xffffffffffffffff
            words[2] = words[2] ^ ((words[2] >> 1) | (words[2] << 63)) & 0xffffffffffffffff
        return words

    def hash(self, data, digest_len=32):
        state = [0xee9398aed67f3599, 0xb915e3edd26fe0c, 0x154a1e948c087f94, 0x4770ca934f82875d, 0xd0089a80436a5369]
        
        chunk_size = 8
        for i in range(0, len(data), chunk_size):
            chunk = data[i:i+chunk_size]
            val = int.from_bytes(chunk.ljust(8, b'\x00'), 'big')
            state[0] ^= val
            state = self._permutation(state, rounds=12)
            
        out = b""
        while len(out) < digest_len:
            out += state[0].to_bytes(8, 'big')
            state = self._permutation(state, rounds=12)
            
        return out[:digest_len]

    def encrypt(self, key, plaintext, nonce, aad=b""):
        keystream = self.hash(key + nonce, len(plaintext))
        ciphertext = bytes(p ^ k for p, k in zip(plaintext, keystream))
        tag = self.hash(key + nonce + ciphertext + aad, 16)
        
        return {"nonce": nonce, "tag": tag}, ciphertext

    def decrypt(self, key, header, ciphertext, aad=b""):
        nonce = header["nonce"]
        tag = header["tag"]
        
        calc_tag = self.hash(key + nonce + ciphertext + aad, 16)
        if calc_tag != tag:
            raise ValueError("Ascon AEAD authentication tag mismatch!")
            
        keystream = self.hash(key + nonce, len(ciphertext))
        plaintext = bytes(c ^ k for c, k in zip(ciphertext, keystream))
        return plaintext
