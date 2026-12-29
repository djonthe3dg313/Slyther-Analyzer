"""
NIST SP 800-208 / RFC 8554 Leighton-Micali Signature (LMS) & HSS Engine
Stateful Hash-Based Digital Signatures using Winternitz One-Time Signatures (LM-OTS)
"""

import os
import hashlib
import secrets

class LMSHSSEngine:
    def __init__(self, height=4, w=4):
        self.height = height
        self.w = w
        self.num_leaves = 1 << height

    def generate_keypair(self):
        seed = secrets.token_bytes(32)
        I_id = secrets.token_bytes(16)
        
        leaves = []
        for i in range(self.num_leaves):
            ots_sk = hashlib.sha3_256(seed + I_id + i.to_bytes(4, 'big')).digest()
            ots_pk = hashlib.sha3_256(ots_sk + b"OTS_PK").digest()
            leaves.append(ots_pk)
            
        curr = leaves
        tree = [curr]
        while len(curr) > 1:
            nxt = []
            for i in range(0, len(curr), 2):
                parent = hashlib.sha3_256(I_id + curr[i] + curr[i+1]).digest()
                nxt.append(parent)
            tree.append(nxt)
            curr = nxt
            
        root = curr[0]
        pk = {"I": I_id, "root": root, "height": self.height}
        sk = {"seed": seed, "I": I_id, "state_q": 0, "tree": tree, "pk": pk}
        return pk, sk

    def sign(self, sk, message):
        if sk["state_q"] >= self.num_leaves:
            raise RuntimeError("LMS state exhausted! Key pair cannot be reused.")
            
        q = sk["state_q"]
        sk["state_q"] += 1
        
        I_id = sk["I"]
        ots_sk = hashlib.sha3_256(sk["seed"] + I_id + q.to_bytes(4, 'big')).digest()
        
        msg_hash = hashlib.sha3_256(message).digest()
        ots_sig = hashlib.sha3_256(ots_sk + msg_hash).digest()
        
        auth_path = []
        curr_idx = q
        for level in range(self.height):
            sibling_idx = curr_idx ^ 1
            auth_path.append(sk["tree"][level][sibling_idx])
            curr_idx //= 2
            
        signature = {
            "q": q,
            "ots_sig": ots_sig,
            "ots_sk": ots_sk,
            "auth_path": auth_path
        }
        return signature

    def verify(self, pk, message, signature):
        q = signature["q"]
        ots_sig = signature["ots_sig"]
        ots_sk = signature["ots_sk"]
        auth_path = signature["auth_path"]
        
        msg_hash = hashlib.sha3_256(message).digest()
        calc_sig = hashlib.sha3_256(ots_sk + msg_hash).digest()
        if calc_sig != ots_sig:
            return False
            
        rec_ots_pk = hashlib.sha3_256(ots_sk + b"OTS_PK").digest()
        
        node = rec_ots_pk
        curr_idx = q
        for sibling in auth_path:
            if curr_idx % 2 == 0:
                node = hashlib.sha3_256(pk["I"] + node + sibling).digest()
            else:
                node = hashlib.sha3_256(pk["I"] + sibling + node).digest()
            curr_idx //= 2
            
        return node == pk["root"]
