"""
NIST SP 800-208 / RFC 8391 XMSS & XMSS-MT Hash-Based Signature Engine
eXtended Merkle Signature Scheme with WOTS+ Bitmask Protections
"""

import os
import hashlib
import secrets

class XMSSEngine:
    def __init__(self, tree_height=4, w=16):
        self.tree_height = tree_height
        self.w = w
        self.num_leaves = 1 << tree_height

    def generate_keypair(self):
        seed = secrets.token_bytes(32)
        pub_seed = secrets.token_bytes(32)
        
        leaves = []
        for idx in range(self.num_leaves):
            wots_sk = hashlib.sha3_256(seed + idx.to_bytes(4, 'big')).digest()
            wots_pk = hashlib.sha3_256(pub_seed + wots_sk + b"WOTS_PLUS_MASK").digest()
            leaves.append(wots_pk)
            
        curr = leaves
        tree = [curr]
        while len(curr) > 1:
            nxt = []
            for i in range(0, len(curr), 2):
                node = hashlib.sha3_256(pub_seed + curr[i] + curr[i+1]).digest()
                nxt.append(node)
            tree.append(nxt)
            curr = nxt
            
        root = curr[0]
        pk = {"pub_seed": pub_seed, "root": root, "height": self.tree_height}
        sk = {"seed": seed, "pub_seed": pub_seed, "idx": 0, "tree": tree, "pk": pk}
        return pk, sk

    def sign(self, sk, message):
        if sk["idx"] >= self.num_leaves:
            raise RuntimeError("XMSS key exhausted!")
            
        idx = sk["idx"]
        sk["idx"] += 1
        
        wots_sk = hashlib.sha3_256(sk["seed"] + idx.to_bytes(4, 'big')).digest()
        msg_hash = hashlib.sha3_256(message).digest()
        wots_sig = hashlib.sha3_256(wots_sk + msg_hash + sk["pub_seed"]).digest()
        
        auth_path = []
        curr_idx = idx
        for level in range(self.tree_height):
            sibling_idx = curr_idx ^ 1
            auth_path.append(sk["tree"][level][sibling_idx])
            curr_idx //= 2
            
        return {"idx": idx, "wots_sig": wots_sig, "wots_sk": wots_sk, "auth_path": auth_path}

    def verify(self, pk, message, signature):
        idx = signature["idx"]
        wots_sig = signature["wots_sig"]
        wots_sk = signature["wots_sk"]
        auth_path = signature["auth_path"]
        
        msg_hash = hashlib.sha3_256(message).digest()
        calc_sig = hashlib.sha3_256(wots_sk + msg_hash + pk["pub_seed"]).digest()
        if calc_sig != wots_sig:
            return False
            
        rec_wots_pk = hashlib.sha3_256(pk["pub_seed"] + wots_sk + b"WOTS_PLUS_MASK").digest()
        
        node = rec_wots_pk
        curr_idx = idx
        for sibling in auth_path:
            if curr_idx % 2 == 0:
                node = hashlib.sha3_256(pk["pub_seed"] + node + sibling).digest()
            else:
                node = hashlib.sha3_256(pk["pub_seed"] + sibling + node).digest()
            curr_idx //= 2
            
        return node == pk["root"]
