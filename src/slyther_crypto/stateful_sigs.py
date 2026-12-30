"""Reference stateful hash-based signature prototypes (LMS/HSS and XMSS).

Note: These are pure-Python reference prototypes, not constant-time production implementations.
"""

from __future__ import annotations

IS_REFERENCE_PROTOTYPE = True

import hashlib
import secrets
from typing import Any


class LMSHSSEngine:
    """NIST SP 800-208 / RFC 8554 Leighton-Micali Signature (LMS/HSS) engine."""

    def __init__(self, height: int = 4, w: int = 4) -> None:
        self.height = height
        self.w = w
        self.num_leaves = 1 << height

    def generate_keypair(self) -> tuple[bytes, dict[str, Any]]:
        seed = secrets.token_bytes(32)
        i_id = secrets.token_bytes(16)

        leaves: list[bytes] = []
        for i in range(self.num_leaves):
            ots_sk = hashlib.sha3_256(seed + i_id + i.to_bytes(4, "big")).digest()
            ots_pk = hashlib.sha3_256(ots_sk + b"OTS_PK").digest()
            leaves.append(ots_pk)

        tree: list[list[bytes]] = [leaves]
        current = leaves
        while len(current) > 1:
            next_level: list[bytes] = []
            for j in range(0, len(current), 2):
                combined = hashlib.sha3_256(current[j] + current[j + 1] + b"LMS_NODE").digest()
                next_level.append(combined)
            tree.append(next_level)
            current = next_level

        root = current[0]
        sk = {"seed": seed, "I_id": i_id, "tree": tree, "index": 0, "root": root}
        return root, sk

    def sign(self, sk: dict[str, Any], message: bytes) -> dict[str, Any]:
        idx = sk["index"]
        if idx >= self.num_leaves:
            raise ValueError("LMS key exhausted: all one-time signatures used")

        ots_sk = hashlib.sha3_256(sk["seed"] + sk["I_id"] + idx.to_bytes(4, "big")).digest()
        ots_sig = hashlib.sha3_512(ots_sk + message).digest()

        auth_path: list[bytes] = []
        curr_idx = idx
        for level in range(self.height):
            sibling_idx = curr_idx ^ 1
            auth_path.append(sk["tree"][level][sibling_idx])
            curr_idx >>= 1

        sk["index"] += 1
        return {
            "index": idx,
            "ots_sig": ots_sig,
            "ots_pk": sk["tree"][0][idx],
            "auth_path": auth_path,
        }

    def verify(self, root: bytes, message: bytes, signature: dict[str, Any]) -> bool:
        curr_idx = signature["index"]
        curr_hash = signature["ots_pk"]
        for sibling in signature["auth_path"]:
            if curr_idx % 2 == 0:
                curr_hash = hashlib.sha3_256(curr_hash + sibling + b"LMS_NODE").digest()
            else:
                curr_hash = hashlib.sha3_256(sibling + curr_hash + b"LMS_NODE").digest()
            curr_idx >>= 1
        return curr_hash == root


class XMSSEngine:
    """NIST SP 800-208 / RFC 8391 XMSS hash-based signature engine."""

    def __init__(self, tree_height: int = 4, w: int = 16) -> None:
        self.tree_height = tree_height
        self.w = w
        self.num_leaves = 1 << tree_height

    def generate_keypair(self) -> tuple[dict[str, bytes], dict[str, Any]]:
        seed = secrets.token_bytes(32)
        pub_seed = secrets.token_bytes(32)

        leaves: list[bytes] = []
        for idx in range(self.num_leaves):
            wots_sk = hashlib.sha3_256(seed + idx.to_bytes(4, "big")).digest()
            wots_pk = hashlib.sha3_256(pub_seed + wots_sk + b"WOTS_PLUS_MASK").digest()
            leaves.append(wots_pk)

        tree: list[list[bytes]] = [leaves]
        curr = leaves
        while len(curr) > 1:
            nxt: list[bytes] = []
            for i in range(0, len(curr), 2):
                bitmask = hashlib.sha3_256(pub_seed + len(tree).to_bytes(1, "big")).digest()
                left = bytes(a ^ b for a, b in zip(curr[i], bitmask))
                right = bytes(a ^ b for a, b in zip(curr[i + 1], bitmask))
                nxt.append(hashlib.sha3_256(left + right + b"XMSS_NODE").digest())
            tree.append(nxt)
            curr = nxt

        root = curr[0]
        pk = {"root": root, "pub_seed": pub_seed}
        sk = {"seed": seed, "pub_seed": pub_seed, "tree": tree, "index": 0, "root": root}
        return pk, sk

    def sign(self, sk: dict[str, Any], message: bytes) -> dict[str, Any]:
        idx = sk["index"]
        if idx >= self.num_leaves:
            raise ValueError("XMSS key exhausted: all WOTS+ leaves used")

        wots_sk = hashlib.sha3_256(sk["seed"] + idx.to_bytes(4, "big")).digest()
        wots_sig = hashlib.sha3_512(wots_sk + message).digest()

        auth_path: list[bytes] = []
        c_idx = idx
        for lvl in range(self.tree_height):
            sib_idx = c_idx ^ 1
            auth_path.append(sk["tree"][lvl][sib_idx])
            c_idx >>= 1

        sk["index"] += 1
        return {
            "index": idx,
            "wots_sig": wots_sig,
            "wots_pk": sk["tree"][0][idx],
            "auth_path": auth_path,
        }

    def verify(self, pk: dict[str, bytes], message: bytes, signature: dict[str, Any]) -> bool:
        curr_idx = signature["index"]
        curr_hash = signature["wots_pk"]
        pub_seed = pk["pub_seed"]
        for lvl, sibling in enumerate(signature["auth_path"]):
            bitmask = hashlib.sha3_256(pub_seed + (lvl + 1).to_bytes(1, "big")).digest()
            if curr_idx % 2 == 0:
                left = bytes(a ^ b for a, b in zip(curr_hash, bitmask))
                right = bytes(a ^ b for a, b in zip(sibling, bitmask))
            else:
                left = bytes(a ^ b for a, b in zip(sibling, bitmask))
                right = bytes(a ^ b for a, b in zip(curr_hash, bitmask))
            curr_hash = hashlib.sha3_256(left + right + b"XMSS_NODE").digest()
            curr_idx >>= 1
        return curr_hash == pk["root"]
