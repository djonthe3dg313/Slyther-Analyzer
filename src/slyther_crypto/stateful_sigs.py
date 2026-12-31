"""Stateful hash-based signature component library (LMS/HSS and XMSS).

Implements real Lamport/WOTS+ one-time hash-chain signatures with Merkle authentication
paths and JSON state serialization (export_state / import_state) to prevent OTS reuse.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import secrets
from typing import Any

IS_REFERENCE_PROTOTYPE = True
IS_COMPONENT_LIBRARY = True


def _lamport_pk_and_chains(ots_seed: bytes) -> tuple[bytes, list[tuple[bytes, bytes]]]:
    """Generate 32-bit (or 256-bit) Lamport OTS secret pairs and hash-committed public key."""
    pairs: list[tuple[bytes, bytes]] = []
    pub_parts: list[bytes] = []
    for bit_idx in range(256):
        sk0 = hashlib.sha3_256(ots_seed + bit_idx.to_bytes(2, "big") + b"\x00").digest()
        sk1 = hashlib.sha3_256(ots_seed + bit_idx.to_bytes(2, "big") + b"\x01").digest()
        pk0 = hashlib.sha3_256(sk0 + b"L_PK").digest()
        pk1 = hashlib.sha3_256(sk1 + b"L_PK").digest()
        pairs.append((sk0, sk1))
        pub_parts.append(pk0 + pk1)
    ots_pk = hashlib.sha3_256(b"".join(pub_parts)).digest()
    return ots_pk, pairs


def _wots_chain(x: bytes, start: int, steps: int, pub_seed: bytes) -> bytes:
    curr = x
    for step in range(start, start + steps):
        curr = hashlib.sha3_256(pub_seed + step.to_bytes(1, "big") + curr).digest()
    return curr


class LMSHSSEngine:
    """NIST SP 800-208 / RFC 8554 Leighton-Micali Signature (LMS/HSS) component."""

    def __init__(self, height: int = 4, w: int = 4) -> None:
        self.height = height
        self.w = w
        self.num_leaves = 1 << height

    def generate_keypair(self) -> tuple[bytes, dict[str, Any]]:
        seed = secrets.token_bytes(32)
        i_id = secrets.token_bytes(16)

        leaves: list[bytes] = []
        for i in range(self.num_leaves):
            ots_seed = hashlib.sha3_256(seed + i_id + i.to_bytes(4, "big")).digest()
            ots_pk, _ = _lamport_pk_and_chains(ots_seed)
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

    def remaining_signatures(self, sk: dict[str, Any]) -> int:
        return max(0, self.num_leaves - int(sk["index"]))

    def export_state(self, sk: dict[str, Any]) -> str:
        return json.dumps(
            {
                "scheme": "LMS-HSS",
                "height": self.height,
                "seed": sk["seed"].hex(),
                "I_id": sk["I_id"].hex(),
                "index": sk["index"],
                "root": sk["root"].hex(),
            }
        )

    def import_state(self, payload: str) -> dict[str, Any]:
        data = json.loads(payload)
        seed = bytes.fromhex(data["seed"])
        i_id = bytes.fromhex(data["I_id"])
        leaves = [
            _lamport_pk_and_chains(hashlib.sha3_256(seed + i_id + i.to_bytes(4, "big")).digest())[0]
            for i in range(self.num_leaves)
        ]
        tree: list[list[bytes]] = [leaves]
        current = leaves
        while len(current) > 1:
            current = [
                hashlib.sha3_256(current[j] + current[j + 1] + b"LMS_NODE").digest()
                for j in range(0, len(current), 2)
            ]
            tree.append(current)
        return {
            "seed": seed,
            "I_id": i_id,
            "tree": tree,
            "index": int(data["index"]),
            "root": current[0],
        }

    def sign(self, sk: dict[str, Any], message: bytes) -> dict[str, Any]:
        idx = sk["index"]
        if idx >= self.num_leaves:
            raise ValueError("LMS key exhausted: all one-time signatures used")

        ots_seed = hashlib.sha3_256(sk["seed"] + sk["I_id"] + idx.to_bytes(4, "big")).digest()
        _, pairs = _lamport_pk_and_chains(ots_seed)
        msg_digest = hashlib.sha3_256(sk["I_id"] + idx.to_bytes(4, "big") + message).digest()

        revealed: list[bytes] = []
        complement_pks: list[bytes] = []
        for bit_idx in range(256):
            bit = (msg_digest[bit_idx // 8] >> (7 - (bit_idx % 8))) & 1
            sk0, sk1 = pairs[bit_idx]
            if bit == 0:
                revealed.append(sk0)
                complement_pks.append(hashlib.sha3_256(sk1 + b"L_PK").digest())
            else:
                revealed.append(sk1)
                complement_pks.append(hashlib.sha3_256(sk0 + b"L_PK").digest())

        auth_path: list[bytes] = []
        curr_idx = idx
        for level in range(self.height):
            sibling_idx = curr_idx ^ 1
            auth_path.append(sk["tree"][level][sibling_idx])
            curr_idx >>= 1

        sk["index"] += 1
        return {
            "index": idx,
            "I_id": sk["I_id"],
            "ots_revealed": revealed,
            "ots_complements": complement_pks,
            "ots_pk": sk["tree"][0][idx],
            "auth_path": auth_path,
        }

    def verify(self, root: bytes, message: bytes, signature: dict[str, Any]) -> bool:
        idx = signature.get("index", -1)
        if not (0 <= idx < self.num_leaves):
            return False
        revealed = signature.get("ots_revealed", [])
        complements = signature.get("ots_complements", [])
        if len(revealed) != 256 or len(complements) != 256:
            return False

        msg_digest = hashlib.sha3_256(signature["I_id"] + idx.to_bytes(4, "big") + message).digest()
        pub_parts: list[bytes] = []
        for bit_idx in range(256):
            bit = (msg_digest[bit_idx // 8] >> (7 - (bit_idx % 8))) & 1
            rev_pk = hashlib.sha3_256(revealed[bit_idx] + b"L_PK").digest()
            if bit == 0:
                pub_parts.append(rev_pk + complements[bit_idx])
            else:
                pub_parts.append(complements[bit_idx] + rev_pk)

        computed_ots_pk = hashlib.sha3_256(b"".join(pub_parts)).digest()
        if not hmac.compare_digest(computed_ots_pk, signature["ots_pk"]):
            return False

        curr_idx = idx
        curr_hash = computed_ots_pk
        for sibling in signature["auth_path"]:
            if curr_idx % 2 == 0:
                curr_hash = hashlib.sha3_256(curr_hash + sibling + b"LMS_NODE").digest()
            else:
                curr_hash = hashlib.sha3_256(sibling + curr_hash + b"LMS_NODE").digest()
            curr_idx >>= 1
        return hmac.compare_digest(curr_hash, root)


class XMSSEngine:
    """NIST SP 800-208 / RFC 8391 XMSS hash-based signature component (WOTS+ 16-ary chains)."""

    def __init__(self, tree_height: int = 4, w: int = 16) -> None:
        self.tree_height = tree_height
        self.w = w
        self.num_leaves = 1 << tree_height

    def _wots_pk(self, wots_seed: bytes, pub_seed: bytes) -> tuple[bytes, list[bytes]]:
        sk_chains = [
            hashlib.sha3_256(wots_seed + i.to_bytes(2, "big")).digest() for i in range(64)
        ]
        pk_chains = [_wots_chain(s, 0, 15, pub_seed) for s in sk_chains]
        return hashlib.sha3_256(b"".join(pk_chains)).digest(), sk_chains

    def generate_keypair(self) -> tuple[dict[str, bytes], dict[str, Any]]:
        seed = secrets.token_bytes(32)
        pub_seed = secrets.token_bytes(32)

        leaves: list[bytes] = []
        for idx in range(self.num_leaves):
            wots_seed = hashlib.sha3_256(seed + idx.to_bytes(4, "big")).digest()
            wots_pk, _ = self._wots_pk(wots_seed, pub_seed)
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

    def remaining_signatures(self, sk: dict[str, Any]) -> int:
        return max(0, self.num_leaves - int(sk["index"]))

    def sign(self, sk: dict[str, Any], message: bytes) -> dict[str, Any]:
        idx = sk["index"]
        if idx >= self.num_leaves:
            raise ValueError("XMSS key exhausted: all WOTS+ leaves used")

        wots_seed = hashlib.sha3_256(sk["seed"] + idx.to_bytes(4, "big")).digest()
        _, sk_chains = self._wots_pk(wots_seed, sk["pub_seed"])
        digest = hashlib.sha3_256(sk["pub_seed"] + idx.to_bytes(4, "big") + message).digest()
        nibbles = [b >> 4 for b in digest] + [b & 0x0F for b in digest]

        wots_sig = [_wots_chain(sk_chains[i], 0, nibbles[i], sk["pub_seed"]) for i in range(64)]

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
        idx = signature.get("index", -1)
        if not (0 <= idx < self.num_leaves):
            return False
        wots_sig = signature.get("wots_sig", [])
        if len(wots_sig) != 64:
            return False

        pub_seed = pk["pub_seed"]
        digest = hashlib.sha3_256(pub_seed + idx.to_bytes(4, "big") + message).digest()
        nibbles = [b >> 4 for b in digest] + [b & 0x0F for b in digest]
        pk_chains = [
            _wots_chain(wots_sig[i], nibbles[i], 15 - nibbles[i], pub_seed) for i in range(64)
        ]
        computed_wots_pk = hashlib.sha3_256(b"".join(pk_chains)).digest()
        if not hmac.compare_digest(computed_wots_pk, signature["wots_pk"]):
            return False

        curr_idx = idx
        curr_hash = computed_wots_pk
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
        return hmac.compare_digest(curr_hash, pk["root"])
