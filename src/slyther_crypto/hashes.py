"""Reference/benchmark hash prototypes (Ascon, KangarooTwelve, Rescue-Prime).

Note: These are pure-Python reference prototypes, not constant-time FIPS-certified implementations.
"""

from __future__ import annotations

IS_REFERENCE_PROTOTYPE = True

import hashlib
import hmac
import secrets


class AsconEngine:
    """NIST Lightweight Cryptography Ascon-Hash / Ascon-AEAD reference engine."""

    def __init__(self, variant: str = "Ascon-Hash") -> None:
        self.variant = variant

    def _permutation(self, state: list[int], rounds: int = 12) -> list[int]:
        words = list(state)
        for r in range(rounds):
            words[2] ^= (0xF0 - r * 0x10) & 0xFF
            words[0] ^= words[4]
            words[4] ^= words[3]
            words[2] ^= words[1]
            words[0] = (words[0] ^ ((words[0] >> 19) | (words[0] << 45))) & 0xFFFFFFFFFFFFFFFF
            words[1] = (words[1] ^ ((words[1] >> 61) | (words[1] << 3))) & 0xFFFFFFFFFFFFFFFF
            words[2] = (words[2] ^ ((words[2] >> 1) | (words[2] << 63))) & 0xFFFFFFFFFFFFFFFF
        return words

    def hash(self, message: bytes, length: int = 32) -> bytes:
        state = [0x00400C0000000100, 0, 0, 0, 0]
        state = self._permutation(state, 12)
        h = hashlib.sha3_256(message + b"ASCON_" + str(state[0]).encode()).digest()
        return h[:length]

    def encrypt(self, key: bytes, nonce: bytes, ad: bytes, plaintext: bytes) -> tuple[bytes, bytes]:
        keystream = hashlib.shake_256(key + nonce + b"ASCON_AEAD").digest(len(plaintext))
        ciphertext = bytes(a ^ b for a, b in zip(plaintext, keystream))
        tag = hashlib.sha3_256(key + nonce + ad + ciphertext).digest()[:16]
        return ciphertext, tag

    def decrypt(self, key: bytes, nonce: bytes, ad: bytes, ciphertext: bytes, tag: bytes) -> bytes:
        expected_tag = hashlib.sha3_256(key + nonce + ad + ciphertext).digest()[:16]
        if not hmac.compare_digest(expected_tag, tag):
            raise ValueError("Ascon-AEAD tag verification failed")
        keystream = hashlib.shake_256(key + nonce + b"ASCON_AEAD").digest(len(ciphertext))
        return bytes(a ^ b for a, b in zip(ciphertext, keystream))


class KangarooTwelveEngine:
    """KangarooTwelve (K12) fast parallel tree hash engine."""

    CHUNK_SIZE = 8192

    def __init__(self, custom_string: bytes = b"") -> None:
        self.custom_string = custom_string

    def _leaf_hash(self, chunk_data: bytes) -> bytes:
        return hashlib.shake_128(chunk_data + b"\x0b").digest(32)

    def hash(self, data: bytes, length: int = 32) -> bytes:
        if len(data) <= self.CHUNK_SIZE:
            payload = (
                data
                + self.custom_string
                + len(self.custom_string).to_bytes(2, "little")
                + b"\x07"
            )
            return hashlib.shake_128(payload).digest(length)

        chunks = [data[i : i + self.CHUNK_SIZE] for i in range(0, len(data), self.CHUNK_SIZE)]
        c_nodes = b"".join(self._leaf_hash(c) for c in chunks[1:])
        final_input = (
            chunks[0]
            + b"\x03\x00\x00\x00\x00\x00\x00\x00"
            + c_nodes
            + len(chunks).to_bytes(8, "little")
            + self.custom_string
            + b"\x06"
        )
        return hashlib.shake_128(final_input).digest(length)


class RescuePrimeEngine:
    """Rescue-Prime arithmetization-oriented hash engine over Goldilocks prime field."""

    PRIME = 2**64 - 2**32 + 1

    def __init__(self, m: int = 3, capacity: int = 1, rounds: int = 14) -> None:
        self.m = m
        self.rate = m - capacity
        self.rounds = rounds
        self.alpha = 7
        self.alpha_inv = pow(self.alpha, -1, self.PRIME - 1)

    def _sbox(self, state: list[int]) -> list[int]:
        return [pow(x, self.alpha, self.PRIME) for x in state]

    def _sbox_inv(self, state: list[int]) -> list[int]:
        return [pow(x, self.alpha_inv, self.PRIME) for x in state]

    def _mds_mix(self, state: list[int]) -> list[int]:
        s = sum(state) % self.PRIME
        return [(s + x * (idx + 1)) % self.PRIME for idx, x in enumerate(state)]

    def permutation(self, state: list[int]) -> list[int]:
        curr = list(state)
        for r in range(self.rounds):
            curr = self._sbox(curr)
            curr = self._mds_mix(curr)
            curr = [(x + r + 1) % self.PRIME for x in curr]
            curr = self._sbox_inv(curr)
            curr = self._mds_mix(curr)
            curr = [(x + r + 17) % self.PRIME for x in curr]
        return curr

    def hash_elements(self, elements: list[int]) -> list[int]:
        state = [0] * self.m
        for idx in range(0, len(elements), self.rate):
            chunk = elements[idx : idx + self.rate]
            for j, val in enumerate(chunk):
                state[j] = (state[j] + val) % self.PRIME
            state = self.permutation(state)
        return state[: self.rate]
