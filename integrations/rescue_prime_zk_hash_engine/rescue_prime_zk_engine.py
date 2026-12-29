"""
Rescue-Prime Arithmetization-Oriented Hash Function Engine
Designed for Zero-Knowledge Proof Protocols (STARKs / PlonK) over Prime Field F_p
"""

import os
import hashlib
import secrets

P = 2**64 - 2**32 + 1 # Goldilocks Prime Field

class RescuePrimeEngine:
    def __init__(self, m=3, capacity=1, rounds=14):
        self.m = m # state size
        self.rate = m - capacity
        self.rounds = rounds
        self.alpha = 7
        self.alpha_inv = pow(self.alpha, -1, P - 1)

    def _sbox(self, state):
        return [pow(x, self.alpha, P) for x in state]

    def _sbox_inv(self, state):
        return [pow(x, self.alpha_inv, P) for x in state]

    def _linear_layer(self, state):
        res = [0] * self.m
        for i in range(self.m):
            acc = 0
            for j in range(self.m):
                weight = ((i + j + 3) * 17) % P
                acc = (acc + weight * state[j]) % P
            res[i] = acc
        return res

    def hash(self, inputs):
        state = [0] * self.m
        for idx, val in enumerate(inputs):
            if isinstance(val, bytes):
                elem = int.from_bytes(val, 'big') % P
            else:
                elem = val % P
            state[idx % self.rate] = (state[idx % self.rate] + elem) % P
            
        for r in range(self.rounds):
            state = self._sbox(state)
            state = self._linear_layer(state)
            state = self._sbox_inv(state)
            state = self._linear_layer(state)
            
        return state[0].to_bytes(8, 'big') + state[1].to_bytes(8, 'big')
