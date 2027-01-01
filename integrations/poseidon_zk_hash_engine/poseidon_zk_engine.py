"""
Poseidon Zero-Knowledge Algebraic Hash Function Engine
Optimized for ZK-SNARKs and STARKs over Finite Field F_p
Goldilocks / BN254 Prime Field Permutation State
"""

import os
import hashlib
import secrets

P = 18446744069414584321

class PoseidonZKEngine:
    def __init__(self, t=3, r=2, full_rounds=8, partial_rounds=56):
        self.t = t
        self.r = r
        self.c = t - r
        self.full_rounds = full_rounds
        self.partial_rounds = partial_rounds
        self.mds = self._generate_mds_matrix()

    def _generate_mds_matrix(self):
        matrix = []
        for i in range(self.t):
            row = []
            for j in range(self.t):
                val = (i + j + 1) % P
                row.append(pow(val, P - 2, P))
            matrix.append(row)
        return matrix

    def _sbox(self, x):
        return pow(x, 7, P)

    def _apply_mds(self, state):
        new_state = [0] * self.t
        for i in range(self.t):
            acc = 0
            for j in range(self.t):
                acc = (acc + self.mds[i][j] * state[j]) % P
            new_state[i] = acc
        return new_state

    def hash(self, inputs):
        state = [0] * self.t
        idx = 0
        for val in inputs:
            if isinstance(val, bytes):
                field_elem = int.from_bytes(val, 'big') % P
            else:
                field_elem = val % P
            state[idx % self.r] = (state[idx % self.r] + field_elem) % P
            idx += 1
            
        for _ in range(self.full_rounds // 2):
            state = [self._sbox(s) for s in state]
            state = self._apply_mds(state)
            
        for _ in range(self.partial_rounds):
            state[0] = self._sbox(state[0])
            state = self._apply_mds(state)
            
        for _ in range(self.full_rounds // 2):
            state = [self._sbox(s) for s in state]
            state = self._apply_mds(state)
            
        digest = state[0].to_bytes(8, 'big')
        return digest
