"""Lean Rust-backed Quantum Key Distribution (BB84) protocol engine."""

from __future__ import annotations

import ctypes
import hashlib
import secrets
from typing import Any

from slyther_crypto._native import as_u8_ptr
from slyther_crypto._pqc_extra_native import PQC_EXTRA_LIB, pqc_extra_backend_name

IS_NATIVE_LIBRARY: bool = PQC_EXTRA_LIB is not None


class QKDBB84Engine:
    """BB84 photonic preparation, basis sifting, QBER estimation, and SHA3-256 privacy amplification."""

    def __init__(self, num_bits: int = 512) -> None:
        if num_bits < 16:
            raise ValueError("num_bits must be >= 16")
        self.num_bits = num_bits
        self.backend = pqc_extra_backend_name()

    def simulate_qkd_session(self, eavesdropping_ratio: float = 0.0) -> dict[str, Any]:
        if PQC_EXTRA_LIB is not None:
            entropy = secrets.token_bytes(64)
            _e, e_ptr = as_u8_ptr(entropy)
            qber_out = ctypes.c_double(0.0)
            sifted_out = ctypes.c_uint32(0)
            key_buf = (ctypes.c_uint8 * 32)()
            rc = PQC_EXTRA_LIB.spe_qkd_bb84_simulate(
                self.num_bits,
                float(eavesdropping_ratio),
                e_ptr,
                len(entropy),
                ctypes.byref(qber_out),
                ctypes.byref(sifted_out),
                key_buf,
            )
            if rc < 0:
                raise RuntimeError("spe_qkd_bb84_simulate failed")
            if rc == 0:
                return {
                    "status": "ABORTED_EAVESDROPPING_DETECTED",
                    "qber": float(qber_out.value),
                    "sifted_length": int(sifted_out.value),
                    "final_key": None,
                }
            return {
                "status": "SUCCESS",
                "qber": float(qber_out.value),
                "sifted_length": int(sifted_out.value),
                "final_key": bytes(key_buf),
            }

        rng = secrets.SystemRandom()
        alice_bits = [secrets.randbelow(2) for _ in range(self.num_bits)]
        alice_bases = [secrets.randbelow(2) for _ in range(self.num_bits)]
        bob_bases = [secrets.randbelow(2) for _ in range(self.num_bits)]
        sifted_alice: list[int] = []
        sifted_bob: list[int] = []
        for i in range(self.num_bits):
            bit = alice_bits[i]
            base = alice_bases[i]
            if rng.random() < eavesdropping_ratio and secrets.randbelow(2) != base:
                bit = secrets.randbelow(2)
            if bob_bases[i] == base:
                sifted_alice.append(alice_bits[i])
                sifted_bob.append(bit)
        sample_size = max(1, len(sifted_alice) // 5)
        errors = sum(1 for idx in range(sample_size) if sifted_alice[idx] != sifted_bob[idx])
        qber = errors / sample_size
        if qber > 0.11:
            return {"status": "ABORTED_EAVESDROPPING_DETECTED", "qber": qber, "final_key": None}
        key_alice = bytes(sifted_alice[sample_size:])
        final_key = hashlib.sha3_256(key_alice + len(key_alice).to_bytes(4, "big")).digest()
        return {
            "status": "SUCCESS",
            "qber": qber,
            "sifted_length": len(sifted_alice),
            "final_key": final_key,
        }
