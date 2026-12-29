#!/usr/bin/env python3
import hashlib
import json
import numpy as np
from mldsa65_core import MLDSA65Signer

def hmae_telemetry_hash(telemetry_vector: np.ndarray, pauliz_exp: np.ndarray) -> str:
    """Computes SHA3-256 hash over telemetry continuous vectors and quantum Pauli-Z expectations."""
    h = hashlib.sha3_256()
    h.update(telemetry_vector.tobytes())
    h.update(pauliz_exp.tobytes())
    return h.hexdigest()

if __name__ == "__main__":
    telemetry = np.array([12.4, -3.8, 45.1, 0.02, -18.7, 9.4, 3.1, -0.5])
    pauliz = np.array([0.941, -0.211, 0.885, 0.015, -0.450, 0.320, 0.110, -0.040])
    
    # Hashing
    t_hash = hmae_telemetry_hash(telemetry, pauliz)
    
    # Signing Error-Mitigated Telemetry Certificate
    signer = MLDSA65Signer(key_id="hmae-telemetry-mitigation-signer")
    payload = json.dumps({
        "telemetry_hash": t_hash,
        "mitigated_shot_rmse": 0.015030,
        "error_reduction": "5x via confusion matrix inversion"
    }).encode('utf-8')
    
    sig = signer.sign_message(payload)
    
    print("=== HMAE SIGNING & HASHING ENGINE VERIFICATION ===")
    print(f"HMAE Telemetry SHA3-256 Hash: {t_hash}")
    print(f"NIST FIPS 204 ML-DSA-65 Signature: {sig['signature'][:64]}...")
    print(f"Verification Status: {signer.verify_signature(payload, sig)}")
