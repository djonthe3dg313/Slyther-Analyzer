#!/usr/bin/env python3
import hashlib
import json
from mldsa65_core import MLDSA65Signer

def vple_variational_hash(params, grads, phase_penalty: float) -> str:
    """Computes a SHA-256 Hash over parameters, analytical parameter-shift gradients, and phase penalty."""
    hasher = hashlib.sha256()
    hasher.update(params.tobytes() if hasattr(params, 'tobytes') else str(params).encode())
    hasher.update(grads.tobytes() if hasattr(grads, 'tobytes') else str(grads).encode())
    hasher.update(f"{phase_penalty:.8f}".encode())
    return hasher.hexdigest()

if __name__ == "__main__":
    import numpy as np
    params = np.array([0.42, 1.15, -0.88, 0.63, 0.05, 2.11])
    grads = np.array([0.0012, -0.0045, 0.0008, 0.0031, -0.0002, 0.0019])
    penalty = 0.000005
    
    # Hashing
    v_hash = vple_variational_hash(params, grads, penalty)
    
    # Signing Ground Energy Certificate
    signer = MLDSA65Signer(key_id="vple-ground-energy-attestor")
    cert_data = json.dumps({
        "eigensolver": "VPLE",
        "variational_state_hash": v_hash,
        "ground_energy": -6.397265,
        "relative_error_pct": 2.79
    }, sort_keys=True).encode('utf-8')
    
    sig = signer.sign_message(cert_data)
    
    print("=== VPLE SIGNING & HASHING ENGINE VERIFICATION ===")
    print(f"VPLE State Gradient SHA-256 Hash: {v_hash}")
    print(f"Eigensolver Certificate Signer: {sig['key_id']}")
    print(f"ML-DSA-65 Signature Digest: {sig['signature'][:64]}...")
    print(f"Verification: {signer.verify_signature(cert_data, sig)}")
