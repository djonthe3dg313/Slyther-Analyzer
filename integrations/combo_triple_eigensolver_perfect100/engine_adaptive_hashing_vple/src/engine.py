#!/usr/bin/env python3
import json
from adaptive_hash import VPLEAdaptiveHashingEngine
from mldsa65_core import MLDSA65Signer

if __name__ == "__main__":
    engine = VPLEAdaptiveHashingEngine()
    signer = MLDSA65Signer(key_id="vple-adaptive-attestor")
    
    # Legacy adaptation (no gradients provided)
    legacy_params = [0.42, 1.15, -0.88, 0.63]
    res_legacy = engine.compute_adaptive_hash(legacy_params)
    
    payload = json.dumps(res_legacy, sort_keys=True).encode('utf-8')
    sig = signer.sign_message(payload)
    
    print("=== VPLE ADAPTIVE HASHING VERIFICATION ===")
    print(f"VPLE Adapted Hash: {res_legacy['adaptive_hash']}")
    print(f"Input Mode: {res_legacy['input_mode']}")
    print(f"ML-DSA-65 Signature: {sig['signature'][:64]}...")
    print(f"Signature Verification: {signer.verify_signature(payload, sig)}")
