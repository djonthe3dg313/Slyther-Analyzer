#!/usr/bin/env python3
import json
from adaptive_hash import QLNNAdaptiveHashingEngine
from mldsa65_core import MLDSA65Signer

if __name__ == "__main__":
    engine = QLNNAdaptiveHashingEngine()
    signer = MLDSA65Signer(key_id="qlnn-adaptive-signer")
    
    legacy_dict = {"s1": 1, "s2": 0, "s3": 1}
    res = engine.compute_adaptive_hash(legacy_dict)
    
    payload = json.dumps(res, sort_keys=True).encode('utf-8')
    sig = signer.sign_message(payload)
    
    print("=== ZERO-FLUCTUATION QLNN ADAPTIVE HASHING VERIFICATION ===")
    print(f"Adapted Syndrome Hash: {res['adaptive_syndrome_hash']}")
    print(f"Mode: {res['mode']}")
    print(f"ML-DSA-65 Signature: {sig['signature'][:64]}...")
    print(f"Signature Verification: {signer.verify_signature(payload, sig)}")
