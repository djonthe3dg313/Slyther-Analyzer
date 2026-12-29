#!/usr/bin/env python3
import json
from adaptive_hash import HMAEAdaptiveHashingEngine
from mldsa65_core import MLDSA65Signer

if __name__ == "__main__":
    engine = HMAEAdaptiveHashingEngine()
    signer = MLDSA65Signer(key_id="hmae-adaptive-signer")
    
    legacy_raw_telemetry = [14.2, -5.1, 42.0, 0.05, -12.3]
    res = engine.compute_adaptive_hash(legacy_raw_telemetry)
    
    payload = json.dumps(res, sort_keys=True).encode('utf-8')
    sig = signer.sign_message(payload)
    
    print("=== HMAE ADAPTIVE HASHING VERIFICATION ===")
    print(f"HMAE Adaptive Hash: {res['adaptive_hash']}")
    print(f"Integration Mode: {res['integration_mode']}")
    print(f"ML-DSA-65 Signature: {sig['signature'][:64]}...")
    print(f"Signature Verification: {signer.verify_signature(payload, sig)}")
