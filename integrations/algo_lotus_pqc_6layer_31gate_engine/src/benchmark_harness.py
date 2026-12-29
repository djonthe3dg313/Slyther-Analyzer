#!/usr/bin/env python3
import time
import json
import sys
import numpy as np
from mldsa87_core import MLDSA87Signer
from lotus_pqc_engine import LotusPqcEngine

def run_benchmarks(iterations=200):
    signer = MLDSA87Signer(key_id="lotus-pqc-cat5-signer")
    lotus = LotusPqcEngine(key_id="master-lotus-engine", seed_entropy=0x52454944)

    test_lanes = [0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC, 0xDE, 0xF0]
    t_center = 1000000
    t_fwd = 1000200
    t_rev = 999800

    print(f"=== RUNNING 6-LAYER 31-GATE LOTUS-BRAID PQC BENCHMARK ({iterations} ITERATIONS) ===")

    # Warmup
    res = lotus.execute_64qubit_cascade(test_lanes, t_fwd, t_rev, t_center)
    payload = json.dumps(res, sort_keys=True).encode('utf-8')
    sig = signer.sign_message(payload)
    verified = signer.verify_signature(payload, sig)

    # Benchmark Cascade Execution
    t0 = time.perf_counter()
    for _ in range(iterations):
        _ = lotus.execute_64qubit_cascade(test_lanes, t_fwd, t_rev, t_center)
    t1 = time.perf_counter()
    cascade_lat_us = ((t1 - t0) / iterations) * 1e6

    # Benchmark Category 5 ML-DSA-87 Signing
    t0 = time.perf_counter()
    for _ in range(iterations):
        _ = signer.sign_message(payload)
    t1 = time.perf_counter()
    sign_lat_us = ((t1 - t0) / iterations) * 1e6

    # Benchmark Category 5 ML-DSA-87 Verification
    t0 = time.perf_counter()
    for _ in range(iterations):
        _ = signer.verify_signature(payload, sig)
    t1 = time.perf_counter()
    verify_lat_us = ((t1 - t0) / iterations) * 1e6

    total_lat_us = cascade_lat_us + sign_lat_us + verify_lat_us
    throughput = 1e6 / total_lat_us

    result = {
        "engine": "6-Layer 31-Gate Lotus-Braid 8^2 Qubit PQC Split-Timing Engine",
        "qubit_architecture": "64-Qubit (8^2) Partitioned Lane Tensor",
        "gate_count": 31,
        "cascade_latency_us": round(cascade_lat_us, 2),
        "mldsa87_sign_latency_us": round(sign_lat_us, 2),
        "mldsa87_verify_latency_us": round(verify_lat_us, 2),
        "total_pipeline_latency_us": round(total_lat_us, 2),
        "throughput_ops_sec": round(throughput, 1),
        "roundtrip_exact": res["roundtrip_exact"],
        "split_timing_pass": res["timing_pass"],
        "pqc_signature_verified": verified,
        "status": "PASS" if (res["roundtrip_exact"] and verified) else "FAIL"
    }

    print(f"[{result['status']}] Cascade: {cascade_lat_us:.2f} us | Sign (ML-DSA-87): {sign_lat_us:.2f} us | Verify: {verify_lat_us:.2f} us | Total: {total_lat_us:.2f} us | {throughput:.1f} ops/s")
    
    with open("verification_results.json", "w") as f:
        json.dump(result, f, indent=2)

    return result

if __name__ == "__main__":
    run_benchmarks()
