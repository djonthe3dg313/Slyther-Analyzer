#!/usr/bin/env python3
import json
import time
from kggcua_engine import KGGCUAStarLatticeEngine
from mldsa65_core import MLDSA65Signer

if __name__ == "__main__":
    print("=== EXECUTING KGGCUA STAR LATTICE ENGINE STANDALONE VERIFICATION ===")
    
    engine = KGGCUAStarLatticeEngine(base_coupling=0.0125, seed=369)
    signer = MLDSA65Signer(key_id="kggcua-star-sovereign-signer")
    
    t0 = time.perf_counter()
    report = engine.execute_cascade(phase_noise_rad=0.035, amp_jitter=0.015)
    t1 = time.perf_counter()
    eval_ms = (t1 - t0) * 1000.0
    
    # Sign report using NIST FIPS 204 ML-DSA-65
    payload_bytes = json.dumps(report, sort_keys=True).encode('utf-8')
    sig = signer.sign_message(payload_bytes)
    verified = signer.verify_signature(payload_bytes, sig)
    
    print(f"Engine: {report['engine']}")
    print(f"Sweep Trajectory: {report['sweep_geometry']}")
    print(f"Spatiotemporal Cells: {report['total_spatiotemporal_cells']} ([18D, 18G, 12T])")
    print(f"Uncorrected Fidelity: {report['uncorrected_fidelity']}")
    print(f"Stabilized Fidelity: {report['stabilized_fidelity']}")
    print(f"Residual Fluctuation: {report['residual_fluctuation']}")
    print(f"Max Unitarity Error: {report['max_unitarity_error']} (Ceiling <= 1e-16)")
    print(f"Hardware Cascade Duration: {report['total_cascade_ns']} ns (Budget: {report['total_budget_ns']} ns)")
    print(f"All Timing Pass: {report['all_timings_passed']}")
    print(f"SQLite WAL Merkle Digest: {report['wal_merkle_digest'][:32]}...")
    print(f"ML-DSA-65 Signature: {sig['signature'][:64]}...")
    print(f"PQC Signature Verification: {verified}")
    print(f"Host Execution Time: {eval_ms:.2f} ms")
    
    output_summary = {
        "report": report,
        "signature": sig,
        "verified": verified,
        "host_execution_time_ms": round(eval_ms, 2)
    }
    
    with open("verification_results.json", "w") as f:
        json.dump(output_summary, f, indent=2)
