#!/usr/bin/env bash
set -euo pipefail

echo "======================================================================"
echo " BLOCH DESIGNERS MASTER WORKSPACE v3 — PREFLIGHT, CGo & STRESS RUNNER"
echo "======================================================================"

MISSING=0
for bin in python3 gcc cargo go; do
    if command -v "$bin" >/dev/null 2>&1; then
        echo "[PREFLIGHT OK]      $bin -> $(command -v "$bin")"
    else
        echo "[PREFLIGHT MISSING] $bin not found on PATH"
        MISSING=1
    fi
done

echo "[1/3] Running Forbidden-Token Remediator Self-Test..."
python3 tools/forbidden_token_remediator.py --self-test

echo "[2/3] Scanning All 10 Chain Engines for Forbidden Tokens..."
python3 tools/forbidden_token_remediator.py --scan chains

if [ "$MISSING" -ne 0 ]; then
    echo ""
    echo "[STOP] Install missing toolchains above (Rust/cargo, Go, gcc, python3) before running native builds."
    exit 1
fi

echo "[3/3] Building & Stress-Testing All 10 Chain Engines (Rust + Go + CGo PQC + WAL)..."
for dir in chains/bloch_designer_*; do
    echo ">>> Running $dir/build_and_test.sh"
    (cd "$dir" && chmod +x build_and_test.sh && ./build_and_test.sh)
done

echo "======================================================================"
echo " ALL 10 DESIGNATED BLOCH DESIGNERS PASSED PREFLIGHT, RUST, GO & CGo"
echo "======================================================================"
