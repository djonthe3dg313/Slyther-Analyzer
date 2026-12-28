#!/usr/bin/env bash
set -euo pipefail
echo "=== Building & Stress-Testing Designated Bloch Designer: SOVPQC ==="
(cd rust_engine && cargo test --release -- --nocapture && cargo build --release)
(cd go_engine && go mod tidy && go test -race -v ./...)
(cd go_engine && LD_LIBRARY_PATH="$(cd ../rust_engine/target/release && pwd):${LD_LIBRARY_PATH:-}" CGO_ENABLED=1 go test -tags cgo_rust -race -v ./...)
echo "=== SOVPQC Rust + Go + CGo PQC + WAL Stress Suite PASSED ==="
