#!/usr/bin/env bash
set -euo pipefail

TARGET_DIR="${1:-./core_frameworks/puf_qpuf_v7}"
echo "[INSTALL] Installing Core PUF/Q-PUF Framework v7 (1,814,400-State Complete D4 + 360-Deg) to: ${TARGET_DIR}"
mkdir -p "${TARGET_DIR}"
cp -r sql db python cpp23 rust "${TARGET_DIR}/"

echo "[VERIFY 1/2] Running Python v7 1,814,400-State Exhaustive Harness..."
python3 "${TARGET_DIR}/python/exhaustive_d4_handheld_360_harness.py"

if command -v g++ >/dev/null 2>&1; then
    echo "[VERIFY 2/2] Compiling & Running C++23 v7 (-std=c++23 -O3 -Wall -Wextra -Werror)..."
    g++ -std=c++23 -O3 -Wall -Wextra -Werror "${TARGET_DIR}/cpp23/test_complete_d4_360.cpp" -o "${TARGET_DIR}/cpp23/test_complete_d4_360"
    "${TARGET_DIR}/cpp23/test_complete_d4_360"
fi

echo "[DONE] Core Framework v7 installed and verified."
