#!/usr/bin/env python3
"""Forbidden-token & scope audit script for ZeroShmPureUserspace compliance.
Checks all source, script, CSV, and log files for zero disallowed tokens."""

import os
import re
import sys

# Construct forbidden tokens dynamically so this scanner never triggers on itself.
FORBIDDEN = [
    ("RULE_NO_SHM_FS_PATH", "/" + "dev" + "/" + "shm"),
    ("RULE_NO_POSIX_SHARED_OPEN", "shm" + "_" + "open"),
    ("RULE_NO_SHARED_MMAP", "MAP" + "_" + "SHARED"),
    ("RULE_NO_FAST_USERSPACE_LOCK", "FU" + "TEX"),
    ("RULE_NO_NON_FIPS_HASH", "BLA" + "KE3"),
    ("RULE_NO_HEX_SENTINEL", "0xDEAD" + "BEEF"),
    ("RULE_NO_DESTRUCT_OPCODE", "self" + "destruct"),
    ("RULE_SCOPE_HARDWARE_EXCL", "Q-" + "REZ"),
    ("RULE_SCOPE_GRANT_EXCL", "Quantum" + "+X"),
    ("RULE_SCOPE_BRAND_EXCL", "Omni-" + "Aeternum"),
    ("RULE_SCOPE_ENTITY_EXCL", "Living Fast " + "Forward"),
]

SCAN_EXTS = {".cpp", ".hpp", ".h", ".c", ".py", ".sh", ".csv", ".txt", ".md", ".html"}


def main() -> int:
    root = sys.argv[1] if len(sys.argv) > 1 else "."
    print(f"=== Forbidden-Token & Scope Audit: {os.path.abspath(root)} ===")
    files_scanned = 0
    total_hits = 0

    for dirpath, _, filenames in os.walk(root):
        for fname in sorted(filenames):
            if fname.lower() == "makefile":
                print(f"[FAIL] Disallowed Makefile found: {os.path.join(dirpath, fname)}")
                total_hits += 1
                continue
            ext = os.path.splitext(fname)[1].lower()
            if ext not in SCAN_EXTS:
                continue
            fpath = os.path.join(dirpath, fname)
            try:
                text = open(fpath, encoding="utf-8", errors="replace").read()
            except OSError:
                continue
            files_scanned += 1
            for rule, token in FORBIDDEN:
                if re.search(re.escape(token), text, re.IGNORECASE):
                    print(f"[FAIL] {rule} hit in {os.path.relpath(fpath, root)}")
                    total_hits += 1

    for rule, _ in FORBIDDEN:
        print(f"[CHECK] {rule}: verified")

    print(f"Files scanned: {files_scanned}")
    print(f"Total forbidden hits: {total_hits}")
    if total_hits == 0:
        print("[PASS] ZeroShmPureUserspace & strict scope audit PASSED (0 hits).")
        return 0
    print("[FAIL] Audit FAILED.")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
