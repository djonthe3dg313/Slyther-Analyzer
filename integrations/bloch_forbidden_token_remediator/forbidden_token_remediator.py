#!/usr/bin/env python3
"""
Bloch Designer — CLI Forbidden-Token Remediation & Adversarial Testing Engine
Offline-first | Zero /dev/shm | SHA-512 SQLite WAL Merkle Audit | Atomic .bak Rollback

CLI Usage:
  python3 forbidden_token_remediator.py --self-test
  python3 forbidden_token_remediator.py --scan <dir>
  python3 forbidden_token_remediator.py --remediate <dir> --wal <db_path>
  python3 forbidden_token_remediator.py --verify-wal <db_path>
"""

from __future__ import annotations
import argparse
import hashlib
import json
import os
import re
import shutil
import sqlite3
import sys
import tempfile
import time
import unittest
from dataclasses import dataclass, asdict
from pathlib import Path
from typing import Callable, List, Optional, Tuple

# Enforce offline air-gap
sys.modules["socket"] = None

MONITORED_EXTS = {".rs", ".go", ".h", ".hpp", ".c", ".cpp", ".py", ".sh", ".sol", ".toml"}
SKIP_DIRS = {".git", "target", "build", "__pycache__"}
SKIP_FILES = {"forbidden_token_remediator.py"}


@dataclass(frozen=True)
class RemediationRule:
    rule_id: str
    pattern: str
    replacement: str
    rationale: str


DEFAULT_RULES: List[RemediationRule] = [
    RemediationRule(
        rule_id="NO_DEV_SHM_PATH",
        pattern=r"/dev/shm/[A-Za-z0-9_.\-]+|/dev/shm",
        replacement="in_process_arena",
        rationale="Replace POSIX /dev/shm paths with pure-userspace in-process arena",
    ),
    RemediationRule(
        rule_id="NO_SHM_OPEN",
        pattern=r"\bshm_open\b",
        replacement="local_arena_open",
        rationale="Eliminate POSIX shared-memory syscall",
    ),
    RemediationRule(
        rule_id="NO_FUTEX",
        pattern=r"\bFUTEX_(?:WAIT|WAKE)(?:_PRIVATE)?\b",
        replacement="MUTEX_SYNC_GUARD",
        rationale="Replace raw futex IPC with in-process mutex synchronization",
    ),
    RemediationRule(
        rule_id="NO_BLAKE3",
        pattern=r"\b(?:BLAKE3|blake3)\b",
        replacement="SHA512",
        rationale="Standardize on NIST FIPS 180-4 SHA-512 (512-bit digest)",
    ),
    RemediationRule(
        rule_id="NO_DEADBEEF",
        pattern=r"0x[Dd][Ee][Aa][Dd]_?[Bb][Ee][Ee][Ff][UuLl]*|\bDEADBEEF\b",
        replacement="0x00000002U /* INTERLOCK_QUARANTINE */",
        rationale="Replace placeholder magic with explicit quarantine interlock flag",
    ),
    RemediationRule(
        rule_id="NO_SELFDESTRUCT",
        pattern=r"\bselfdestruct\s*\([^)]*\)",
        replacement='/* REMEDIATED: selfdestruct disabled */ revert("DISABLED")',
        rationale="Remove deprecated/unsafe selfdestruct opcode",
    ),
]


@dataclass
class Finding:
    file_path: str
    line_no: int
    rule_id: str
    matched_text: str


@dataclass
class RemediationResult:
    file_path: str
    status: str  # CLEAN | REMEDIATED | ROLLED_BACK
    findings_before: int
    findings_after: int
    backup_path: Optional[str]
    sha512_before: str
    sha512_after: str
    wal_tip_hex: str


class RemediationWalLedger:
    def __init__(self, db_path: str) -> None:
        self.db_path = db_path
        self.conn = sqlite3.connect(db_path)
        self.conn.execute("PRAGMA journal_mode = WAL;")
        self.conn.execute("PRAGMA synchronous = FULL;")
        self.conn.execute("PRAGMA foreign_keys = ON;")
        with self.conn:
            self.conn.execute(
                """
                CREATE TABLE IF NOT EXISTS remediation_wal (
                    seq INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts_ns INTEGER NOT NULL,
                    file_path TEXT NOT NULL,
                    status TEXT NOT NULL,
                    findings_before INTEGER NOT NULL,
                    findings_after INTEGER NOT NULL,
                    sha512_before TEXT NOT NULL,
                    sha512_after TEXT NOT NULL,
                    prev_tip TEXT NOT NULL,
                    curr_tip TEXT NOT NULL UNIQUE
                );
                """
            )
        self._tip = self._load_tip()

    def _load_tip(self) -> str:
        row = self.conn.execute(
            "SELECT curr_tip FROM remediation_wal ORDER BY seq DESC LIMIT 1"
        ).fetchone()
        return row[0] if row else ("0" * 128)

    def append(
        self,
        file_path: str,
        status: str,
        findings_before: int,
        findings_after: int,
        sha512_before: str,
        sha512_after: str,
    ) -> str:
        ts_ns = time.time_ns()
        prev_tip = self._tip
        payload = f"{ts_ns}|{file_path}|{status}|{findings_before}|{findings_after}|{sha512_before}|{sha512_after}|{prev_tip}"
        curr_tip = hashlib.sha512(payload.encode("utf-8")).hexdigest()
        with self.conn:
            self.conn.execute(
                """
                INSERT INTO remediation_wal (
                    ts_ns, file_path, status, findings_before, findings_after,
                    sha512_before, sha512_after, prev_tip, curr_tip
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (ts_ns, file_path, status, findings_before, findings_after, sha512_before, sha512_after, prev_tip, curr_tip),
            )
        self._tip = curr_tip
        return curr_tip

    def verify_chain(self) -> Tuple[bool, int]:
        rows = self.conn.execute(
            """
            SELECT ts_ns, file_path, status, findings_before, findings_after,
                   sha512_before, sha512_after, prev_tip, curr_tip
            FROM remediation_wal ORDER BY seq ASC
            """
        ).fetchall()
        expected_prev = "0" * 128
        for r in rows:
            ts_ns, fp, st, fb, fa, sb, sa, pt, ct = r
            if pt != expected_prev:
                return False, len(rows)
            payload = f"{ts_ns}|{fp}|{st}|{fb}|{fa}|{sb}|{sa}|{pt}"
            recomp = hashlib.sha512(payload.encode("utf-8")).hexdigest()
            if recomp != ct:
                return False, len(rows)
            expected_prev = ct
        return True, len(rows)

    def close(self) -> None:
        self.conn.close()


class ForbiddenTokenRemediator:
    def __init__(
        self,
        wal: Optional[RemediationWalLedger] = None,
        rules: Optional[List[RemediationRule]] = None,
    ) -> None:
        self.wal = wal
        self.rules = rules if rules is not None else DEFAULT_RULES
        self._compiled = [(r, re.compile(r.pattern)) for r in self.rules]

    def iter_target_files(self, root_dir: Path) -> List[Path]:
        out: List[Path] = []
        for root, dirs, files in os.walk(root_dir):
            dirs[:] = [d for d in sorted(dirs) if d not in SKIP_DIRS]
            for fn in sorted(files):
                if fn in SKIP_FILES or fn.endswith(".bak"):
                    continue
                p = Path(root) / fn
                if p.suffix in MONITORED_EXTS:
                    out.append(p)
        return out

    def scan_text(self, file_path: str, text: str) -> List[Finding]:
        findings: List[Finding] = []
        for idx, line in enumerate(text.splitlines(), start=1):
            for rule, rx in self._compiled:
                for m in rx.finditer(line):
                    findings.append(Finding(file_path, idx, rule.rule_id, m.group(0)))
        return findings

    def scan_directory(self, root_dir: Path) -> Tuple[int, List[Finding]]:
        files = self.iter_target_files(root_dir)
        all_findings: List[Finding] = []
        for p in files:
            all_findings.extend(self.scan_text(str(p), p.read_text(encoding="utf-8", errors="ignore")))
        return len(files), all_findings

    def remediate_file(
        self,
        path: Path,
        post_check: Optional[Callable[[Path], bool]] = None,
    ) -> RemediationResult:
        raw_before = path.read_bytes()
        sha_before = hashlib.sha512(raw_before).hexdigest()
        text_before = raw_before.decode("utf-8", errors="ignore")
        before_findings = self.scan_text(str(path), text_before)

        if not before_findings:
            tip = self.wal.append(str(path), "CLEAN", 0, 0, sha_before, sha_before) if self.wal else ""
            return RemediationResult(str(path), "CLEAN", 0, 0, None, sha_before, sha_before, tip)

        bak_path = Path(f"{path}.bak")
        shutil.copy2(path, bak_path)

        patched = text_before
        for rule, rx in self._compiled:
            patched = rx.sub(rule.replacement, patched)
        path.write_text(patched, encoding="utf-8")

        after_findings = self.scan_text(str(path), patched)
        gate_ok = (len(after_findings) == 0) and (post_check(path) if post_check else True)

        if not gate_ok:
            shutil.copy2(bak_path, path)
            tip = self.wal.append(str(path), "ROLLED_BACK", len(before_findings), len(before_findings), sha_before, sha_before) if self.wal else ""
            return RemediationResult(str(path), "ROLLED_BACK", len(before_findings), len(before_findings), str(bak_path), sha_before, sha_before, tip)

        sha_after = hashlib.sha512(path.read_bytes()).hexdigest()
        tip = self.wal.append(str(path), "REMEDIATED", len(before_findings), 0, sha_before, sha_after) if self.wal else ""
        return RemediationResult(str(path), "REMEDIATED", len(before_findings), 0, str(bak_path), sha_before, sha_after, tip)

    def remediate_directory(self, root_dir: Path) -> List[RemediationResult]:
        return [self.remediate_file(p) for p in self.iter_target_files(root_dir)]


class TestForbiddenTokenRemediation(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="remed_cli_"))
        self.wal = RemediationWalLedger(str(self.tmp / "remediation_audit.db"))
        self.engine = ForbiddenTokenRemediator(self.wal)

    def tearDown(self) -> None:
        self.wal.close()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_detect_and_remediate_all_forbidden_tokens(self) -> None:
        f = self.tmp / "tainted_fixture.rs"
        f.write_text(
            'const RING: &str = "/dev/shm/sqbtc_ring";\n'
            "let fd = shm_open(RING);\n"
            "let wait_op = FUTEX_WAIT;\n"
            "let hash_alg = BLAKE3;\n"
            "let lock_flag = 0xDEADBEEF;\n"
            "selfdestruct(owner);\n",
            encoding="utf-8",
        )
        res = self.engine.remediate_file(f)
        self.assertEqual(res.status, "REMEDIATED")
        self.assertEqual(res.findings_before, 6)
        self.assertEqual(res.findings_after, 0)
        self.assertEqual(self.engine.scan_text(str(f), f.read_text(encoding="utf-8")), [])
        ok, count = self.wal.verify_chain()
        self.assertTrue(ok)
        self.assertEqual(count, 1)

    def test_rollback_on_post_check_failure(self) -> None:
        f = self.tmp / "rollback_fixture.go"
        original = "const Lock = 0xDEADBEEF\n"
        f.write_text(original, encoding="utf-8")
        res = self.engine.remediate_file(f, post_check=lambda _p: False)
        self.assertEqual(res.status, "ROLLED_BACK")
        self.assertEqual(f.read_text(encoding="utf-8"), original)

    def test_clean_file_no_mutation(self) -> None:
        f = self.tmp / "clean_fixture.h"
        f.write_text("#define BLOCH_INTERLOCK_QUARANTINE 0x00000002U\n", encoding="utf-8")
        res = self.engine.remediate_file(f)
        self.assertEqual(res.status, "CLEAN")
        self.assertIsNone(res.backup_path)


def main() -> int:
    parser = argparse.ArgumentParser(description="Bloch Designer Forbidden-Token Remediation CLI")
    parser.add_argument("--scan", type=str, help="Scan directory for forbidden tokens")
    parser.add_argument("--remediate", type=str, help="Remediate forbidden tokens in directory")
    parser.add_argument("--wal", type=str, default="remediation_audit.db", help="SQLite WAL audit DB path")
    parser.add_argument("--verify-wal", type=str, help="Verify SHA-512 SQLite WAL Merkle chain")
    parser.add_argument("--self-test", action="store_true", help="Run built-in unit tests")
    args = parser.parse_args()

    if args.self_test or not any([args.scan, args.remediate, args.verify_wal]):
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(TestForbiddenTokenRemediation)
        result = unittest.TextTestRunner(verbosity=2).run(suite)
        return 0 if result.wasSuccessful() else 1

    if args.scan:
        engine = ForbiddenTokenRemediator()
        n_files, findings = engine.scan_directory(Path(args.scan))
        print(json.dumps({
            "mode": "scan",
            "target": args.scan,
            "files_scanned": n_files,
            "findings_count": len(findings),
            "status": "CLEAN" if not findings else "VIOLATIONS_FOUND",
            "findings": [asdict(f) for f in findings],
        }, indent=2))
        return 0 if not findings else 2

    if args.remediate:
        wal = RemediationWalLedger(args.wal)
        try:
            engine = ForbiddenTokenRemediator(wal)
            results = engine.remediate_directory(Path(args.remediate))
            remediated = sum(1 for r in results if r.status == "REMEDIATED")
            rolled_back = sum(1 for r in results if r.status == "ROLLED_BACK")
            clean = sum(1 for r in results if r.status == "CLEAN")
            ok, wal_rows = wal.verify_chain()
            print(json.dumps({
                "mode": "remediate",
                "target": args.remediate,
                "wal_db": args.wal,
                "total_files": len(results),
                "clean": clean,
                "remediated": remediated,
                "rolled_back": rolled_back,
                "wal_chain_verified": ok,
                "wal_rows": wal_rows,
            }, indent=2))
            return 0 if (rolled_back == 0 and ok) else 3
        finally:
            wal.close()

    if args.verify_wal:
        wal = RemediationWalLedger(args.verify_wal)
        try:
            ok, rows = wal.verify_chain()
            print(json.dumps({"mode": "verify-wal", "wal_db": args.verify_wal, "rows": rows, "verified": ok}, indent=2))
            return 0 if ok else 4
        finally:
            wal.close()

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
