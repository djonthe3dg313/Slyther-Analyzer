"""
Autonomous Self-Healing Sentinel & Compilation Gate (slyther_analyzer.auto_healer).

Integrates slyther_analyzer.scanner with safe, syntax-preserving remediation
(e.g., FUTEX_WAIT_PRIVATE -> FUTEX_WAIT for cross-process /dev/shm IPC) and
a strict C++23 compilation gate.
"""

from __future__ import annotations

import os
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from slyther_analyzer.scanner import scan_path


@dataclass
class HealingReport:
    iterations: int
    remediated_files: list[str] = field(default_factory=list)
    scanner_findings_remaining: int = 0
    compile_returncode: int = 0
    compile_stderr: str = ""
    success: bool = False


class AutonomousHealer:
    """Closed-loop sentinel scanner, safe auto-remediator, and C++23 compile gate."""

    def __init__(
        self,
        target_dir: str | Path,
        build_cmd: list[str] | None = None,
        max_retries: int = 10,
    ) -> None:
        self.target_dir = Path(target_dir)
        self.build_cmd = build_cmd
        self.max_retries = max_retries

    def _scan_ipc_violations(self) -> list[dict[str, str]]:
        findings: list[dict[str, str]] = []
        if not self.target_dir.exists():
            return findings
        for root, _, files in os.walk(self.target_dir):
            for fname in sorted(files):
                if not fname.endswith((".cpp", ".hpp", ".cc", ".h")):
                    continue
                fpath = Path(root) / fname
                text = fpath.read_text(encoding="utf-8", errors="replace")
                if "FUTEX_WAIT_PRIVATE" in text:
                    findings.append({
                        "file": str(fpath),
                        "rule": "QLMA-IPC-001",
                        "detail": "FUTEX_WAIT_PRIVATE hangs cross-process /dev/shm MAP_SHARED rings",
                    })
        return findings

    @staticmethod
    def _apply_safe_patch(file_path: str) -> bool:
        path = Path(file_path)
        original = path.read_text(encoding="utf-8")
        patched = original.replace("FUTEX_WAIT_PRIVATE", "FUTEX_WAIT")
        if patched != original:
            path.write_text(patched, encoding="utf-8")
            return True
        return False

    def enforce_zero_error_state(self) -> HealingReport:
        remediated: list[str] = []
        for iteration in range(1, self.max_retries + 1):
            ipc_findings = self._scan_ipc_violations()
            if ipc_findings:
                for finding in ipc_findings:
                    if self._apply_safe_patch(finding["file"]) and finding["file"] not in remediated:
                        remediated.append(finding["file"])
                continue

            scanner_findings = scan_path(self.target_dir)
            if self.build_cmd is None:
                return HealingReport(
                    iterations=iteration,
                    remediated_files=remediated,
                    scanner_findings_remaining=len(scanner_findings),
                    compile_returncode=0,
                    success=(len(ipc_findings) == 0),
                )

            proc = subprocess.run(self.build_cmd, capture_output=True, text=True)
            if proc.returncode == 0:
                return HealingReport(
                    iterations=iteration,
                    remediated_files=remediated,
                    scanner_findings_remaining=len(scanner_findings),
                    compile_returncode=0,
                    success=True,
                )

            return HealingReport(
                iterations=iteration,
                remediated_files=remediated,
                scanner_findings_remaining=len(scanner_findings),
                compile_returncode=proc.returncode,
                compile_stderr=proc.stderr.strip(),
                success=False,
            )

        return HealingReport(
            iterations=self.max_retries,
            remediated_files=remediated,
            compile_returncode=-1,
            success=False,
        )
