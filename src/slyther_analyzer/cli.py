"""Command-line interface for Slyther Analyzer."""

import argparse
from collections import Counter
import json
import sys
from pathlib import Path

from dataclasses import asdict
from . import __version__
from .auto_healer import AutonomousHealer
from .logging import audit
from .integrations import audit_integrations
from .agent import (
    emit_github_annotations,
    markdown_summary,
    scan_agent_target,
    write_github_outputs,
    write_github_summary,
)
from .sarif import dumps_sarif
from .scanner import Finding, scan_path


def _finding_summary(
    findings: list[Finding],
) -> dict[str, object]:
    return {
        "levels": dict(
            sorted(Counter(finding.level for finding in findings).items())
        ),
        "rules": dict(
            sorted(Counter(finding.rule_id for finding in findings).items())
        ),
        "finding_details": [
            {
                "rule_id": finding.rule_id,
                "path": finding.path,
                "line": finding.line,
                "level": finding.level,
                "confidence": finding.confidence,
            }
            for finding in findings
        ],
    }


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="slyther-analyzer",
        description="Deterministic static security scanner for blockchain code.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    subcommands = parser.add_subparsers(dest="command", required=True)

    scan = subcommands.add_parser("scan", help="scan a file or directory")
    scan.add_argument("target", help="source file or directory")
    scan.add_argument("--format", choices=("sarif", "text"), default="text")
    scan.add_argument("--output", help="write results to this file")
    scan.add_argument("--log-file", help="append structured audit records")
    scan.add_argument(
        "--include-tests",
        action="store_true",
        default=True,
        help=argparse.SUPPRESS,
    )
    scan.add_argument(
        "--exclude-tests",
        dest="include_tests",
        action="store_false",
        help="skip test, fixture, benchmark, and testdata directories",
    )

    agent = subcommands.add_parser(
        "agent",
        help="run the GitHub Actions agent workflow",
    )
    agent.add_argument("target", nargs="?", default=".")
    agent.add_argument("--base", help="base Git revision for changed-file scans")
    agent.add_argument("--head", help="head Git revision for changed-file scans")
    agent.add_argument(
        "--changed-only",
        action="store_true",
        help="scan only source files changed between base and head",
    )
    agent.add_argument(
        "--include-tests",
        action="store_true",
        default=True,
        help=argparse.SUPPRESS,
    )
    agent.add_argument(
        "--exclude-tests",
        dest="include_tests",
        action="store_false",
        help="skip test, fixture, benchmark, and testdata directories",
    )
    agent.add_argument(
        "--output",
        default="slyther-analyzer.sarif",
        help="write the SARIF report to this path",
    )
    agent.add_argument(
        "--fail-on",
        choices=("none", "warning", "error"),
        default="warning",
        help="exit non-zero when findings meet this severity",
    )
    agent.add_argument("--log-file", help="append structured audit records")

    integrations = subcommands.add_parser(
        "integrations",
        help="audit isolated reference components from an integration manifest",
    )
    integrations.add_argument(
        "manifest",
        nargs="?",
        default="integrations/manifest.json",
        help="integration manifest path (default: integrations/manifest.json)",
    )
    integrations.add_argument(
        "--format",
        choices=("json", "sarif", "text"),
        default="json",
    )
    integrations.add_argument("--output", help="write results to this file")
    integrations.add_argument(
        "--exclude-tests",
        action="store_true",
        help="skip test, fixture, benchmark, and testdata directories",
    )
    integrations.add_argument("--log-file", help="append structured audit records")

    heal = subcommands.add_parser(
        "heal",
        help="run AutonomousHealer IPC remediation, static scan, and optional C++23 compile gate",
    )
    heal.add_argument("target", nargs="?", default="native/slyther_qlnn")
    heal.add_argument(
        "--build-cmd",
        nargs=argparse.REMAINDER,
        help="optional compiler command to gate on (e.g. --build-cmd make -C native/slyther_qlnn)",
    )

    qlnn = subcommands.add_parser(
        "qlnn",
        help="run 18D KGGCUA Holographic Star (v3), 18Dx18Gx12T Tensor (v4), or F#4 CCW Adonis (v4.1) verification",
    )
    qlnn.add_argument("--mode", choices=("v3", "v4", "v4.1", "both", "all"), default="both")

    vault_demo = subcommands.add_parser(
        "reid-demo",
        aliases=["vault-demo"],
        help="run the Reid Method 7-word post-quantum vault mic-drop red-team challenge",
    )
    vault_demo.add_argument(
        "--phrase",
        default="kagome harbor velvet prism summit lantern orbit",
        help="7-word passphrase for the isolated red-team challenge",
    )

    comps = subcommands.add_parser(
        "components",
        help="list registered slyther_crypto components and maturity tiers",
    )
    comps.add_argument("--category", help="filter by component category")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.command == "integrations":
        manifest = Path(args.manifest)
        target = manifest.parent
        try:
            report = audit_integrations(
                manifest,
                include_tests=not args.exclude_tests,
            )
            findings = report["findings"]
            if args.format == "sarif":
                rendered = dumps_sarif(findings)
            elif args.format == "text":
                rendered = (
                    "\n".join(
                        f"{finding.path}:{finding.line}: "
                        f"[{finding.rule_id}] {finding.message}"
                        for finding in findings
                    )
                    + ("\n" if findings else "No findings.\n")
                )
            else:
                rendered = json.dumps(
                    {
                        "architecture": report["architecture"],
                        "finding_count": report["finding_count"],
                        "components": [
                            {
                                **{
                                    key: value
                                    for key, value in component.items()
                                    if key != "findings"
                                },
                                "findings": component["findings"],
                            }
                            for component in report["components"]
                        ],
                    },
                    indent=2,
                    sort_keys=True,
                ) + "\n"

            if args.output:
                output = Path(args.output)
                output.parent.mkdir(parents=True, exist_ok=True)
                output.write_text(rendered, encoding="utf-8")
            else:
                sys.stdout.write(rendered)
        except (OSError, RuntimeError, ValueError, json.JSONDecodeError) as error:
            audit(
                "cli.integrations",
                "failure",
                target=str(target),
                error=f"{type(error).__name__}: {error}",
                log_file=args.log_file,
            )
            raise

        status = 1 if findings else 0
        audit(
            "cli.integrations",
            "success",
            target=str(target),
            findings=len(findings),
            output=str(output) if args.output else None,
            metadata={
                "component_count": len(report["components"]),
                "exit_code": status,
                "format": args.format,
            },
            log_file=args.log_file,
        )
        return status

    if args.command == "scan":
        target = Path(args.target)
        if not target.exists():
            audit("cli.scan", "failure", target=str(target), error="target does not exist", log_file=getattr(args, "log_file", None))
            print(f"error: target does not exist: {target}", file=sys.stderr)
            return 2

        try:
            findings = scan_path(target, include_tests=args.include_tests)
            if args.format == "sarif":
                rendered = dumps_sarif(findings)
            else:
                if findings:
                    rendered = "\n".join(
                        f"{finding.path}:{finding.line}: "
                        f"[{finding.rule_id}] {finding.message}"
                        for finding in findings
                    ) + "\n"
                else:
                    rendered = "No findings.\n"

            if args.output:
                output = Path(args.output)
                output.parent.mkdir(parents=True, exist_ok=True)
                output.write_text(rendered, encoding="utf-8")
            else:
                sys.stdout.write(rendered)
        except (OSError, RuntimeError, ValueError) as error:
            audit(
                "cli.scan",
                "failure",
                target=str(target),
                error=f"{type(error).__name__}: {error}",
                log_file=args.log_file,
            )
            raise
        status = 1 if findings else 0
        audit(
            "cli.scan",
            "success",
            target=str(target),
            findings=len(findings),
            output=str(output) if args.output else None,
            metadata={
                "format": args.format,
                "exit_code": status,
                **_finding_summary(findings),
            },
            log_file=args.log_file,
        )
        return status
    if args.command == "agent":
        target = Path(args.target)
        if not target.exists():
            audit("cli.agent", "failure", target=str(target), error="target does not exist", log_file=args.log_file)
            print(f"error: target does not exist: {target}", file=sys.stderr)
            return 2

        try:
            findings = scan_agent_target(
                target,
                changed_only=args.changed_only,
                base=args.base,
                head=args.head,
                include_tests=args.include_tests,
            )
            output = Path(args.output)
            output.parent.mkdir(parents=True, exist_ok=True)
            output.write_text(dumps_sarif(findings), encoding="utf-8")

            print(markdown_summary(findings))
            write_github_summary(findings)
            write_github_outputs(str(output), findings)
            emit_github_annotations(findings)
        except (OSError, RuntimeError, ValueError) as error:
            audit(
                "cli.agent",
                "failure",
                target=str(target),
                error=f"{type(error).__name__}: {error}",
                log_file=args.log_file,
            )
            raise

        should_fail = (
            args.fail_on == "error"
            and any(finding.level == "error" for finding in findings)
        ) or (
            args.fail_on == "warning"
            and any(
                finding.level in {"warning", "error"}
                for finding in findings
            )
        )
        status = 1 if should_fail else 0
        audit(
            "cli.agent",
            "success",
            target=str(target),
            findings=len(findings),
            output=str(output),
            metadata={
                "changed_only": args.changed_only,
                "exit_code": status,
                **_finding_summary(findings),
            },
            log_file=args.log_file,
        )
        return status
    if args.command == "heal":
        build_cmd = args.build_cmd if args.build_cmd else None
        report = AutonomousHealer(target_dir=args.target, build_cmd=build_cmd).enforce_zero_error_state()
        sys.stdout.write(json.dumps(asdict(report), indent=2) + "\n")
        return 0 if report.success else 1
    if args.command == "qlnn":
        from slyther_crypto.qlnn_18d import (
            Qlnn18x18x12Engine,
            QlnnFSharpCcwAdonisEngine,
            run_kggcua_18d_simulation,
        )

        payload: dict[str, object] = {}
        if args.mode in ("v3", "both", "all"):
            payload["v3_star"] = run_kggcua_18d_simulation()
        if args.mode in ("v4", "both", "all"):
            payload["v4_tensor"] = Qlnn18x18x12Engine().run_18x18x12_cascade()
        if args.mode in ("v4.1", "all"):
            payload["v4_1_fsharp_ccw"] = QlnnFSharpCcwAdonisEngine().execute_cascade()
        sys.stdout.write(json.dumps(payload, indent=2) + "\n")
        return 0
    if args.command in ("reid-demo", "vault-demo"):
        from slyther_crypto.seven_word_vault import run_reid_method_challenge

        result = run_reid_method_challenge(args.phrase)
        sys.stdout.write(json.dumps(result, indent=2) + "\n")
        return 0 if (result["all_attacks_blocked"] and result["recovery_verified"]) else 1
    if args.command == "components":
        from slyther_crypto.registry import list_components

        items = [
            asdict(spec)
            for spec in list_components()
            if not args.category or spec.category == args.category
        ]
        for item in items:
            item.pop("factory", None)
        sys.stdout.write(json.dumps({"count": len(items), "components": items}, indent=2) + "\n")
        return 0
    return 0
