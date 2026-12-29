"""Structured, tamper-evident audit logging."""

from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import sys
from typing import Any


def sha256_file(path: str | Path) -> str | None:
    """Hash a file or create a deterministic hash of a directory tree."""
    try:
        source = Path(path)
        if source.is_file():
            return hashlib.sha256(source.read_bytes()).hexdigest()
        if source.is_dir():
            digest = hashlib.sha256()
            for item in sorted(source.rglob("*"), key=lambda candidate: candidate.as_posix()):
                if item.is_file():
                    relative = item.relative_to(source).as_posix()
                    digest.update(relative.encode("utf-8"))
                    digest.update(item.read_bytes())
            return digest.hexdigest()
        return None
    except OSError:
        return None


def audit(
    operation: str,
    status: str,
    *,
    target: str | None = None,
    findings: int | None = None,
    output: str | None = None,
    error: str | None = None,
    metadata: dict[str, Any] | None = None,
    log_file: str | Path | None = None,
) -> dict[str, Any]:
    """Write a JSON audit record and return it for verification."""
    record: dict[str, Any] = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "operation": operation,
        "status": status,
        "verified": status == "success",
    }
    if target is not None:
        record["target"] = target
        record["target_sha256"] = sha256_file(target)
    if findings is not None:
        record["findings"] = findings
    if output is not None:
        record["output"] = output
        record["output_sha256"] = sha256_file(output)
    if error is not None:
        record["error"] = error
    if metadata:
        record["metadata"] = metadata

    signing_key = os.getenv("SLYTHER_AUDIT_SIGNING_KEY")
    if signing_key:
        from slyther_crypto import hkdf_sha512, hmac_sha512

        canonical = json.dumps(record, sort_keys=True, separators=(",", ":")).encode("utf-8")
        derived = hkdf_sha512(signing_key.encode("utf-8"), 64, info=b"SLYTHER_AUDIT_ATTESTATION_V1")
        record["attestation"] = {
            "alg": "HKDF-SHA512+HMAC-SHA512",
            "hmac_sha512": hmac_sha512(derived, canonical).hex(),
        }

    mldsa_sk_hex = os.getenv("SLYTHER_AUDIT_MLDSA87_SK_HEX")
    if mldsa_sk_hex:
        from slyther_crypto import MLDSA87, pqc_backend_available

        if pqc_backend_available():
            payload_obj = {k: v for k, v in record.items() if k != "attestation"}
            canonical = json.dumps(payload_obj, sort_keys=True, separators=(",", ":")).encode("utf-8")
            sig = MLDSA87.sign(bytes.fromhex(mldsa_sk_hex), canonical)
            att = record.setdefault("attestation", {})
            att["mldsa87_sig"] = sig.hex()

    line = json.dumps(record, sort_keys=True)
    destination = log_file or os.getenv("SLYTHER_AUDIT_LOG")
    if destination:
        path = Path(destination)
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("a", encoding="utf-8") as handle:
            handle.write(line + "\n")
    else:
        sys.stderr.write(line + "\n")
    return record


def verify_audit_record(
    record: dict[str, Any],
    *,
    signing_key: str | None = None,
    mldsa87_pk_hex: str | None = None,
) -> bool:
    """Verify HMAC-SHA512 and/or ML-DSA-87 attestation on an audit record."""
    att = record.get("attestation")
    if not isinstance(att, dict):
        return False
    payload_obj = {k: v for k, v in record.items() if k != "attestation"}
    canonical = json.dumps(payload_obj, sort_keys=True, separators=(",", ":")).encode("utf-8")

    if signing_key is not None:
        from slyther_crypto import hkdf_sha512, verify_hmac_sha512

        tag_hex = att.get("hmac_sha512")
        if not isinstance(tag_hex, str):
            return False
        derived = hkdf_sha512(signing_key.encode("utf-8"), 64, info=b"SLYTHER_AUDIT_ATTESTATION_V1")
        if not verify_hmac_sha512(derived, canonical, bytes.fromhex(tag_hex)):
            return False

    if mldsa87_pk_hex is not None:
        from slyther_crypto import MLDSA87

        sig_hex = att.get("mldsa87_sig")
        if not isinstance(sig_hex, str):
            return False
        if not MLDSA87.verify(bytes.fromhex(mldsa87_pk_hex), canonical, bytes.fromhex(sig_hex)):
            return False

    return signing_key is not None or mldsa87_pk_hex is not None

