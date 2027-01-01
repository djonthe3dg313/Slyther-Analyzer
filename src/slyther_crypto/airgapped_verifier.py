"""Hardened SQ-NET & Cassius Coin Air-Gapped Ownership Verifier with PQC & SQLite WAL."""

from __future__ import annotations

import os
import secrets
import sqlite3
import threading
import time
from typing import Any

from slyther_crypto.hashes import RIPEMD160Engine, SHA2Engine
from slyther_crypto.kdf import hkdf_sha512
from slyther_crypto.pqc import MLDSA87, SLHDSA, dual_sign_and_commit, verify_dual_signature_commitment

_B58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def _sha256(data: bytes) -> bytes:
    return SHA2Engine(256).hash(data)


def _encode_varint(n: int) -> bytes:
    if n < 0xFD:
        return bytes([n])
    if n <= 0xFFFF:
        return b"\xfd" + n.to_bytes(2, "little")
    if n <= 0xFFFFFFFF:
        return b"\xfe" + n.to_bytes(4, "little")
    return b"\xff" + n.to_bytes(8, "little")


def b58encode_check(payload: bytes) -> str:
    """Base58Check encode using native SHA-256."""
    checksum = _sha256(_sha256(payload))[:4]
    raw = payload + checksum
    num = int.from_bytes(raw, "big")
    chars: list[str] = []
    while num > 0:
        num, rem = divmod(num, 58)
        chars.append(_B58_ALPHABET[rem])
    leading_zeros = len(raw) - len(raw.lstrip(b"\x00"))
    return ("1" * leading_zeros) + "".join(reversed(chars))


def bitcoin_message_hash(challenge_msg: str) -> bytes:
    """Double-SHA-256 with Bitcoin Signed Message prefix and proper varint length."""
    msg_bytes = challenge_msg.encode("utf-8")
    prefix = b"\x18Bitcoin Signed Message:\n"
    full_msg = prefix + _encode_varint(len(msg_bytes)) + msg_bytes
    return _sha256(_sha256(full_msg))


def derive_hardened_chip_key(
    uuid_str: str,
    secret_salt: bytes,
    *,
    version_byte: bytes = b"\x00",
) -> dict[str, Any]:
    """Hardened HKDF-SHA512 chip derivation (requires secret_salt; never raw SHA256(uuid))."""
    if len(secret_salt) < 16:
        raise ValueError("secret_salt must be at least 16 bytes")
    master_secret = hkdf_sha512(
        secret_salt + uuid_str.encode("utf-8"),
        64,
        salt=_sha256(b"SQNET_CASSIUS_CHIP_KDF_V2"),
        info=b"SLYTHER_AIRGAPPED_CHIP_KEY",
    )
    pub_material = _sha256(master_secret[:32] + b"PUB")
    h160 = RIPEMD160Engine().hash(_sha256(pub_material))
    address = b58encode_check(version_byte + h160)
    return {
        "chip_uuid": uuid_str,
        "derived_address": address,
        "pub_material_hex": pub_material.hex(),
        "key_id": _sha256(master_secret[32:]).hex()[:16],
    }


class AirGappedChallengeVerifier:
    """Offline challenge-response ownership verifier with SQLite WAL & Rust FIPS 204/205 PQC."""

    def __init__(self, db_path: str = "airgapped_cassius_vault.db") -> None:
        self.db_path = db_path
        self._lock = threading.Lock()
        self._mem_conn: sqlite3.Connection | None = None
        self._init_wal_db()

    def _connect(self) -> sqlite3.Connection:
        if self.db_path == ":memory:":
            if self._mem_conn is None:
                self._mem_conn = sqlite3.connect(":memory:", check_same_thread=False)
            return self._mem_conn
        conn = sqlite3.connect(self.db_path, timeout=30.0)
        conn.execute("PRAGMA busy_timeout=5000;")
        return conn

    def _init_wal_db(self) -> None:
        with self._lock:
            conn = self._connect()
            if self.db_path != ":memory:":
                conn.execute("PRAGMA journal_mode=WAL;")
                conn.execute("PRAGMA synchronous=NORMAL;")
                conn.execute("PRAGMA mmap_size=268435456;")
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS ownership_proofs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    artifact_id TEXT NOT NULL,
                    public_address TEXT NOT NULL,
                    challenge TEXT NOT NULL,
                    signature_hex TEXT NOT NULL,
                    verified INTEGER NOT NULL,
                    timestamp REAL NOT NULL
                );
                """
            )
            conn.commit()
            if self.db_path != ":memory:":
                conn.close()

    def fetch_proofs(self) -> list[tuple[str, str, int]]:
        with self._lock:
            conn = self._connect()
            rows = conn.execute(
                "SELECT artifact_id, public_address, verified FROM ownership_proofs ORDER BY id ASC;"
            ).fetchall()
            if self.db_path != ":memory:":
                conn.close()
            return rows

    @staticmethod
    def _pubkey_to_bitcoin_address(pubkey_bytes: bytes) -> str:
        """Derive Bitcoin P2PKH address from raw public key bytes using native SHA-256 + RIPEMD-160."""
        if len(pubkey_bytes) == 64:
            x_coord = pubkey_bytes[:32]
            y_coord = int.from_bytes(pubkey_bytes[32:], "big")
            prefix = b"\x03" if (y_coord % 2) else b"\x02"
            compressed = prefix + x_coord
        else:
            compressed = pubkey_bytes
        h160 = RIPEMD160Engine().hash(_sha256(compressed))
        return b58encode_check(b"\x00" + h160)

    @staticmethod
    def generate_challenge(artifact_id: str) -> dict[str, Any]:
        """Generate an offline challenge bound to timestamp and 64-bit hardware nonce."""
        timestamp = int(time.time())
        entropy_nonce = int.from_bytes(os.urandom(8), "big")
        nonce_hex = f"{entropy_nonce:016x}"
        challenge_msg = f"QREZ-CHALLENGE:{artifact_id}:{timestamp}:{nonce_hex}"
        return {
            "artifact_id": artifact_id,
            "timestamp": timestamp,
            "entropy_nonce": entropy_nonce,
            "challenge_string": challenge_msg,
        }

    @staticmethod
    def generate_pqc_keypairs() -> dict[str, tuple[bytes, bytes]]:
        return {"mldsa87": MLDSA87.keypair(), "slhdsa": SLHDSA.keypair()}

    @staticmethod
    def sign_challenge_pqc(
        challenge_msg: str,
        *,
        mldsa87_sk: bytes,
        slhdsa_sk: bytes,
    ) -> dict[str, bytes]:
        """Sign challenge with live Rust FIPS 204 ML-DSA-87 + FIPS 205 SLH-DSA."""
        msg_hash = bitcoin_message_hash(challenge_msg)
        nonce = secrets.token_bytes(32)
        header = b"SQNET_CASSIUS_PQC_V1|" + msg_hash
        lane_digest = _sha256(nonce + msg_hash) + _sha256(msg_hash)
        ct_digest = _sha256(header) + _sha256(nonce)
        _, mldsa_sig, slh_sig, commitment64 = dual_sign_and_commit(
            header=header,
            nonce=nonce,
            lane_key_digest=lane_digest,
            ciphertext_digest=ct_digest,
            mldsa87_sk=mldsa87_sk,
            slhdsa_sk=slhdsa_sk,
        )
        return {
            "header": header,
            "nonce": nonce,
            "lane_key_digest": lane_digest,
            "ciphertext_digest": ct_digest,
            "mldsa87_sig": mldsa_sig,
            "slhdsa_sig": slh_sig,
            "commitment64": commitment64,
        }

    def verify_and_commit_pqc(
        self,
        *,
        artifact_id: str,
        public_address: str,
        challenge_msg: str,
        pqc_sig: dict[str, bytes],
        mldsa87_pk: bytes,
        slhdsa_pk: bytes,
    ) -> bool:
        """Verify PQC dual-signature challenge and log both accepted (1) and rejected (0) proofs."""
        expected_hash = bitcoin_message_hash(challenge_msg)
        expected_header = b"SQNET_CASSIUS_PQC_V1|" + expected_hash
        is_valid = False
        try:
            if pqc_sig.get("header") == expected_header:
                is_valid = verify_dual_signature_commitment(
                    header=pqc_sig["header"],
                    nonce=pqc_sig["nonce"],
                    lane_key_digest=pqc_sig["lane_key_digest"],
                    ciphertext_digest=pqc_sig["ciphertext_digest"],
                    mldsa87_pk=mldsa87_pk,
                    slhdsa_pk=slhdsa_pk,
                    mldsa87_sig=pqc_sig["mldsa87_sig"],
                    slhdsa_sig=pqc_sig["slhdsa_sig"],
                    commitment64=pqc_sig["commitment64"],
                )
        except Exception:
            is_valid = False

        sig_hex = pqc_sig.get("commitment64", b"").hex()
        with self._lock:
            conn = self._connect()
            with conn:
                conn.execute(
                    """
                    INSERT INTO ownership_proofs
                        (artifact_id, public_address, challenge, signature_hex, verified, timestamp)
                    VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (
                        artifact_id,
                        public_address,
                        challenge_msg,
                        sig_hex,
                        1 if is_valid else 0,
                        time.time(),
                    ),
                )
            if self.db_path != ":memory:":
                conn.close()
        return is_valid
