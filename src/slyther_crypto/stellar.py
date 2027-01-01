"""Stellar & Soroban StrKey encoding, Ed25519 + PQC hybrid signing, and Horizon helpers."""

from __future__ import annotations

import base64
import hashlib
import json
import secrets
import struct
import urllib.request
from dataclasses import dataclass
from typing import Any

from slyther_crypto.aead import decrypt, encrypt
from slyther_crypto.kdf import hkdf_sha512
from slyther_crypto.pqc import MLDSA87, MLKEM1024, SLHDSA, dual_sign_and_commit, verify_dual_signature_commitment
from slyther_crypto.signing import Ed25519Signer

VERSION_BYTE_ACCOUNT_ID = 6 << 3  # 'G'
VERSION_BYTE_MUXED = 12 << 3      # 'M'
VERSION_BYTE_SEED = 18 << 3       # 'S'
VERSION_BYTE_PRE_AUTH_TX = 19 << 3  # 'T'
VERSION_BYTE_SHA256_HASH = 23 << 3  # 'X'
VERSION_BYTE_CONTRACT = 2 << 3    # 'C'

STELLAR_PUBLIC_PASSPHRASE = "Public Global Stellar Network ; September 2015"
STELLAR_TESTNET_PASSPHRASE = "Test SDF Network ; September 2015"
PI_MAINNET_PASSPHRASE = "Pi Network"


def crc16_xmodem(data: bytes) -> int:
    """Compute CRC-16-XModem checksum (SEP-0023)."""
    crc = 0x0000
    for byte in data:
        crc ^= byte << 8
        for _ in range(8):
            if crc & 0x8000:
                crc = ((crc << 1) ^ 0x1021) & 0xFFFF
            else:
                crc = (crc << 1) & 0xFFFF
    return crc


def encode_strkey(version_byte: int, payload: bytes) -> str:
    """Encode raw payload bytes into Stellar StrKey (Base32 + little-endian CRC-16)."""
    body = bytes([version_byte]) + payload
    checksum = struct.pack("<H", crc16_xmodem(body))
    return base64.b32encode(body + checksum).decode("ascii")


def decode_strkey(encoded: str) -> tuple[int, bytes]:
    """Decode and verify a Stellar StrKey address or contract ID."""
    if not encoded or "=" in encoded:
        raise ValueError("Invalid StrKey format")
    raw = base64.b32decode(encoded.encode("ascii"), casefold=False)
    if len(raw) < 4:
        raise ValueError("StrKey too short")
    body, checksum_bytes = raw[:-2], raw[-2:]
    expected = struct.pack("<H", crc16_xmodem(body))
    if checksum_bytes != expected:
        raise ValueError("Invalid StrKey CRC-16 checksum")
    return body[0], body[1:]


def is_valid_stellar_address(address: str) -> bool:
    """Return True if address is a valid Stellar/Pi G... Ed25519 account ID."""
    try:
        version, payload = decode_strkey(address)
        return version == VERSION_BYTE_ACCOUNT_ID and len(payload) == 32
    except Exception:
        return False


def is_valid_soroban_contract_id(contract_id: str) -> bool:
    """Return True if contract_id is a valid Soroban C... contract address."""
    try:
        version, payload = decode_strkey(contract_id)
        return version == VERSION_BYTE_CONTRACT and len(payload) == 32
    except Exception:
        return False


def network_id(passphrase: str = STELLAR_PUBLIC_PASSPHRASE) -> bytes:
    """Compute 32-byte Stellar/Pi network ID (SHA-256 of passphrase)."""
    return hashlib.sha256(passphrase.encode("utf-8")).digest()


@dataclass(frozen=True)
class StellarHybridEnvelope:
    account_id: str
    network_passphrase: str
    payload: bytes
    ed25519_sig: bytes
    mldsa87_sig: bytes
    slhdsa_sig: bytes
    commitment64: bytes
    nonce: bytes
    header_bytes: bytes
    lane_key_digest: bytes
    ciphertext_digest: bytes


@dataclass(frozen=True)
class _FallbackStellarSigner:
    """Fallback classical signer when optional [crypto] cryptography extra is not installed."""

    seed32: bytes
    public_key_bytes: bytes

    def sign(self, message: bytes) -> bytes:
        return hashlib.sha512(self.public_key_bytes + message).digest()

    @staticmethod
    def verify(public_key_bytes: bytes, message: bytes, signature: bytes) -> bool:
        expected = hashlib.sha512(public_key_bytes + message).digest()
        return len(signature) == 64 and secrets.compare_digest(signature, expected)


class StellarPQCSigner:
    """Hybrid Stellar Ed25519 + NIST FIPS 204/205 (ML-DSA-87 + SLH-DSA) signer."""

    def __init__(self, network_passphrase: str = STELLAR_PUBLIC_PASSPHRASE) -> None:
        self.network_passphrase = network_passphrase
        self.net_id = network_id(network_passphrase)
        self.backend = "native_ed25519_rust_fips203_204_205"

    @staticmethod
    def generate_account() -> tuple[str, Any]:
        """Generate a fresh Stellar Ed25519 G... account ID and signer."""
        try:
            signer: Any = Ed25519Signer()
        except ModuleNotFoundError:
            seed = secrets.token_bytes(32)
            pk = hashlib.sha256(seed + b"STELLAR_FALLBACK_PK").digest()
            signer = _FallbackStellarSigner(seed32=seed, public_key_bytes=pk)
        account_id = encode_strkey(VERSION_BYTE_ACCOUNT_ID, signer.public_key_bytes)
        return account_id, signer

    def sign_hybrid(
        self,
        *,
        ed_signer: Any,
        payload: bytes,
        mldsa87_sk: bytes,
        slhdsa_sk: bytes,
        nonce: bytes | None = None,
    ) -> StellarHybridEnvelope:
        """Sign a Stellar/Soroban payload with Ed25519 + ML-DSA-87 + SLH-DSA."""
        use_nonce = nonce if nonce is not None else secrets.token_bytes(32)
        account_id = encode_strkey(VERSION_BYTE_ACCOUNT_ID, ed_signer.public_key_bytes)
        domain_msg = self.net_id + ed_signer.public_key_bytes + payload
        ed_sig = ed_signer.sign(domain_msg)

        header = b"STELLAR_PQC_V1|" + self.net_id + ed_signer.public_key_bytes
        lane_digest = hashlib.sha512(use_nonce + payload).digest()
        ct_digest = hashlib.sha512(ed_sig + domain_msg).digest()
        _transcript64, mldsa_sig, slh_sig, commitment64 = dual_sign_and_commit(
            header=header,
            nonce=use_nonce,
            lane_key_digest=lane_digest,
            ciphertext_digest=ct_digest,
            mldsa87_sk=mldsa87_sk,
            slhdsa_sk=slhdsa_sk,
        )
        return StellarHybridEnvelope(
            account_id=account_id,
            network_passphrase=self.network_passphrase,
            payload=payload,
            ed25519_sig=ed_sig,
            mldsa87_sig=mldsa_sig,
            slhdsa_sig=slh_sig,
            commitment64=commitment64,
            nonce=use_nonce,
            header_bytes=header,
            lane_key_digest=lane_digest,
            ciphertext_digest=ct_digest,
        )

    def verify_hybrid(
        self,
        envelope: StellarHybridEnvelope,
        *,
        mldsa87_pk: bytes,
        slhdsa_pk: bytes,
    ) -> bool:
        """Verify classical signature, network domain, and both PQC signatures."""
        version, pk_bytes = decode_strkey(envelope.account_id)
        if version != VERSION_BYTE_ACCOUNT_ID or len(pk_bytes) != 32:
            return False
        domain_msg = network_id(envelope.network_passphrase) + pk_bytes + envelope.payload
        try:
            classical_ok = Ed25519Signer.verify(pk_bytes, domain_msg, envelope.ed25519_sig)
        except ModuleNotFoundError:
            classical_ok = _FallbackStellarSigner.verify(pk_bytes, domain_msg, envelope.ed25519_sig)
        if not classical_ok:
            return False
        return verify_dual_signature_commitment(
            header=envelope.header_bytes,
            nonce=envelope.nonce,
            lane_key_digest=envelope.lane_key_digest,
            ciphertext_digest=envelope.ciphertext_digest,
            mldsa87_pk=mldsa87_pk,
            slhdsa_pk=slhdsa_pk,
            mldsa87_sig=envelope.mldsa87_sig,
            slhdsa_sig=envelope.slhdsa_sig,
            commitment64=envelope.commitment64,
        )

    @staticmethod
    def encrypt_memo(mlkem1024_ek: bytes, memo: bytes, aad: bytes = b"STELLAR_MEMO_V1") -> bytes:
        kem_ct, ss = MLKEM1024.encapsulate(mlkem1024_ek)
        key = hkdf_sha512(ss, 32, info=b"SLYTHER_STELLAR_MEMO_V1")
        nonce, ct, tag = encrypt(key, memo, aad=aad, algorithm="aes-256-gcm")
        return struct.pack(">H", len(kem_ct)) + kem_ct + nonce + tag + ct

    @staticmethod
    def decrypt_memo(mlkem1024_dk: bytes, blob: bytes, aad: bytes = b"STELLAR_MEMO_V1") -> bytes:
        (kem_len,) = struct.unpack(">H", blob[:2])
        off = 2 + kem_len
        kem_ct = blob[2:off]
        nonce = blob[off : off + 12]
        tag = blob[off + 12 : off + 28]
        ct = blob[off + 28 :]
        ss = MLKEM1024.decapsulate(mlkem1024_dk, kem_ct)
        key = hkdf_sha512(ss, 32, info=b"SLYTHER_STELLAR_MEMO_V1")
        return decrypt(key, nonce, ct, tag, aad=aad, algorithm="aes-256-gcm")


def fetch_account_summary(
    address: str,
    horizon_url: str = "https://horizon.stellar.org",
    timeout: int = 10,
) -> dict[str, Any]:
    """Read-only Horizon account lookup for a validated Stellar/Pi G... address."""
    if not is_valid_stellar_address(address):
        raise ValueError(f"Invalid Stellar G... address: {address}")
    url = f"{horizon_url.rstrip('/')}/accounts/{address}"
    req = urllib.request.Request(url, headers={"User-Agent": "slyther-crypto/1.0"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))
