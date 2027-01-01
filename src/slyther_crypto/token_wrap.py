"""Universal dual-header signature and multi-hash post-quantum wrap for all token standards."""

from __future__ import annotations

import hashlib
import struct
from dataclasses import dataclass
from typing import Literal

from slyther_crypto.aead import NONCE_LEN, TAG_LEN, decrypt, encrypt
from slyther_crypto.hashes import AsconEngine, KangarooTwelveEngine
from slyther_crypto.kdf import hkdf_sha512
from slyther_crypto.pqc import MLKEM1024, dual_sign_and_commit, verify_dual_signature_commitment

TokenStandard = Literal["PQNFT", "PQT", "PQWETH", "PQWBTC", "PQUSDT", "PQPI"]


@dataclass(frozen=True)
class TokenWrapEnvelope:
    """Signed post-quantum wrap envelope for EVM token mint/deposit calls."""

    token_standard: TokenStandard
    chain_id: int
    contract_address: str
    recipient: str
    amount_or_id: int
    nonce: bytes
    header_bytes: bytes
    header_sha512: bytes
    k12_digest: bytes
    ascon_digest: bytes
    transcript64: bytes
    mldsa87_sig: bytes
    slhdsa_sig: bytes
    commitment64: bytes

    @property
    def commitment32_hex(self) -> str:
        """32-byte commitment hex for bytes32 depositWithDualSig() calls."""
        return "0x" + self.commitment64[:32].hex()

    @property
    def commitment64_hex(self) -> str:
        """64-byte commitment hex for bytes mint() calls."""
        return "0x" + self.commitment64.hex()


def wrap_token_payload(
    *,
    token_standard: TokenStandard,
    chain_id: int,
    contract_address: str,
    recipient: str,
    amount_or_id: int,
    nonce: bytes,
    mldsa87_sk: bytes,
    slhdsa_sk: bytes,
) -> TokenWrapEnvelope:
    """Build a multi-hash dual-header transcript and sign it with ML-DSA-87 + SLH-DSA."""
    header_str = (
        f"std={token_standard};chain={chain_id};contract={contract_address.lower()};"
        f"recipient={recipient.lower()};value={amount_or_id}"
    )
    header_bytes = header_str.encode("utf-8")
    header_sha512 = hashlib.sha512(header_bytes).digest()
    k12_digest = KangarooTwelveEngine(b"SLYTHER_TOKEN_WRAP").hash(header_bytes, 64)
    ascon_digest = AsconEngine().hash(header_bytes, 32)

    transcript64, mldsa87_sig, slhdsa_sig, commitment64 = dual_sign_and_commit(
        header=header_bytes,
        nonce=nonce,
        lane_key_digest=k12_digest,
        ciphertext_digest=hashlib.sha512(header_sha512 + ascon_digest).digest(),
        mldsa87_sk=mldsa87_sk,
        slhdsa_sk=slhdsa_sk,
    )
    return TokenWrapEnvelope(
        token_standard=token_standard,
        chain_id=chain_id,
        contract_address=contract_address,
        recipient=recipient,
        amount_or_id=amount_or_id,
        nonce=nonce,
        header_bytes=header_bytes,
        header_sha512=header_sha512,
        k12_digest=k12_digest,
        ascon_digest=ascon_digest,
        transcript64=transcript64,
        mldsa87_sig=mldsa87_sig,
        slhdsa_sig=slhdsa_sig,
        commitment64=commitment64,
    )


def verify_token_wrap(
    envelope: TokenWrapEnvelope,
    *,
    mldsa87_pk: bytes,
    slhdsa_pk: bytes,
) -> bool:
    """Verify the multi-hash dual-header digests and both PQC signatures."""
    expected_sha512 = hashlib.sha512(envelope.header_bytes).digest()
    expected_k12 = KangarooTwelveEngine(b"SLYTHER_TOKEN_WRAP").hash(envelope.header_bytes, 64)
    expected_ascon = AsconEngine().hash(envelope.header_bytes, 32)
    if (
        envelope.header_sha512 != expected_sha512
        or envelope.k12_digest != expected_k12
        or envelope.ascon_digest != expected_ascon
    ):
        return False

    return verify_dual_signature_commitment(
        header=envelope.header_bytes,
        nonce=envelope.nonce,
        lane_key_digest=envelope.k12_digest,
        ciphertext_digest=hashlib.sha512(envelope.header_sha512 + envelope.ascon_digest).digest(),
        mldsa87_pk=mldsa87_pk,
        slhdsa_pk=envelope.slhdsa_pk if hasattr(envelope, "slhdsa_pk") else slhdsa_pk,
        mldsa87_sig=envelope.mldsa87_sig,
        slhdsa_sig=envelope.slhdsa_sig,
        commitment64=envelope.commitment64,
    )


def encrypt_token_wrap_note(
    *,
    mlkem1024_ek: bytes,
    envelope: TokenWrapEnvelope,
    plaintext_note: bytes,
) -> bytes:
    """Encrypt a wrap note under ML-KEM-1024 + HKDF-SHA512 + AES-256-GCM bound to commitment64."""
    kem_ct, ss = MLKEM1024.encapsulate(mlkem1024_ek)
    aead_key = hkdf_sha512(ss, 32, info=b"SLYTHER_PQ_WRAP_ENC_V1")
    nonce, ct, tag = encrypt(
        aead_key,
        plaintext_note,
        aad=envelope.commitment64,
        algorithm="aes-256-gcm",
    )
    return struct.pack(">H", len(kem_ct)) + kem_ct + nonce + tag + ct


def decrypt_token_wrap_note(
    *,
    mlkem1024_dk: bytes,
    envelope: TokenWrapEnvelope,
    pq_encrypted_note: bytes,
) -> bytes:
    """Decrypt and authenticate a PQ-encrypted wrap note bound to envelope.commitment64."""
    if len(pq_encrypted_note) < 2 + NONCE_LEN + TAG_LEN:
        raise ValueError("truncated pq_encrypted_note")
    (kem_len,) = struct.unpack(">H", pq_encrypted_note[:2])
    offset = 2 + kem_len
    if len(pq_encrypted_note) < offset + NONCE_LEN + TAG_LEN:
        raise ValueError("invalid KEM ciphertext length")
    kem_ct = pq_encrypted_note[2:offset]
    nonce = pq_encrypted_note[offset : offset + NONCE_LEN]
    tag = pq_encrypted_note[offset + NONCE_LEN : offset + NONCE_LEN + TAG_LEN]
    ct = pq_encrypted_note[offset + NONCE_LEN + TAG_LEN :]

    ss = MLKEM1024.decapsulate(mlkem1024_dk, kem_ct)
    aead_key = hkdf_sha512(ss, 32, info=b"SLYTHER_PQ_WRAP_ENC_V1")
    return decrypt(
        aead_key,
        nonce,
        ct,
        tag,
        aad=envelope.commitment64,
        algorithm="aes-256-gcm",
    )
