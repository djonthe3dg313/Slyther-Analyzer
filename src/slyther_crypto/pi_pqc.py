"""Post-quantum bridge & wallet attestation component for Pi Network / Stellar-to-EVM wraps."""

from __future__ import annotations

import secrets
from typing import Any

from slyther_crypto.pqc import MLDSA87, MLKEM1024, SLHDSA
from slyther_crypto.token_wrap import (
    TokenWrapEnvelope,
    decrypt_token_wrap_note,
    encrypt_token_wrap_note,
    verify_token_wrap,
    wrap_token_payload,
)


class PiPQCBridgeAttestor:
    """Attests Pi-to-EVM (PQPI) bridge wraps using FIPS 204/205 dual signatures and ML-KEM-1024."""

    def __init__(self, chain_id: int = 84532, contract_address: str = "0x" + "00" * 20) -> None:
        self.chain_id = chain_id
        self.contract_address = contract_address
        self.backend = "native_rust_fips203_204_205"

    def attest_wrap(
        self,
        *,
        recipient: str,
        amount_stroops: int,
        pi_tx_ref: str,
        mldsa87_sk: bytes,
        slhdsa_sk: bytes,
        mlkem1024_ek: bytes,
    ) -> dict[str, Any]:
        env = wrap_token_payload(
            token_standard="PQPI",
            chain_id=self.chain_id,
            contract_address=self.contract_address,
            recipient=recipient,
            amount_or_id=amount_stroops,
            nonce=secrets.token_bytes(32),
            mldsa87_sk=mldsa87_sk,
            slhdsa_sk=slhdsa_sk,
        )
        note = encrypt_token_wrap_note(
            mlkem1024_ek=mlkem1024_ek,
            envelope=env,
            plaintext_note=f"PI_BRIDGE:{pi_tx_ref}:{recipient}:{amount_stroops}".encode(),
        )
        return {"envelope": env, "encrypted_note": note}

    @staticmethod
    def verify_wrap(
        *,
        envelope: TokenWrapEnvelope,
        mldsa87_pk: bytes,
        slhdsa_pk: bytes,
        encrypted_note: bytes | None = None,
        mlkem1024_dk: bytes | None = None,
    ) -> bool:
        if not verify_token_wrap(envelope, mldsa87_pk=mldsa87_pk, slhdsa_pk=slhdsa_pk):
            return False
        if encrypted_note is not None and mlkem1024_dk is not None:
            pt = decrypt_token_wrap_note(
                mlkem1024_dk=mlkem1024_dk,
                envelope=envelope,
                pq_encrypted_note=encrypted_note,
            )
            return pt.startswith(b"PI_BRIDGE:")
        return True

    @staticmethod
    def generate_keys() -> dict[str, tuple[bytes, bytes]]:
        return {
            "mldsa87": MLDSA87.keypair(),
            "slhdsa": SLHDSA.keypair(),
            "mlkem1024": MLKEM1024.keypair(),
        }
