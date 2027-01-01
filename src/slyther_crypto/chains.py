"""Multi-network post-quantum cryptographic libraries built on slyther_crypto native engines."""

from __future__ import annotations

import hashlib
import secrets
import struct
from dataclasses import dataclass

from slyther_crypto.aead import NONCE_LEN, TAG_LEN, decrypt, encrypt
from slyther_crypto.hashes import AsconEngine, KangarooTwelveEngine
from slyther_crypto.kdf import hkdf_sha512
from slyther_crypto.pqc import (
    MLDSA87,
    MLKEM1024,
    SLHDSA,
    dual_sign_and_commit,
    verify_dual_signature_commitment,
)


@dataclass(frozen=True)
class ChainSpec:
    ticker: str
    name: str
    family: str
    slip44_coin_type: int
    integration_slug: str


CHAIN_SPECS: dict[str, ChainSpec] = {
    "BTC": ChainSpec("BTC", "Bitcoin", "UTXO", 0, "bloch_designer_btc"),
    "ETH": ChainSpec("ETH", "Ethereum / EVM", "EVM", 60, "bloch_designer_eth"),
    "BNB": ChainSpec("BNB", "BNB Smart Chain", "EVM", 714, "bloch_designer_bnb"),
    "SOL": ChainSpec("SOL", "Solana", "Ed25519/SVM", 501, "bloch_designer_sol"),
    "XRP": ChainSpec("XRP", "XRP Ledger", "XRPL", 144, "bloch_designer_xrp"),
    "ADA": ChainSpec("ADA", "Cardano", "eUTXO/Ed25519", 1815, "bloch_designer_ada"),
    "DOGE": ChainSpec("DOGE", "Dogecoin", "UTXO", 3, "bloch_designer_doge"),
    "LTC": ChainSpec("LTC", "Litecoin", "UTXO", 2, "bloch_designer_ltc"),
    "PI": ChainSpec("PI", "Pi Network", "Stellar/Ed25519", 314159, "bloch_designer_pi"),
    "STELLAR": ChainSpec("STELLAR", "Stellar / Soroban", "Stellar/Ed25519", 148, "stellar_pqc"),
    "COSMOS": ChainSpec("COSMOS", "Cosmos SDK", "Tendermint/Bech32", 118, "cosmos_pqc"),
    "SOVEREIGN_PQC": ChainSpec("SOVEREIGN_PQC", "Sovereign PQC Core", "Multi-Chain", 0, "bloch_designer_sovereign_pqc"),
}


@dataclass(frozen=True)
class ChainSignedEnvelope:
    chain: str
    address: str
    payload: bytes
    nonce: bytes
    header_bytes: bytes
    k12_digest: bytes
    ascon_digest: bytes
    ciphertext_digest: bytes
    mldsa87_sig: bytes
    slhdsa_sig: bytes
    commitment64: bytes

    @property
    def commitment32_hex(self) -> str:
        return "0x" + self.commitment64[:32].hex()


class ChainPQCEngine:
    """Native PQC signing, multi-hash attestation, and ML-KEM-1024 backup for any supported chain."""

    def __init__(self, chain: str) -> None:
        key = chain.upper()
        if key not in CHAIN_SPECS:
            raise ValueError(f"Unsupported chain: {chain}. Supported: {sorted(CHAIN_SPECS)}")
        self.spec = CHAIN_SPECS[key]
        self.backend = "native_rust_fips203_204_205_cpp23"

    def _domain_tag(self) -> bytes:
        return f"SLYTHER_CHAIN_{self.spec.ticker}_V1".encode("ascii")

    def sign_tx_payload(
        self,
        *,
        address: str,
        payload: bytes,
        mldsa87_sk: bytes,
        slhdsa_sk: bytes,
        nonce: bytes | None = None,
    ) -> ChainSignedEnvelope:
        use_nonce = nonce if nonce is not None else secrets.token_bytes(32)
        header = (
            self._domain_tag()
            + b"|"
            + struct.pack(">I", self.spec.slip44_coin_type)
            + address.encode("utf-8")
            + b"|"
            + hashlib.sha512(payload).digest()
        )
        k12_digest = KangarooTwelveEngine(self._domain_tag()).hash(header + use_nonce, 64)
        ascon_digest = AsconEngine().hash(header + payload, 32)
        ct_digest = hashlib.sha512(k12_digest + ascon_digest).digest()

        _t64, mldsa_sig, slh_sig, commitment64 = dual_sign_and_commit(
            header=header,
            nonce=use_nonce,
            lane_key_digest=k12_digest,
            ciphertext_digest=ct_digest,
            mldsa87_sk=mldsa87_sk,
            slhdsa_sk=slhdsa_sk,
        )
        return ChainSignedEnvelope(
            chain=self.spec.ticker,
            address=address,
            payload=payload,
            nonce=use_nonce,
            header_bytes=header,
            k12_digest=k12_digest,
            ascon_digest=ascon_digest,
            ciphertext_digest=ct_digest,
            mldsa87_sig=mldsa_sig,
            slhdsa_sig=slh_sig,
            commitment64=commitment64,
        )

    def verify_tx_payload(
        self,
        envelope: ChainSignedEnvelope,
        *,
        mldsa87_pk: bytes,
        slhdsa_pk: bytes,
    ) -> bool:
        if envelope.chain != self.spec.ticker:
            return False
        expected_k12 = KangarooTwelveEngine(self._domain_tag()).hash(
            envelope.header_bytes + envelope.nonce, 64
        )
        expected_ascon = AsconEngine().hash(envelope.header_bytes + envelope.payload, 32)
        if envelope.k12_digest != expected_k12 or envelope.ascon_digest != expected_ascon:
            return False
        return verify_dual_signature_commitment(
            header=envelope.header_bytes,
            nonce=envelope.nonce,
            lane_key_digest=envelope.k12_digest,
            ciphertext_digest=envelope.ciphertext_digest,
            mldsa87_pk=mldsa87_pk,
            slhdsa_pk=slhdsa_pk,
            mldsa87_sig=envelope.mldsa87_sig,
            slhdsa_sig=envelope.slhdsa_sig,
            commitment64=envelope.commitment64,
        )

    def encrypt_wallet_backup(self, *, mlkem1024_ek: bytes, secret_payload: bytes) -> bytes:
        kem_ct, ss = MLKEM1024.encapsulate(mlkem1024_ek)
        aead_key = hkdf_sha512(ss, 32, info=self._domain_tag() + b"_BACKUP")
        nonce, ct, tag = encrypt(
            aead_key, secret_payload, aad=self._domain_tag(), algorithm="aes-256-gcm"
        )
        return struct.pack(">H", len(kem_ct)) + kem_ct + nonce + tag + ct

    def decrypt_wallet_backup(self, *, mlkem1024_dk: bytes, encrypted_blob: bytes) -> bytes:
        (kem_len,) = struct.unpack(">H", encrypted_blob[:2])
        off = 2 + kem_len
        kem_ct = encrypted_blob[2:off]
        nonce = encrypted_blob[off : off + NONCE_LEN]
        tag = encrypted_blob[off + NONCE_LEN : off + NONCE_LEN + TAG_LEN]
        ct = encrypted_blob[off + NONCE_LEN + TAG_LEN :]
        ss = MLKEM1024.decapsulate(mlkem1024_dk, kem_ct)
        aead_key = hkdf_sha512(ss, 32, info=self._domain_tag() + b"_BACKUP")
        return decrypt(aead_key, nonce, ct, tag, aad=self._domain_tag(), algorithm="aes-256-gcm")

    @staticmethod
    def generate_keys() -> dict[str, tuple[bytes, bytes]]:
        return {
            "mldsa87": MLDSA87.keypair(),
            "slhdsa": SLHDSA.keypair(),
            "mlkem1024": MLKEM1024.keypair(),
        }
