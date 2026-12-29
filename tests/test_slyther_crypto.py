"""Unit tests for the benchmark-driven slyther_crypto library."""

from __future__ import annotations

import pytest

import slyther_crypto as sc


def test_native_backend_loaded() -> None:
    assert sc.backend_name() == "native-openssl3"


@pytest.mark.parametrize("algorithm", ["aes-256-gcm", "chacha20-poly1305"])
@pytest.mark.parametrize("plaintext", [b"", b"hello pqc", b"A" * 4096])
def test_aead_round_trip_and_tamper_rejection(algorithm: str, plaintext: bytes) -> None:
    key = sc.generate_key()
    aad = b"slyther-crypto-aad-v1"
    nonce, ct, tag = sc.encrypt(key, plaintext, aad=aad, algorithm=algorithm)  # type: ignore[arg-type]
    recovered = sc.decrypt(key, nonce, ct, tag, aad=aad, algorithm=algorithm)  # type: ignore[arg-type]
    assert recovered == plaintext

    # 1-bit tag flip must fail authentication
    bad_tag = bytes([tag[0] ^ 0x01]) + tag[1:]
    with pytest.raises(ValueError):
        sc.decrypt(key, nonce, ct, bad_tag, aad=aad, algorithm=algorithm)  # type: ignore[arg-type]

    # AAD mismatch must fail authentication
    with pytest.raises(ValueError):
        sc.decrypt(key, nonce, ct, tag, aad=b"tampered-aad", algorithm=algorithm)  # type: ignore[arg-type]


def test_hkdf_and_hmac_sha512() -> None:
    ikm = b"test-ikm-material"
    k1 = sc.hkdf_sha512(ikm, 64, salt=b"s1", info=b"ctx1")
    k2 = sc.hkdf_sha512(ikm, 64, salt=b"s1", info=b"ctx1")
    k3 = sc.hkdf_sha512(ikm, 64, salt=b"s1", info=b"ctx2")
    assert len(k1) == 64
    assert k1 == k2
    assert k1 != k3

    k256 = sc.hkdf_sha256(ikm, 32, salt=b"s1", info=b"ctx1")
    assert len(k256) == 32

    tag = sc.hmac_sha512(k1, b"payload")
    assert len(tag) == 64
    assert sc.verify_hmac_sha512(k1, b"payload", tag)
    assert not sc.verify_hmac_sha512(k1, b"payload2", tag)


def test_dual_kem_combiner_and_transcript() -> None:
    mlkem = b"\x11" * 32
    hqc = b"\x22" * 64
    derived = sc.combine_dual_kem_secrets(mlkem, hqc, salt=b"salt", context=b"ctx")
    assert len(derived) == 64

    # 1-bit flip in either secret changes derived key
    mlkem_flip = bytes([mlkem[0] ^ 0x01]) + mlkem[1:]
    hqc_flip = bytes([hqc[0] ^ 0x01]) + hqc[1:]
    assert sc.combine_dual_kem_secrets(mlkem_flip, hqc, salt=b"salt", context=b"ctx") != derived
    assert sc.combine_dual_kem_secrets(mlkem, hqc_flip, salt=b"salt", context=b"ctx") != derived

    with pytest.raises(ValueError):
        sc.combine_dual_kem_secrets(b"\x11" * 31, hqc)

    t1 = sc.build_hybrid_dual_sig_transcript(
        header=b"hdr", nonce=b"nonce", lane_key_digest=b"k" * 64, ciphertext_digest=b"c" * 64
    )
    t2 = sc.build_hybrid_dual_sig_transcript(
        header=b"hdr2", nonce=b"nonce", lane_key_digest=b"k" * 64, ciphertext_digest=b"c" * 64
    )
    assert len(t1) == 64
    assert t1 != t2


def test_benchmark_suite_selection() -> None:
    suite_default = sc.recommend_suite()
    assert suite_default.aead == "aes-256-gcm"
    assert suite_default.kdf == "hkdf-sha512"
    assert suite_default.signer == "ed25519"

    suite_evm_sw = sc.recommend_suite(hardware_aes=False, evm_compatible_sig=True)
    assert suite_evm_sw.aead == "chacha20-poly1305"
    assert suite_evm_sw.signer == "secp256k1"

    rows = sc.load_signing_benchmarks()
    assert any(r["Engine"] == "Ed25519 (EdDSA)" for r in rows)


def test_signers() -> None:
    pytest.importorskip("cryptography")
    ed = sc.Ed25519Signer()
    sig = ed.sign(b"benchmarked-msg")
    assert sc.Ed25519Signer.verify(ed.public_key_bytes, b"benchmarked-msg", sig)
    assert not sc.Ed25519Signer.verify(ed.public_key_bytes, b"tampered", sig)

    ec = sc.Secp256k1Signer()
    ec_sig = ec.sign(b"evm-msg")
    assert sc.Secp256k1Signer.verify(ec.public_key_bytes, b"evm-msg", ec_sig)
    assert not sc.Secp256k1Signer.verify(ec.public_key_bytes, b"tampered", ec_sig)
