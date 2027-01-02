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


def test_live_rust_mldsa87_and_slhdsa() -> None:
    assert sc.pqc_backend_available()
    msg = b"slyther-live-pqc-payload"

    pk_m, sk_m = sc.MLDSA87.keypair()
    sig_m = sc.MLDSA87.sign(sk_m, msg)
    assert sc.MLDSA87.verify(pk_m, msg, sig_m)
    assert not sc.MLDSA87.verify(pk_m, b"tampered", sig_m)

    pk_s, sk_s = sc.SLHDSA.keypair()
    sig_s = sc.SLHDSA.sign(sk_s, msg)
    assert sc.SLHDSA.verify(pk_s, msg, sig_s)
    assert not sc.SLHDSA.verify(pk_s, b"tampered", sig_s)


def test_hashes_stateful_sigs_and_pqc_engines() -> None:
    ascon = sc.hashes.AsconEngine()
    assert len(ascon.hash(b"hello", 32)) == 32
    ct, tag = ascon.encrypt(b"k" * 16, b"n" * 16, b"ad", b"secret")
    assert ascon.decrypt(b"k" * 16, b"n" * 16, b"ad", ct, tag) == b"secret"

    k12 = sc.hashes.KangarooTwelveEngine(b"domain")
    assert len(k12.hash(b"x" * 10000, 32)) == 32

    rp = sc.hashes.RescuePrimeEngine()
    assert len(rp.hash_elements([1, 2, 3, 4])) == 2

    lms = sc.stateful_sigs.LMSHSSEngine(height=3)
    lms_root, lms_sk = lms.generate_keypair()
    lms_sig = lms.sign(lms_sk, b"msg1")
    assert lms.verify(lms_root, b"msg1", lms_sig)

    xmss = sc.stateful_sigs.XMSSEngine(tree_height=3)
    xmss_pk, xmss_sk = xmss.generate_keypair()
    xmss_sig = xmss.sign(xmss_sk, b"msg2")
    assert xmss.verify(xmss_pk, b"msg2", xmss_sig)

    kem = sc.pqc_engines.MLKEMKyberEngine("ML-KEM-1024")
    kem_pk, kem_sk = kem.generate_keypair()
    kem_ct, _ = kem.encapsulate(kem_pk)
    assert len(kem.decapsulate(kem_sk, kem_ct)) == 32

    ntru = sc.pqc_engines.NTRULatticeEngine()
    ntru_pk, _ = ntru.generate_keypair()
    assert len(ntru.encapsulate(ntru_pk)[1]) == 32

    mayo = sc.pqc_engines.MAYOMultivariateEngine()
    mayo_pk, mayo_sk = mayo.generate_keypair()
    assert mayo.verify(mayo_pk, b"m", mayo.sign(mayo_sk, b"m"))

    sqi = sc.pqc_engines.SQIsignIsogenyEngine()
    sqi_pk, sqi_sk = sqi.generate_keypair()
    assert sqi.verify(sqi_pk, b"m", sqi.sign(sqi_sk, b"m"))


def test_audit_cryptographic_attestation(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    from slyther_analyzer.logging import audit, verify_audit_record

    pk_m, sk_m = sc.MLDSA87.keypair()
    monkeypatch.setenv("SLYTHER_AUDIT_SIGNING_KEY", "test-audit-secret")
    monkeypatch.setenv("SLYTHER_AUDIT_MLDSA87_SK_HEX", sk_m.hex())

    log_path = tmp_path / "attested-audit.jsonl"
    rec = audit("cli.scan", "success", target="contracts", findings=0, log_file=log_path)
    assert "attestation" in rec
    assert verify_audit_record(rec, signing_key="test-audit-secret", mldsa87_pk_hex=pk_m.hex())

    tampered = dict(rec, findings=99)
    assert not verify_audit_record(tampered, signing_key="test-audit-secret", mldsa87_pk_hex=pk_m.hex())


def test_algo_engines() -> None:
    fastest = sc.algo_engines.select_fastest_algo()
    assert fastest.slug == "algo_cg_tss_cayley_grover"
    for slug in sc.algo_engines.ALGO_BENCHMARKS:
        eng = sc.algo_engines.UnitNormKernelEngine(slug)
        vec = eng.step(42)
        assert sc.algo_engines.UnitNormKernelEngine.verify_unit_norm(vec)


def test_dual_sign_and_commit() -> None:
    pk_m, sk_m = sc.MLDSA87.keypair()
    pk_s, sk_s = sc.SLHDSA.keypair()

    transcript, sig_m, sig_s, commit = sc.dual_sign_and_commit(
        header=b"chain=11155111;contract=PQWETH",
        nonce=b"00000001",
        lane_key_digest=b"\xaa" * 64,
        ciphertext_digest=b"\xbb" * 64,
        mldsa87_sk=sk_m,
        slhdsa_sk=sk_s,
    )
    assert len(transcript) == 64
    assert len(commit) == 64
    assert sc.verify_dual_signature_commitment(
        header=b"chain=11155111;contract=PQWETH",
        nonce=b"00000001",
        lane_key_digest=b"\xaa" * 64,
        ciphertext_digest=b"\xbb" * 64,
        mldsa87_pk=pk_m,
        slhdsa_pk=pk_s,
        mldsa87_sig=sig_m,
        slhdsa_sig=sig_s,
        commitment64=commit,
    )
    assert not sc.verify_dual_signature_commitment(
        header=b"chain=11155111;contract=TAMPERED",
        nonce=b"00000001",
        lane_key_digest=b"\xaa" * 64,
        ciphertext_digest=b"\xbb" * 64,
        mldsa87_pk=pk_m,
        slhdsa_pk=pk_s,
        mldsa87_sig=sig_m,
        slhdsa_sig=sig_s,
        commitment64=commit,
    )


@pytest.mark.parametrize("std", ["PQNFT", "PQT", "PQWETH", "PQWBTC", "PQUSDT"])
def test_universal_token_wrap_all_standards(std: str) -> None:
    pk_m, sk_m = sc.MLDSA87.keypair()
    pk_s, sk_s = sc.SLHDSA.keypair()
    env = sc.wrap_token_payload(
        token_standard=std,  # type: ignore[arg-type]
        chain_id=11155111,
        contract_address="0x4B69a81F37bfd1F386fC71316F993e13cD7457ee",
        recipient="0x1c9ea170a32317a69945ce5f0f4b66e3da2e4b8e",
        amount_or_id=5000000000000000,
        nonce=b"00000001",
        mldsa87_sk=sk_m,
        slhdsa_sk=sk_s,
    )
    assert env.commitment32_hex.startswith("0x") and len(env.commitment32_hex) == 66
    assert env.commitment64_hex.startswith("0x") and len(env.commitment64_hex) == 130
    assert sc.verify_token_wrap(env, mldsa87_pk=pk_m, slhdsa_pk=pk_s)


def test_pqc_encrypted_wrap_round_trip_and_tamper() -> None:
    pk_m, sk_m = sc.MLDSA87.keypair()
    pk_s, sk_s = sc.SLHDSA.keypair()
    ek, dk = sc.MLKEM1024.keypair()

    env = sc.wrap_token_payload(
        token_standard="PQUSDT",
        chain_id=560048,
        contract_address="0x0000000000000000000000000000000000001234",
        recipient="0x1c9ea170a32317a69945ce5f0f4b66e3da2e4b8e",
        amount_or_id=2500_000_000,
        nonce=b"00000001",
        mldsa87_sk=sk_m,
        slhdsa_sk=sk_s,
    )
    note = b"invoice=USDT-2500;treasury=hoodi-vault"
    enc_note = sc.encrypt_token_wrap_note(mlkem1024_ek=ek, envelope=env, plaintext_note=note)
    dec_note = sc.decrypt_token_wrap_note(mlkem1024_dk=dk, envelope=env, pq_encrypted_note=enc_note)
    assert dec_note == note

    # Tampered note must fail AES-256-GCM authentication
    bad_note = enc_note[:-1] + bytes([enc_note[-1] ^ 0x01])
    with pytest.raises(ValueError):
        sc.decrypt_token_wrap_note(mlkem1024_dk=dk, envelope=env, pq_encrypted_note=bad_note)


def test_maturity_tiers() -> None:
    assert sc.get_maturity_tier("aes-256-gcm") == "production_native"
    assert sc.get_maturity_tier("ml-kem-1024") == "production_native"
    assert sc.get_maturity_tier("ml-dsa-87") == "production_native"
    assert sc.get_maturity_tier("slh-dsa-shake-256f") == "production_native"
    assert sc.get_maturity_tier("token-wrap") == "production_native"

    assert sc.get_maturity_tier("ascon") == "native_library"
    assert sc.get_maturity_tier("kangarootwelve") == "native_library"
    assert sc.get_maturity_tier("rescue-prime") == "native_library"
    assert sc.get_maturity_tier("algo-engines") == "native_library"
    assert sc.get_maturity_tier("lms-hss") == "native_library"
    assert sc.get_maturity_tier("xmss") == "native_library"
    assert sc.get_maturity_tier("ntru-reference") == "native_library"
    assert sc.get_maturity_tier("mayo-reference") == "native_library"
    assert sc.get_maturity_tier("sqisign-reference") == "native_library"

    assert sc.hashes.IS_NATIVE_LIBRARY is True
    assert sc.hashes.IS_REFERENCE_PROTOTYPE is False
    assert sc.algo_engines.IS_NATIVE_LIBRARY is True
    assert sc.stateful_sigs.IS_NATIVE_LIBRARY is True
    assert sc.stateful_sigs.IS_REFERENCE_PROTOTYPE is False
    assert sc.pqc_engines.IS_NATIVE_LIBRARY is True
    assert sc.pqc_engines.IS_REFERENCE_PROTOTYPE is False


def test_live_rust_mlkem1024_end_to_end() -> None:
    ek, dk = sc.MLKEM1024.keypair()
    ct, ss_sender = sc.MLKEM1024.encapsulate(ek)
    ss_receiver = sc.MLKEM1024.decapsulate(dk, ct)
    assert len(ss_sender) == 32
    assert ss_sender == ss_receiver

    # Derive AES-256-GCM key via HKDF-SHA512 and encrypt/decrypt
    aead_key = sc.hkdf_sha512(ss_sender, 32, info=b"MLKEM1024-AES256GCM")
    nonce, enc, tag = sc.encrypt(aead_key, b"quantum-safe-payload", algorithm="aes-256-gcm")
    assert sc.decrypt(aead_key, nonce, enc, tag, algorithm="aes-256-gcm") == b"quantum-safe-payload"

    # Implicit-rejection: tampered ciphertext yields a different shared secret
    bad_ct = bytes([ct[0] ^ 0xFF]) + ct[1:]
    assert sc.MLKEM1024.decapsulate(dk, bad_ct) != ss_sender


def test_native_algos_hashes_and_kernels() -> None:
    ascon = sc.instantiate_component("ascon")
    assert ascon.backend == "native_cpp23"
    assert len(ascon.hash(b"slyther-ascon", 32)) == 32
    ct, tag = ascon.encrypt(b"0" * 16, b"1" * 16, b"aad", b"secret-msg")
    assert ascon.decrypt(b"0" * 16, b"1" * 16, b"aad", ct, tag) == b"secret-msg"
    with pytest.raises(ValueError):
        ascon.decrypt(b"0" * 16, b"1" * 16, b"aad", ct, bytes([tag[0] ^ 0x01]) + tag[1:])

    k12 = sc.instantiate_component("kangarootwelve", custom_string=b"SLYTHER")
    assert k12.backend == "native_cpp23"
    assert len(k12.hash(b"A" * 20000, 64)) == 64

    rp = sc.instantiate_component("rescue-prime")
    assert rp.backend == "native_cpp23"
    out_rate = rp.hash_elements([1, 2, 3, 4])
    assert len(out_rate) == rp.rate

    algo = sc.instantiate_component("algo-cg-tss", dims=8)
    assert algo.backend == "native_cpp23"
    batch = algo.batch_step(0, 10)
    assert len(batch) == 10
    assert all(algo.verify_unit_norm(v) for v in batch)
    bench = algo.run_benchmark(100)
    assert bench["ops_per_sec"] > 0


def test_stateful_sigs_tamper_and_persistence() -> None:
    lms = sc.instantiate_component("lms-hss", height=3)
    root, sk = lms.generate_keypair()
    sig = lms.sign(sk, b"authentic-tx")
    assert lms.verify(root, b"authentic-tx", sig) is True
    assert lms.verify(root, b"tampered-tx", sig) is False

    exported = lms.export_state(sk)
    restored = lms.import_state(exported)
    assert restored["index"] == 1
    assert lms.remaining_signatures(restored) == 7

    xmss = sc.instantiate_component("xmss", tree_height=3)
    pk, xsk = xmss.generate_keypair()
    xsig = xmss.sign(xsk, b"xmss-msg")
    assert xmss.verify(pk, b"xmss-msg", xsig) is True
    assert xmss.verify(pk, b"xmss-tampered", xsig) is False


def test_component_registry_and_mlkem_delegation() -> None:
    native_items = sc.list_components(maturity="native_library")
    assert {c.name for c in native_items} >= {"ascon", "kangarootwelve", "rescue-prime", "algo-cg-tss"}

    kem = sc.instantiate_component("ml-kem-component", level="ML-KEM-1024")
    assert kem.backend == "native_rust_fips203"
    pk, sk = kem.generate_keypair()
    ct, ss1 = kem.encapsulate(pk)
    ss2 = kem.decapsulate(sk, ct)
    assert ss1 == ss2

    mayo = sc.instantiate_component("mayo-reference")
    assert mayo.backend == "native_rust"
    mpk, msk = mayo.generate_keypair()
    msig = mayo.sign(msk, b"hello")
    assert mayo.verify(mpk, b"hello", msig) is True
    assert mayo.verify(mpk, b"evil", msig) is False

    sqi = sc.instantiate_component("sqisign-reference")
    assert sqi.backend == "native_rust"
    spk, ssk = sqi.generate_keypair()
    ssig = sqi.sign(ssk, b"sqi-msg")
    assert sqi.verify(spk, b"sqi-msg", ssig) is True
    assert sqi.verify(spk, b"sqi-bad", ssig) is False

    ntru = sc.instantiate_component("ntru-reference")
    assert ntru.backend == "native_rust"
    npk, nsk = ntru.generate_keypair()
    nct, nss1 = ntru.encapsulate(npk)
    nss2 = ntru.decapsulate(nsk, nct)
    assert nss1 == nss2
    bad_nct = bytes([nct[0] ^ 0x01]) + nct[1:]
    assert ntru.decapsulate(nsk, bad_nct) != nss1

    lms = sc.instantiate_component("lms-hss", height=3)
    assert lms.backend == "native_rust"
    xmss = sc.instantiate_component("xmss", tree_height=3)
    assert xmss.backend == "native_rust"

    for algo_name in ("algo-qft-syk", "algo-qae-vorp", "algo-qaoa-zcl", "algo-qec-sbsd", "algo-lotus"):
        eng = sc.instantiate_component(algo_name, dims=8)
        assert eng.verify_unit_norm(eng.step(42)) is True

    qkd = sc.instantiate_component("qkd-bb84", num_bits=512)
    assert qkd.backend == "native_rust"
    res_ok = qkd.simulate_qkd_session(eavesdropping_ratio=0.0)
    assert res_ok["status"] == "SUCCESS"
    assert res_ok["qber"] == 0.0
    assert len(res_ok["final_key"]) == 32
    res_eve = qkd.simulate_qkd_session(eavesdropping_ratio=1.0)
    assert res_eve["status"] == "ABORTED_EAVESDROPPING_DETECTED"
    assert res_eve["final_key"] is None

    pi_att = sc.instantiate_component("pi-pqc", chain_id=84532)
    keys = pi_att.generate_keys()
    att = pi_att.attest_wrap(
        recipient="0xef661469dfbb32b04195aa124f9c9e0e9bcc188f",
        amount_stroops=100_000_000,
        pi_tx_ref="stellar-pi-tx-001",
        mldsa87_sk=keys["mldsa87"][1],
        slhdsa_sk=keys["slhdsa"][1],
        mlkem1024_ek=keys["mlkem1024"][0],
    )
    assert (
        pi_att.verify_wrap(
            envelope=att["envelope"],
            mldsa87_pk=keys["mldsa87"][0],
            slhdsa_pk=keys["slhdsa"][0],
            encrypted_note=att["encrypted_note"],
            mlkem1024_dk=keys["mlkem1024"][1],
        )
        is True
    )


def test_bridge_and_wrapper_scanner_rules(tmp_path) -> None:
    from slyther_analyzer.scanner import scan_path

    sol = tmp_path / "UnsafeBridge.sol"
    sol.write_text(
        "pragma solidity ^0.8.20;\n"
        "contract UnsafeBridge {\n"
        "    function claim(bytes32 h, uint8 v, bytes32 r, bytes32 s, address token) external {\n"
        "        address signer = ecrecover(h, v, r, s);\n"
        "        IERC20(token).transfer(signer, 100);\n"
        "    }\n"
        "}\n"
    )
    findings = scan_path(sol)
    rule_ids = {f.rule_id for f in findings}
    assert {"SLYTHER-EVM-005", "SLYTHER-EVM-006"} <= rule_ids


def test_stellar_strkey_pqc_and_soroban_rules(tmp_path) -> None:
    from slyther_analyzer.scanner import scan_path

    assert sc.is_valid_stellar_address("GABT7EMPGNCQSZM22DIYC4FNKHUVJTXITUF6Y5HNIWPU4GA7BHT4GC5G") is True
    assert sc.is_valid_stellar_address("GABT7EMPGNCQSZM22DIYC4FNKHUVJTXITUF6Y5HNIWPU4GA7BHT4GC5X") is False

    st = sc.instantiate_component("stellar-pqc")
    acct_id, ed_signer = st.generate_account()
    assert sc.is_valid_stellar_address(acct_id) is True

    mldsa_pk, mldsa_sk = sc.MLDSA87.keypair()
    slh_pk, slh_sk = sc.SLHDSA.keypair()
    ek, dk = sc.MLKEM1024.keypair()

    env = st.sign_hybrid(
        ed_signer=ed_signer,
        payload=b"soroban-bridge-mint-100",
        mldsa87_sk=mldsa_sk,
        slhdsa_sk=slh_sk,
    )
    assert st.verify_hybrid(env, mldsa87_pk=mldsa_pk, slhdsa_pk=slh_pk) is True

    memo_blob = st.encrypt_memo(ek, b"stellar-pqc-memo")
    assert st.decrypt_memo(dk, memo_blob) == b"stellar-pqc-memo"

    rs = tmp_path / "SorobanBridge.rs"
    rs.write_text(
        "pub fn bridge_mint(env: Env, pk: BytesN<32>, sig: BytesN<64>, msg: Bytes) {\n"
        "    let val: u128 = env.storage().persistent().get(&0).unwrap();\n"
        "    env.storage().persistent().set(&0, &(val + 1));\n"
        "    env.crypto().ed25519_verify(&pk, &msg, &sig);\n"
        "}\n"
    )
    rs_rules = {f.rule_id for f in scan_path(rs)}
    assert {"SLYTHER-STELLAR-001", "SLYTHER-STELLAR-002", "SLYTHER-STELLAR-003"} <= rs_rules


def test_all_chain_pqc_libraries_and_multiplatform_scanner(tmp_path) -> None:
    from slyther_analyzer.scanner import scan_path

    keys = sc.ChainPQCEngine.generate_keys()
    for ticker in sc.CHAIN_SPECS:
        slug = f"chain-{ticker.lower().replace('_', '-')}"
        eng = sc.instantiate_component(slug)
        env = eng.sign_tx_payload(
            address=f"addr_{ticker}",
            payload=b"multi-chain-pqc-tx",
            mldsa87_sk=keys["mldsa87"][1],
            slhdsa_sk=keys["slhdsa"][1],
        )
        assert eng.verify_tx_payload(env, mldsa87_pk=keys["mldsa87"][0], slhdsa_pk=keys["slhdsa"][0]) is True
        blob = eng.encrypt_wallet_backup(mlkem1024_ek=keys["mlkem1024"][0], secret_payload=b"seed-backup")
        assert eng.decrypt_wallet_backup(mlkem1024_dk=keys["mlkem1024"][1], encrypted_blob=blob) == b"seed-backup"

    # Cross-chain domain isolation: BTC envelope must fail ETH verification
    btc = sc.instantiate_component("chain-btc")
    eth = sc.instantiate_component("chain-eth")
    btc_env = btc.sign_tx_payload(
        address="bc1qtest", payload=b"utxo", mldsa87_sk=keys["mldsa87"][1], slhdsa_sk=keys["slhdsa"][1]
    )
    assert eth.verify_tx_payload(btc_env, mldsa87_pk=keys["mldsa87"][0], slhdsa_pk=keys["slhdsa"][0]) is False

    # Multi-platform scanner checks
    samples = {
        "sol.rs": ("invoke_signed(&ix, &accs, &seeds);", "SLYTHER-SOLANA-001"),
        "btc.cpp": ("int x = rand(); strcpy(buf, src);", "SLYTHER-UTXO-001"),
        "vault.vy": ("raw_call(target, data, max_outsize=32)", "SLYTHER-VYPER-001"),
        "coin.move": ("transfer::public_transfer(c, dst);", "SLYTHER-MOVE-001"),
        "val.ak": ("expect MyDatum { a } = datum", "SLYTHER-CARDANO-001"),
        "wallet.fc": ("send_raw_message(msg, 64);", "SLYTHER-TON-001"),
        "acct.cairo": ("call_contract_syscall(addr, sel, calldata);", "SLYTHER-STARKNET-001"),
    }
    for fname, (code, expected_rule) in samples.items():
        p = tmp_path / fname
        p.write_text(code + "\n")
        assert expected_rule in {f.rule_id for f in scan_path(p)}


def test_new_hash_and_signature_native_libraries() -> None:
    import hashlib

    # Native C++23 / OpenSSL 3.x hashes
    assert sc.instantiate_component("blake2", variant="blake2b").hash(b"abc") == hashlib.blake2b(b"abc").digest()
    assert len(sc.instantiate_component("blake2", variant="blake2s").hash(b"abc")) == 32
    assert sc.instantiate_component("sha2", bits=256).hash(b"abc") == hashlib.sha256(b"abc").digest()
    assert sc.instantiate_component("sha3", bits=256).hash(b"abc") == hashlib.sha3_256(b"abc").digest()
    assert len(sc.instantiate_component("sm3").hash(b"abc")) == 32
    assert len(sc.instantiate_component("ripemd160").hash(b"abc")) == 20
    assert sc.instantiate_component("legacy-md5-sha1", algorithm="md5").hash(b"abc") == hashlib.md5(b"abc").digest()
    assert len(sc.instantiate_component("poseidon").hash_elements([1, 2, 3])) == 2

    # Lean Rust Keccak-256 (standard Ethereum vector for "") & BLAKE3 (standard empty vector)
    k256 = sc.instantiate_component("keccak256")
    assert k256.backend == "native_rust"
    assert k256.hash(b"").hex() == "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"

    b3 = sc.instantiate_component("blake3")
    assert b3.backend == "native_rust"
    assert b3.hash(b"").hex() == "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262"
    assert len(b3.hash(b"X" * 3000)) == 32

    # Native Rust BLS, FALCON, McEliece & OpenSSL 3.x RSA-PSS
    for name in ("bls", "falcon"):
        eng = sc.instantiate_component(name)
        assert eng.backend == "native_rust"
        pk, sk = eng.generate_keypair()
        sig = eng.sign(sk, b"msg")
        assert eng.verify(pk, b"msg", sig) is True
        assert eng.verify(pk, b"bad", sig) is False

    mc = sc.instantiate_component("mceliece")
    assert mc.backend == "native_rust"
    mpk, _ = mc.generate_keypair()
    mct, mss = mc.encapsulate(mpk)
    assert len(mct) == 64 and len(mss) == 32

    rsa = sc.instantiate_component("rsa", bits=2048)
    assert rsa.backend == "native_cpp23"
    rpub, rpriv = rsa.generate_keypair()
    rsig = rsa.sign(rpriv, b"rsa-pss-msg")
    assert rsa.verify(rpub, b"rsa-pss-msg", rsig) is True
    assert rsa.verify(rpub, b"rsa-pss-bad", rsig) is False


def test_airgapped_verifier_and_concurrent_wal(tmp_path) -> None:
    import concurrent.futures
    import secrets
    from slyther_crypto.airgapped_verifier import AirGappedChallengeVerifier, derive_hardened_chip_key

    # Hardened chip KDF requires secret salt (no raw SHA256(uuid))
    with pytest.raises(ValueError):
        derive_hardened_chip_key("ab15f2ae-6a39-46a2-9dcd-094dcc51dc62", b"short")
    k1 = derive_hardened_chip_key("ab15f2ae-6a39-46a2-9dcd-094dcc51dc62", b"A" * 32)
    k2 = derive_hardened_chip_key("ab15f2ae-6a39-46a2-9dcd-094dcc51dc62", b"B" * 32)
    assert k1["derived_address"].startswith("1")
    assert k1["derived_address"] != k2["derived_address"]

    verifier = sc.instantiate_component("airgapped-verifier", db_path=":memory:")
    keys = AirGappedChallengeVerifier.generate_pqc_keypairs()
    mldsa_pk, mldsa_sk = keys["mldsa87"]
    slh_pk, slh_sk = keys["slhdsa"]

    btc_addr = AirGappedChallengeVerifier._pubkey_to_bitcoin_address(secrets.token_bytes(33))
    assert btc_addr.startswith("1")

    ch = verifier.generate_challenge("ART-CASSIUS-9012")
    parts = ch["challenge_string"].split(":")
    assert parts[0] == "QREZ-CHALLENGE" and len(parts[3]) == 16

    sig = verifier.sign_challenge_pqc(ch["challenge_string"], mldsa87_sk=mldsa_sk, slhdsa_sk=slh_sk)
    assert (
        verifier.verify_and_commit_pqc(
            artifact_id="ART-CASSIUS-9012",
            public_address=btc_addr,
            challenge_msg=ch["challenge_string"],
            pqc_sig=sig,
            mldsa87_pk=mldsa_pk,
            slhdsa_pk=slh_pk,
        )
        is True
    )

    # Tampered signature must fail AND still log verified=0 to WAL
    bad_sig = dict(sig)
    bad_sig["mldsa87_sig"] = bytes([sig["mldsa87_sig"][0] ^ 0xFF]) + sig["mldsa87_sig"][1:]
    assert (
        verifier.verify_and_commit_pqc(
            artifact_id="ART-CASSIUS-9012",
            public_address=btc_addr,
            challenge_msg=ch["challenge_string"],
            pqc_sig=bad_sig,
            mldsa87_pk=mldsa_pk,
            slhdsa_pk=slh_pk,
        )
        is False
    )
    proofs = verifier.fetch_proofs()
    assert [p[2] for p in proofs] == [1, 0]

    # 16-worker concurrent SQLite WAL throughput test
    wal_db = str(tmp_path / "concurrent_wal.db")
    AirGappedChallengeVerifier(db_path=wal_db)

    def worker(wid: int) -> int:
        v = AirGappedChallengeVerifier(db_path=wal_db)
        ok = 0
        for i in range(5):
            c = v.generate_challenge(f"ART-W{wid}-{i}")
            s = v.sign_challenge_pqc(c["challenge_string"], mldsa87_sk=mldsa_sk, slhdsa_sk=slh_sk)
            if v.verify_and_commit_pqc(
                artifact_id=f"ART-W{wid}-{i}",
                public_address=btc_addr,
                challenge_msg=c["challenge_string"],
                pqc_sig=s,
                mldsa87_pk=mldsa_pk,
                slhdsa_pk=slh_pk,
            ):
                ok += 1
        return ok

    with concurrent.futures.ThreadPoolExecutor(max_workers=16) as ex:
        total_ok = sum(ex.map(worker, range(16)))
    assert total_ok == 80


def test_mldsa65_session_oncelock_bridge():
    from slyther_crypto.pqc import MLDSA65Session

    pk = MLDSA65Session.export_pk()
    assert len(pk) == 1952
    msg = b"QLNN-KMUCT-18D-TELEMETRY-ATTESTATION"
    sig = MLDSA65Session.sign(msg)
    assert len(sig) == 3309
    assert MLDSA65Session.verify(pk, msg, sig) is True
    assert MLDSA65Session.verify(pk, msg + b"-tamper", sig) is False


def test_qlnn_18d_and_kggcua_engines(tmp_path):
    from slyther_crypto.qlnn_18d import Kggcua18DStarEngine, Qlnn18x18x12Engine
    from slyther_crypto.registry import instantiate_component

    star = Kggcua18DStarEngine()
    pert = star.inject_18d_fluctuation(phase_noise_rad=0.03, amp_jitter=0.015)
    star_res = star.execute_chained_adonis_cascade(pert)
    assert star_res["gates_chained"] == 18
    assert star_res["all_18_timing_thresholds_passed"] is True
    assert star_res["within_machine_epsilon"] is True
    assert star_res["meets_fidelity_floor"] is True

    tensor = instantiate_component("qlnn-18d")
    assert isinstance(tensor, Qlnn18x18x12Engine)
    t_res = tensor.run_18x18x12_cascade()
    assert t_res["tensor_shape"] == [18, 18, 12]
    assert t_res["total_spatiotemporal_cells"] == 3888
    assert t_res["all_18g_x_12t_deadlines_passed"] is True
    assert t_res["within_machine_epsilon"] is True
    assert t_res["meets_fidelity_floor"] is True


def test_autonomous_healer_safe_remediation(tmp_path):
    from slyther_analyzer.auto_healer import AutonomousHealer

    cpp_file = tmp_path / "shm_test.cpp"
    cpp_file.write_text(
        "#include <linux/futex.h>\n"
        "#include <sys/syscall.h>\n"
        "int main() { return FUTEX_WAIT_PRIVATE == 0 ? 0 : 0; }\n",
        encoding="utf-8",
    )
    healer = AutonomousHealer(target_dir=tmp_path)
    report = healer.enforce_zero_error_state()
    assert report.success is True
    assert str(cpp_file) in report.remediated_files
    assert "FUTEX_WAIT_PRIVATE" not in cpp_file.read_text(encoding="utf-8")


def test_mldsa65_session_multithreaded_oncelock():
    import concurrent.futures
    from slyther_crypto.pqc import MLDSA65Session

    def sign_and_verify(idx: int) -> tuple[bytes, bool]:
        pk = MLDSA65Session.export_pk()
        msg = f"thread-{idx}".encode()
        sig = MLDSA65Session.sign(msg)
        return pk, MLDSA65Session.verify(pk, msg, sig)

    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
        results = list(ex.map(sign_and_verify, range(16)))
    pks = {pk for pk, _ in results}
    assert len(pks) == 1
    assert all(ok for _, ok in results)


def test_autonomous_healer_real_cpp23_compile_gate(tmp_path):
    from slyther_analyzer.auto_healer import AutonomousHealer

    cpp_file = tmp_path / "shm_gate.cpp"
    out_bin = tmp_path / "shm_gate"
    cpp_file.write_text(
        "#include <linux/futex.h>\n"
        "#include <cstdint>\n"
        "int main() { volatile uint32_t op = FUTEX_WAIT_PRIVATE; return op == FUTEX_WAIT ? 0 : 0; }\n",
        encoding="utf-8",
    )
    healer = AutonomousHealer(
        target_dir=tmp_path,
        build_cmd=["g++", "-std=c++23", "-Wall", "-Wextra", "-Werror", str(cpp_file), "-o", str(out_bin)],
    )
    report = healer.enforce_zero_error_state()
    assert report.success is True
    assert report.compile_returncode == 0
    assert out_bin.exists()
    assert str(cpp_file) in report.remediated_files


def test_cli_heal_qlnn_and_components(capsys):
    import json
    from slyther_analyzer.cli import main

    assert main(["components", "--category", "algo_kernel"]) == 0
    comp_out = json.loads(capsys.readouterr().out)
    names = {c["name"] for c in comp_out["components"]}
    assert "qlnn-18d" in names
    assert "kggcua-18d-star" in names

    assert main(["qlnn", "--mode", "both"]) == 0
    qlnn_out = json.loads(capsys.readouterr().out)
    assert qlnn_out["v3_star"]["cascade_execution"]["gates_chained"] == 18
    assert qlnn_out["v4_tensor"]["total_spatiotemporal_cells"] == 3888

    assert main(["heal", "native/slyther_qlnn", "--build-cmd", "make", "-C", "native/slyther_qlnn"]) == 0
    heal_out = json.loads(capsys.readouterr().out)
    assert heal_out["success"] is True
    assert heal_out["compile_returncode"] == 0


def test_live_dev_shm_producer_consumer_soak():
    import os
    import subprocess
    from pathlib import Path

    qlnn_dir = Path(__file__).resolve().parents[1] / "native" / "slyther_qlnn"
    prod = qlnn_dir / "qlma_shm_producer"
    cons = qlnn_dir / "qlma_shm_consumer"
    assert prod.exists() and cons.exists()

    shm_name = f"/qlnn_pytest_{os.getpid()}"
    shm_path = Path("/dev/shm") / shm_name.lstrip("/")
    try:
        p = subprocess.Popen(
            [str(prod), "--frames", "50000", "--shm-name", shm_name],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        c = subprocess.run(
            [str(cons), "--max-frames", "50000", "--shm-name", shm_name],
            capture_output=True,
            text=True,
            timeout=15,
        )
        p_out, p_err = p.communicate(timeout=15)
        assert c.returncode == 0, c.stderr
        assert p.returncode == 0, p_err
        assert "Drained 50000 frames" in c.stdout
        assert "seq_errors=0" in c.stdout
        assert "Streamed 50000 18D frames" in p_out
    finally:
        if shm_path.exists():
            shm_path.unlink()


def test_immutable_wal_vault_merkle_and_tamper(tmp_path):
    import sqlite3
    from slyther_crypto.pqc import MLDSA87, SLHDSA
    from slyther_crypto.seven_word_vault import ImmutableWALVault

    db_file = str(tmp_path / "audit_wal.db")
    wal = ImmutableWALVault(db_path=db_file)
    try:
        wal.commit_event("INIT", {"step": 1})
        wal.commit_event("DEPOSIT", {"amount": 42})
        wal.commit_event("LOCK", {"state": "sealed"})
        assert wal.verify_integrity() is True

        _, mldsa_sk = MLDSA87.keypair()
        _, slh_sk = SLHDSA.keypair()
        sig_head = wal.sign_chain_head(mldsa_sk, slh_sk)
        assert sig_head["root_hash"] == wal.get_root_hash()
        assert len(sig_head["commitment64"]) == 128

        # Tamper with row 2 directly via raw SQLite
        tamper_conn = sqlite3.connect(db_file)
        with tamper_conn:
            tamper_conn.execute("UPDATE ledger SET payload = '{\"amount\":9999}' WHERE id = 2;")
        tamper_conn.close()

        assert wal.verify_integrity() is False
    finally:
        wal.close()


def test_reid_method_pqc_vault_mic_drop_challenge():
    import pytest
    from slyther_crypto.seven_word_vault import ReidMethodVault, run_reid_method_challenge

    with pytest.raises(ValueError, match="exactly 7 words"):
        ReidMethodVault.create("only six words here right now")

    res = run_reid_method_challenge()
    assert res["method"].startswith("Reid Method")
    assert res["shamir_used"] is False
    assert res["lockout_enabled"] is False
    assert res["gate_guardians_count"] == 18
    assert res["guardian_custody"] == "backend_only"
    assert res["onchain_ledger_viewable"] is True
    assert len(res["public_four_words_revealed"].split()) == 4
    assert res["all_attacks_blocked"] is True
    assert res["recovery_verified"] is True

    ledger = res["public_onchain_ledger_audit"]
    assert ledger["tx_count"] == 2
    assert ledger["all_public_pqc_sigs_verified"] is True
    assert ledger["private_secrets_exposed_onchain"] == 0

    scenarios = res["scenarios"]
    assert scenarios["attack_1_physical_mugging"]["status"] == "BLOCKED"
    tarpit = scenarios["attack_2a_4_of_7_words_6stage_zero_lockout_tarpit"]
    assert tarpit["status"] == "BLOCKED"
    assert tarpit["stages_count"] == 6
    assert tarpit["unknown_words_remaining"] == 3
    assert tarpit["vault_locked_out"] is False
    assert tarpit["tarpit_rounds_executed"] == 31
    assert tarpit["tarpit_total_ns"] > 0
    assert tarpit["ns_per_op"] > 0
    assert scenarios["attack_2b_17_of_18_gates_zero_bit_leakage"]["status"] == "BLOCKED"
    assert scenarios["attack_2b_17_of_18_gates_zero_bit_leakage"]["bits_leaked_information_theoretic"] == 0
    assert scenarios["attack_3_public_ledger_scrape_without_7_words"]["status"] == "BLOCKED"
    assert scenarios["recovery_phone_lost_in_ocean"]["status"] == "RECOVERED_AND_VERIFIED"
    assert scenarios["recovery_phone_lost_in_ocean"]["gates_traversed"] == 18
    assert scenarios["recovery_phone_lost_in_ocean"]["dual_pqc_verified"] is True


def test_six_stage_harmonic_fractal_stress_and_ledger_binding():
    from slyther_crypto.seven_word_vault import SixStageHarmonicFractalTarpit

    tarpit = SixStageHarmonicFractalTarpit()
    r1 = tarpit.execute_sequential_work(rounds=10, ledger_root_hex="a" * 64)
    r2 = tarpit.execute_sequential_work(rounds=10, ledger_root_hex="b" + "a" * 63)
    assert r1["stages_count"] == 6
    assert r1["total_sequential_ops"] == 17000
    assert r1["max_norm_err"] <= 1e-12
    assert r1["fractal_fingerprint_sha256"] != r2["fractal_fingerprint_sha256"]


def test_qlnn_fsharp_ccw_v41_and_cli_reid_demo(capsys):
    import json
    from slyther_analyzer.cli import main
    from slyther_crypto.qlnn_18d import QlnnFSharpCcwAdonisEngine
    from slyther_crypto.registry import get_component

    assert get_component("reid-method-vault").name == "reid-method-vault"
    assert get_component("qlnn-fsharp-ccw").name == "qlnn-fsharp-ccw"

    engine = QlnnFSharpCcwAdonisEngine()
    res = engine.execute_cascade()
    assert res["tensor_shape"] == [18, 18, 12]
    assert res["max_unitarity_error"] <= 1e-15
    assert res["max_composition_error"] <= 1e-14
    assert res["stabilized_fidelity"] >= 1.0 - 1e-8
    assert res["all_timings_passed"] is True

    assert main(["qlnn", "--mode", "v4.1"]) == 0
    qlnn_out = json.loads(capsys.readouterr().out)
    assert qlnn_out["v4_1_fsharp_ccw"]["stabilized_fidelity"] >= 1.0 - 1e-8
    assert qlnn_out["v4_1_fsharp_ccw"]["within_machine_epsilon"] is True

    assert main(["reid-demo"]) == 0
    demo_out = json.loads(capsys.readouterr().out)
    assert demo_out["method"].startswith("Reid Method")
    assert demo_out["all_attacks_blocked"] is True
    assert demo_out["recovery_verified"] is True






