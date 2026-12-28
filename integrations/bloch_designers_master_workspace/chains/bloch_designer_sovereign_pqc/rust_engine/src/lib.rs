//! Designated Bloch Designer Engine v2 for Sovereign PQC Master (QFFRF / SQ-NET) (SOVPQC)
//! Native: ML-DSA-87 (FIPS 204) + SLH-DSA-SHAKE-256f (FIPS 205) | SHA-512 + SHA3-512 + SHAKE256-512
//! PQC:    Dual-Family ML-DSA-87 + SLH-DSA-SHAKE-256f | SHA-512 + SHA3-512 + SHAKE256-512
//! Lotus:  Adonis Cascading Harmonic F# | 18D x 20T x 31G x 2^8Q
//!         Dual-Plane Split-Time 16-Petal Same-Direction Anti-Spin (SE 315 deg -> SE 315 deg)

use core::f64::consts::PI;
use fips204::ml_dsa_87::{self, PK_LEN, SIG_LEN};
use fips204::traits::{SerDes as Pqc204SerDes, Signer as Pqc204Signer, Verifier as Pqc204Verifier};
use fips205::slh_dsa_shake_256f::{self as slh256f, PK_LEN as SLH_PK_LEN, SIG_LEN as SLH_SIG_LEN};
use fips205::traits::{SerDes as Pqc205SerDes, Signer as Pqc205Signer, Verifier as Pqc205Verifier};
use hmac::{Hmac, Mac};
use ed25519_dalek::{SigningKey as NativeSk, VerifyingKey as NativeVk, Signature as NativeSig, Signer as ClassicalSigner, Verifier as ClassicalVerifier};
use rand_core::OsRng;
use sha2::{Digest, Sha256, Sha512};
use sha3::{Keccak256, Sha3_512, Shake256};
use sha3::digest::{ExtendableOutput, XofReader};
use std::ptr;
use std::slice;
use std::sync::OnceLock;

type HmacSha512 = Hmac<Sha512>;

pub const CHAIN_TICKER: &str = "SOVPQC";
pub const CHAIN_ID: u32 = 0x51464652;
pub const REID_MAGIC_TAG: u32 = 0x5245_4944;
pub const QPUF_ASCII_TAG: u32 = 0x5150_5546;
pub const INTERLOCK_OK: u32 = 0x0000_0001;
pub const INTERLOCK_QUARANTINE: u32 = 0x0000_0002;

pub const DIMS_18D: usize = 18;
pub const TICKS_20T: usize = 20;
pub const GATES_31G: usize = 31;
pub const HALF_GATES: usize = 15;
pub const QUBIT_STATES_256Q: usize = 256;
pub const LOTUS_PETALS: usize = 16;
pub const SE_ANCHOR_DEG: f64 = 315.0;
pub const CHAIN_PHASE_OFFSET_DEG: f64 = 112.5;
pub const F_SHARP_4_HZ: f64 = 369.994_422_711_634_4;
pub const PHI: f64 = 1.618_033_988_749_895;
pub const DOMAIN_SEP: &[u8] = b"BLOCH_DESIGNER_SOVPQC_18D_20T_31G_256Q_16PETAL_SE315_V2";
pub const ADONIS_SEMITONES: [i32; 6] = [0, 5, 10, 15, 17, 19];

#[repr(C, align(64))]
#[derive(Clone, Copy, Debug)]
pub struct BlochLotusPoint {
    pub tick: u32,
    pub petal: u32,
    pub plane: u32,
    pub _pad: u32,
    pub azimuth_deg: f64,
    pub antispin_phase_rad: f64,
    pub harmonic_hz: f64,
    pub x: f64,
    pub y: f64,
    pub z: f64,
}

#[repr(C, align(64))]
#[derive(Clone, Copy, Debug)]
pub struct GateScheduleEntry {
    pub gate_index: u8,
    pub direction: u8,
    pub petal_idx: u8,
    pub dim_idx: u8,
    pub round_mask: u8,
    pub braid_op: u8,
    pub _pad: [u8; 2],
    pub harmonic_hz: f64,
}

struct PqcSession {
    native_pk: [u8; 32],
    native_sk: NativeSk,
    pk_bytes: [u8; PK_LEN],
    sk: ml_dsa_87::PrivateKey,
    slh_pk_bytes: [u8; SLH_PK_LEN],
    slh_sk: slh256f::PrivateKey,
}

static PQC_SESSION: OnceLock<PqcSession> = OnceLock::new();

fn pqc_session() -> &'static PqcSession {
    PQC_SESSION.get_or_init(|| {
        let native_sk = NativeSk::generate(&mut OsRng);
        let native_pk: [u8; 32] = native_sk.verifying_key().to_bytes();
        let (pk, sk) = ml_dsa_87::try_keygen_with_rng(&mut OsRng).expect("ML-DSA keygen failed");
        let (slh_pk, slh_sk) = slh256f::try_keygen_with_rng(&mut OsRng).expect("SLH-DSA keygen failed");
        PqcSession {
            native_pk,
            native_sk,
            pk_bytes: pk.into_bytes(),
            sk,
            slh_pk_bytes: slh_pk.into_bytes(),
            slh_sk,
        }
    })
}

#[inline]
pub fn within_split_timing_window(delta_ns: i64, half_win_ns: i64) -> bool {
    half_win_ns >= 0 && delta_ns.unsigned_abs() <= (half_win_ns as u64)
}

#[inline]
pub fn compute_dual_locked_tag(hw_entropy0: u32) -> u32 {
    REID_MAGIC_TAG ^ QPUF_ASCII_TAG ^ hw_entropy0 ^ CHAIN_ID
}

pub fn evaluate_bloch_lotus_point(tick: usize, petal: usize) -> BlochLotusPoint {
    let t_norm = (tick % (TICKS_20T + 1)) as f64 / (TICKS_20T as f64);
    let azimuth_deg = (SE_ANCHOR_DEG + 360.0 * t_norm) % 360.0;
    let theta_rad = (azimuth_deg + CHAIN_PHASE_OFFSET_DEG) * PI / 180.0;
    let plane = if petal < 8 { 0u32 } else { 1u32 };
    let plane_offset = if plane == 0 { 0.0 } else { PI / 16.0 };
    let petal_angle = 2.0 * PI * ((petal % LOTUS_PETALS) as f64) / (LOTUS_PETALS as f64);
    let antispin_phase_rad = theta_rad - ((LOTUS_PETALS as f64 - 1.0) * theta_rad) + petal_angle + plane_offset;
    let polar_rad = (PI * 0.5) + (PI / 3.0) * (8.0 * theta_rad + petal_angle).sin();
    let x = polar_rad.sin() * antispin_phase_rad.cos();
    let y = polar_rad.sin() * antispin_phase_rad.sin();
    let z = polar_rad.cos();
    let semitone = ADONIS_SEMITONES[(tick + petal) % ADONIS_SEMITONES.len()] as f64;
    let harmonic_hz = F_SHARP_4_HZ * 2.0f64.powf(semitone / 12.0) * (1.0 + (plane as f64) * (PHI - 1.0) * 0.01);
    BlochLotusPoint {
        tick: tick as u32, petal: (petal % LOTUS_PETALS) as u32, plane, _pad: 0,
        azimuth_deg, antispin_phase_rad, harmonic_hz, x, y, z,
    }
}

pub fn build_31g_schedule() -> [GateScheduleEntry; GATES_31G] {
    let mut sched = [GateScheduleEntry {
        gate_index: 0, direction: 0, petal_idx: 0, dim_idx: 0,
        round_mask: 0, braid_op: 0, _pad: [0; 2], harmonic_hz: F_SHARP_4_HZ,
    }; GATES_31G];
    for g in 0..GATES_31G {
        let (dir, sym) = if g < HALF_GATES { (0u8, g) } else if g == HALF_GATES { (1u8, HALF_GATES) } else { (2u8, (GATES_31G - 1) - g) };
        let tick = (g * TICKS_20T) / (GATES_31G - 1);
        let petal = g % LOTUS_PETALS;
        let dim = g % DIMS_18D;
        let pt = evaluate_bloch_lotus_point(tick, petal);
        let q_mix = ((pt.harmonic_hz * 1000.0) as u64)
            ^ ((pt.x.to_bits().rotate_left(7)) ^ (pt.y.to_bits().rotate_right(5)) ^ pt.z.to_bits());
        let round_mask = ((q_mix ^ (q_mix >> 8) ^ (CHAIN_ID as u64)) & 0xFF) as u8;
        sched[g] = GateScheduleEntry {
            gate_index: g as u8, direction: dir, petal_idx: petal as u8, dim_idx: dim as u8,
            round_mask, braid_op: ((sym + petal) % 4) as u8, _pad: [0; 2], harmonic_hz: pt.harmonic_hz,
        };
    }
    sched
}


pub fn native_chain_hash(data: &[u8]) -> [u8; 32] {
    let full = Sha3_512::digest(data);
    let mut out = [0u8; 32];
    out.copy_from_slice(&full[..32]);
    out
}


pub fn sovereign_512_hash(msg: &[u8]) -> [u8; 64] {
    let native32 = native_chain_hash(msg);
    let mut hasher = Sha512::new();
    hasher.update(DOMAIN_SEP);
    hasher.update(&CHAIN_ID.to_be_bytes());
    hasher.update(&native32);
    hasher.update(msg);
    let mut out = [0u8; 64];
    out.copy_from_slice(&hasher.finalize());
    out
}

fn derive_256q_state_stream(key64: &[u8; 64], nonce: u64, hw_entropy0: u32, block_idx: u64) -> [u8; QUBIT_STATES_256Q] {
    let mut xof = Shake256::default();
    sha3::digest::Update::update(&mut xof, DOMAIN_SEP);
    sha3::digest::Update::update(&mut xof, &CHAIN_ID.to_be_bytes());
    sha3::digest::Update::update(&mut xof, &compute_dual_locked_tag(hw_entropy0).to_be_bytes());
    sha3::digest::Update::update(&mut xof, &nonce.to_be_bytes());
    sha3::digest::Update::update(&mut xof, &block_idx.to_be_bytes());
    sha3::digest::Update::update(&mut xof, key64);
    let mut reader = xof.finalize_xof();
    let mut state256 = [0u8; QUBIT_STATES_256Q];
    reader.read(&mut state256);
    state256
}

fn apply_31g_lotus_transform(data: &mut [u8], key64: &[u8; 64], nonce: u64, hw_entropy0: u32, decrypt: bool) {
    let sched = build_31g_schedule();
    for (chunk_idx, chunk) in data.chunks_mut(QUBIT_STATES_256Q).enumerate() {
        let state256 = derive_256q_state_stream(key64, nonce, hw_entropy0, chunk_idx as u64);
        if !decrypt {
            for gate in sched.iter() {
                let g = gate.gate_index as usize;
                for (i, b) in chunk.iter_mut().enumerate() {
                    let k = state256[(i + g * 13) & 0xFF] ^ gate.round_mask;
                    let rot = ((gate.petal_idx + (i as u8)) % 7) as u32 + 1;
                    *b = (*b ^ k).wrapping_add(gate.dim_idx).rotate_left(rot);
                }
            }
        } else {
            for gate in sched.iter().rev() {
                let g = gate.gate_index as usize;
                for (i, b) in chunk.iter_mut().enumerate() {
                    let k = state256[(i + g * 13) & 0xFF] ^ gate.round_mask;
                    let rot = ((gate.petal_idx + (i as u8)) % 7) as u32 + 1;
                    *b = b.rotate_right(rot).wrapping_sub(gate.dim_idx) ^ k;
                }
            }
        }
    }
}

fn compute_hmac_tag(key64: &[u8; 64], nonce: u64, hw_entropy0: u32, ciphertext: &[u8]) -> [u8; 64] {
    let mut mac = <HmacSha512 as Mac>::new_from_slice(key64).expect("HMAC key valid");
    mac.update(DOMAIN_SEP);
    mac.update(&CHAIN_ID.to_be_bytes());
    mac.update(&compute_dual_locked_tag(hw_entropy0).to_be_bytes());
    mac.update(&nonce.to_be_bytes());
    mac.update(ciphertext);
    let mut out = [0u8; 64];
    out.copy_from_slice(&mac.finalize().into_bytes());
    out
}

fn ct_eq_64(a: &[u8; 64], b: &[u8; 64]) -> bool {
    let mut diff = 0u8;
    for i in 0..64 { diff |= a[i] ^ b[i]; }
    diff == 0
}

pub fn encrypt_lotus_authenticated(
    key64: &[u8; 64], nonce: u64, hw_entropy0: u32, time_delta_ns: i64, half_win_ns: i64, plaintext: &[u8]
) -> Option<(Vec<u8>, [u8; 64])> {
    if nonce == 0 || !within_split_timing_window(time_delta_ns, half_win_ns) { return None; }
    let mut ct = plaintext.to_vec();
    apply_31g_lotus_transform(&mut ct, key64, nonce, hw_entropy0, false);
    let tag = compute_hmac_tag(key64, nonce, hw_entropy0, &ct);
    Some((ct, tag))
}

pub fn decrypt_lotus_authenticated(
    key64: &[u8; 64], nonce: u64, hw_entropy0: u32, time_delta_ns: i64, half_win_ns: i64, ciphertext: &[u8], tag64: &[u8; 64]
) -> Option<Vec<u8>> {
    if nonce == 0 || !within_split_timing_window(time_delta_ns, half_win_ns) { return None; }
    let expected = compute_hmac_tag(key64, nonce, hw_entropy0, ciphertext);
    if !ct_eq_64(&expected, tag64) { return None; }
    let mut pt = ciphertext.to_vec();
    apply_31g_lotus_transform(&mut pt, key64, nonce, hw_entropy0, true);
    Some(pt)
}


#[no_mangle]
pub unsafe extern "C" fn bloch_sovereign_pqc_export_native_pk(out_pk: *mut u8, out_cap: usize) -> i32 {
    if out_pk.is_null() { return -1; }
    if out_cap < 32 { return -2; }
    ptr::copy_nonoverlapping(pqc_session().native_pk.as_ptr(), out_pk, 32);
    32
}

#[no_mangle]
pub unsafe extern "C" fn bloch_sovereign_pqc_native_sign(
    digest64: *const u8, digest_len: usize, out_sig: *mut u8, out_cap: usize
) -> i32 {
    if digest64.is_null() || out_sig.is_null() { return -1; }
    if digest_len != 64 || out_cap < 64 { return -2; }
    let d = slice::from_raw_parts(digest64, 64);
    let sig: NativeSig = pqc_session().native_sk.sign(d);
    let bytes = sig.to_bytes();
    ptr::copy_nonoverlapping(bytes.as_ptr(), out_sig, 64);
    64
}

#[no_mangle]
pub unsafe extern "C" fn bloch_sovereign_pqc_native_verify(
    pk: *const u8, pk_len: usize, digest64: *const u8, digest_len: usize, sig: *const u8, sig_len: usize
) -> i32 {
    if pk.is_null() || digest64.is_null() || sig.is_null() { return -1; }
    if pk_len != 32 || digest_len != 64 || sig_len != 64 { return -2; }
    let pk_arr: [u8; 32] = slice::from_raw_parts(pk, 32).try_into().unwrap();
    let sig_arr: [u8; 64] = slice::from_raw_parts(sig, 64).try_into().unwrap();
    let d = slice::from_raw_parts(digest64, 64);
    let Ok(vk) = NativeVk::from_bytes(&pk_arr) else { return -3; };
    let s = NativeSig::from_bytes(&sig_arr);
    if vk.verify(d, &s).is_ok() { 0 } else { -3 }
}


#[no_mangle]
pub unsafe extern "C" fn bloch_sovereign_pqc_export_pqc_pk(out_pk: *mut u8, out_cap: usize) -> i32 {
    if out_pk.is_null() { return -1; }
    if out_cap < PK_LEN { return -2; }
    ptr::copy_nonoverlapping(pqc_session().pk_bytes.as_ptr(), out_pk, PK_LEN);
    PK_LEN as i32
}

#[no_mangle]
pub unsafe extern "C" fn bloch_sovereign_pqc_sign_digest(digest64: *const u8, digest_len: usize, out_sig: *mut u8, out_cap: usize) -> i32 {
    if digest64.is_null() || out_sig.is_null() { return -1; }
    if digest_len != 64 || out_cap < SIG_LEN { return -2; }
    let d = slice::from_raw_parts(digest64, 64);
    match pqc_session().sk.try_sign(d, DOMAIN_SEP) {
        Ok(sig) => { ptr::copy_nonoverlapping(sig.as_ptr(), out_sig, SIG_LEN); SIG_LEN as i32 }
        Err(_) => -4,
    }
}

#[no_mangle]
pub unsafe extern "C" fn bloch_sovereign_pqc_verify_digest(
    pk: *const u8, pk_len: usize, digest64: *const u8, digest_len: usize, sig: *const u8, sig_len: usize
) -> i32 {
    if pk.is_null() || digest64.is_null() || sig.is_null() { return -1; }
    if pk_len != PK_LEN || digest_len != 64 || sig_len != SIG_LEN { return -2; }
    let pk_arr: [u8; PK_LEN] = slice::from_raw_parts(pk, PK_LEN).try_into().unwrap();
    let sig_arr: [u8; SIG_LEN] = slice::from_raw_parts(sig, SIG_LEN).try_into().unwrap();
    let d = slice::from_raw_parts(digest64, 64);
    let Ok(pub_key) = ml_dsa_87::PublicKey::try_from_bytes(pk_arr) else { return -3; };
    if pub_key.verify(d, &sig_arr, DOMAIN_SEP) { 0 } else { -3 }
}

#[no_mangle]
pub unsafe extern "C" fn bloch_sovereign_pqc_export_slhdsa_pk(out_pk: *mut u8, out_cap: usize) -> i32 {
    if out_pk.is_null() { return -1; }
    if out_cap < SLH_PK_LEN { return -2; }
    ptr::copy_nonoverlapping(pqc_session().slh_pk_bytes.as_ptr(), out_pk, SLH_PK_LEN);
    SLH_PK_LEN as i32
}

#[no_mangle]
pub unsafe extern "C" fn bloch_sovereign_pqc_slhdsa_sign(digest64: *const u8, digest_len: usize, out_sig: *mut u8, out_cap: usize) -> i32 {
    if digest64.is_null() || out_sig.is_null() { return -1; }
    if digest_len != 64 || out_cap < SLH_SIG_LEN { return -2; }
    let d = slice::from_raw_parts(digest64, 64);
    match pqc_session().slh_sk.try_sign(d, DOMAIN_SEP, false) {
        Ok(sig) => { ptr::copy_nonoverlapping(sig.as_ptr(), out_sig, SLH_SIG_LEN); SLH_SIG_LEN as i32 }
        Err(_) => -4,
    }
}

#[no_mangle]
pub unsafe extern "C" fn bloch_sovereign_pqc_slhdsa_verify(
    pk: *const u8, pk_len: usize, digest64: *const u8, digest_len: usize, sig: *const u8, sig_len: usize
) -> i32 {
    if pk.is_null() || digest64.is_null() || sig.is_null() { return -1; }
    if pk_len != SLH_PK_LEN || digest_len != 64 || sig_len != SLH_SIG_LEN { return -2; }
    let pk_arr: [u8; SLH_PK_LEN] = slice::from_raw_parts(pk, SLH_PK_LEN).try_into().unwrap();
    let sig_arr: [u8; SLH_SIG_LEN] = slice::from_raw_parts(sig, SLH_SIG_LEN).try_into().unwrap();
    let d = slice::from_raw_parts(digest64, 64);
    let Ok(pub_key) = slh256f::PublicKey::try_from_bytes(&pk_arr) else { return -3; };
    if pub_key.verify(d, &sig_arr, DOMAIN_SEP) { 0 } else { -3 }
}

#[no_mangle]
pub unsafe extern "C" fn bloch_sovereign_pqc_hash_chain(msg: *const u8, msg_len: usize, out_digest64: *mut u8) -> i32 {
    if msg.is_null() || out_digest64.is_null() { return -1; }
    let digest = sovereign_512_hash(slice::from_raw_parts(msg, msg_len));
    ptr::copy_nonoverlapping(digest.as_ptr(), out_digest64, 64);
    64
}

#[no_mangle]
pub unsafe extern "C" fn bloch_sovereign_pqc_encrypt_lotus(
    key64: *const u8, nonce: u64, hw_entropy0: u32, time_delta_ns: i64, half_win_ns: i64,
    plaintext: *const u8, len: usize, out_ciphertext: *mut u8, out_tag64: *mut u8
) -> i32 {
    if key64.is_null() || plaintext.is_null() || out_ciphertext.is_null() || out_tag64.is_null() { return -1; }
    let mut k = [0u8; 64];
    k.copy_from_slice(slice::from_raw_parts(key64, 64));
    let Some((ct, tag)) = encrypt_lotus_authenticated(&k, nonce, hw_entropy0, time_delta_ns, half_win_ns, slice::from_raw_parts(plaintext, len)) else { return -2; };
    ptr::copy_nonoverlapping(ct.as_ptr(), out_ciphertext, len);
    ptr::copy_nonoverlapping(tag.as_ptr(), out_tag64, 64);
    0
}

#[no_mangle]
pub unsafe extern "C" fn bloch_sovereign_pqc_decrypt_lotus(
    key64: *const u8, nonce: u64, hw_entropy0: u32, time_delta_ns: i64, half_win_ns: i64,
    ciphertext: *const u8, len: usize, tag64: *const u8, out_plaintext: *mut u8
) -> i32 {
    if key64.is_null() || ciphertext.is_null() || tag64.is_null() || out_plaintext.is_null() { return -1; }
    let mut k = [0u8; 64];
    k.copy_from_slice(slice::from_raw_parts(key64, 64));
    let mut tag = [0u8; 64];
    tag.copy_from_slice(slice::from_raw_parts(tag64, 64));
    let Some(pt) = decrypt_lotus_authenticated(&k, nonce, hw_entropy0, time_delta_ns, half_win_ns, slice::from_raw_parts(ciphertext, len), &tag) else { return -3; };
    ptr::copy_nonoverlapping(pt.as_ptr(), out_plaintext, len);
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stress_test_bloch_se_to_se_and_1000_frames() {
        let key = [0x5Au8; 64];
        for n in 1u64..=1000 {
            let msg = format!("SOVPQC-STRESS-FRAME-{}", n);
            let (ct, tag) = encrypt_lotus_authenticated(&key, n, 0x1709_0369, (n as i64) % 400, 500, msg.as_bytes()).unwrap();
            let pt = decrypt_lotus_authenticated(&key, n, 0x1709_0369, (n as i64) % 400, 500, &ct, &tag).unwrap();
            assert_eq!(pt, msg.as_bytes());
        }
        let d = sovereign_512_hash(b"SOVPQC-HYBRID-SIG-CHECK");
        let mut pk = vec![0u8; PK_LEN];
        let mut sig = vec![0u8; SIG_LEN];
        unsafe {
            assert_eq!(bloch_sovereign_pqc_export_pqc_pk(pk.as_mut_ptr(), pk.len()), PK_LEN as i32);
            assert_eq!(bloch_sovereign_pqc_sign_digest(d.as_ptr(), 64, sig.as_mut_ptr(), sig.len()), SIG_LEN as i32);
            assert_eq!(bloch_sovereign_pqc_verify_digest(pk.as_ptr(), pk.len(), d.as_ptr(), 64, sig.as_ptr(), sig.len()), 0);
        }
    }
}
