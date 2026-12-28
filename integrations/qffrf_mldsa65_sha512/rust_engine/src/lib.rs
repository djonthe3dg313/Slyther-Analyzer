use fips204::ml_dsa_65::{self, PK_LEN, SIG_LEN};
use fips204::traits::{SerDes, Signer, Verifier};
use rand_core::OsRng;
use sha2::{Digest, Sha512};
use std::ptr;
use std::slice;
use std::sync::OnceLock;

pub const REID_MAGIC_TAG: u32 = 0x5245_4944;
pub const QPUF_ASCII_TAG: u32 = 0x5150_5546;
pub const DOMAIN_CTX: &[u8] = b"QFFRF_V2_MLDSA65_SHA512";

struct SessionState {
    pk_bytes: [u8; PK_LEN],
    sk: ml_dsa_65::PrivateKey,
}

static SESSION: OnceLock<SessionState> = OnceLock::new();

fn session() -> &'static SessionState {
    SESSION.get_or_init(|| {
        let (pk, sk) = ml_dsa_65::try_keygen_with_rng(&mut OsRng)
            .expect("ML-DSA-65 keygen failed");
        SessionState {
            pk_bytes: pk.into_bytes(),
            sk,
        }
    })
}

pub fn unmask_header(masked_tag: u32, hw_entropy_0: u32) -> bool {
    (masked_tag ^ QPUF_ASCII_TAG ^ hw_entropy_0) == REID_MAGIC_TAG
}

#[no_mangle]
pub unsafe extern "C" fn qffrf_mldsa65_export_pk(out_pk: *mut u8, out_cap: usize) -> i32 {
    if out_pk.is_null() { return -1; }
    if out_cap < PK_LEN { return -2; }
    ptr::copy_nonoverlapping(session().pk_bytes.as_ptr(), out_pk, PK_LEN);
    PK_LEN as i32
}

#[no_mangle]
pub unsafe extern "C" fn qffrf_mldsa65_sha512_hash(
    msg: *const u8,
    msg_len: usize,
    out_digest64: *mut u8,
) -> i32 {
    if msg.is_null() || out_digest64.is_null() { return -1; }
    let data = slice::from_raw_parts(msg, msg_len);
    let mut hasher = Sha512::new();
    hasher.update(DOMAIN_CTX);
    hasher.update(data);
    let digest = hasher.finalize();
    ptr::copy_nonoverlapping(digest.as_ptr(), out_digest64, 64);
    64
}

#[no_mangle]
pub unsafe extern "C" fn qffrf_mldsa65_sign_digest(
    digest64: *const u8,
    digest_len: usize,
    out_sig: *mut u8,
    out_cap: usize,
) -> i32 {
    if digest64.is_null() || out_sig.is_null() { return -1; }
    if digest_len != 64 || out_cap < SIG_LEN { return -2; }
    let digest = slice::from_raw_parts(digest64, 64);
    match session().sk.try_sign(digest, DOMAIN_CTX) {
        Ok(sig) => {
            ptr::copy_nonoverlapping(sig.as_ptr(), out_sig, SIG_LEN);
            SIG_LEN as i32
        }
        Err(_) => -4,
    }
}

#[no_mangle]
pub unsafe extern "C" fn qffrf_mldsa65_verify_digest(
    pk: *const u8,
    pk_len: usize,
    digest64: *const u8,
    digest_len: usize,
    sig: *const u8,
    sig_len: usize,
) -> i32 {
    if pk.is_null() || digest64.is_null() || sig.is_null() { return -1; }
    if pk_len != PK_LEN || digest_len != 64 || sig_len != SIG_LEN { return -2; }
    let pk_arr: [u8; PK_LEN] = slice::from_raw_parts(pk, PK_LEN).try_into().unwrap();
    let sig_arr: [u8; SIG_LEN] = slice::from_raw_parts(sig, SIG_LEN).try_into().unwrap();
    let digest = slice::from_raw_parts(digest64, 64);
    let Ok(pub_key) = ml_dsa_65::PublicKey::try_from_bytes(pk_arr) else { return -3; };
    if pub_key.verify(digest, &sig_arr, DOMAIN_CTX) { 0 } else { -3 }
}
