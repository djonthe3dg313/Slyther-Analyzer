use sha3::{Digest, Sha3_512};
use std::ptr;
use std::slice;

pub const DOMAIN_CTX: &[u8] = b"QFFRF_V2_SLHDSA_SHA3_512";

#[no_mangle]
pub unsafe extern "C" fn qffrf_sha3_512_hash(
    msg: *const u8,
    msg_len: usize,
    out_digest64: *mut u8,
) -> i32 {
    if msg.is_null() || out_digest64.is_null() { return -1; }
    let data = slice::from_raw_parts(msg, msg_len);
    let mut hasher = Sha3_512::new();
    hasher.update(DOMAIN_CTX);
    hasher.update(data);
    let digest = hasher.finalize();
    ptr::copy_nonoverlapping(digest.as_ptr(), out_digest64, 64);
    64
}
