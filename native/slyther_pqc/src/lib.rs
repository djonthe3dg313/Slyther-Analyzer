use fips203::ml_kem_1024::{self, CT_LEN as KEM_CT_LEN, DK_LEN as KEM_DK_LEN, EK_LEN as KEM_EK_LEN};
use fips203::traits::{Decaps as KemDecaps, Encaps as KemEncaps, KeyGen as KemKeyGen, SerDes as KemSerDes};
use fips204::ml_dsa_65::{self, PK_LEN as MLDSA65_PK_LEN, SIG_LEN as MLDSA65_SIG_LEN};
use fips204::ml_dsa_87::{self, PK_LEN as MLDSA_PK_LEN, SIG_LEN as MLDSA_SIG_LEN, SK_LEN as MLDSA_SK_LEN};
use fips204::traits::{SerDes as Pqc204SerDes, Signer as Pqc204Signer, Verifier as Pqc204Verifier};
use fips205::slh_dsa_shake_256f::{
    self as slh256f, PK_LEN as SLH_PK_LEN, SIG_LEN as SLH_SIG_LEN, SK_LEN as SLH_SK_LEN,
};
use fips205::traits::{SerDes as Pqc205SerDes, Signer as Pqc205Signer, Verifier as Pqc205Verifier};
use rand_core::OsRng;
use std::slice;
use std::sync::OnceLock;

#[no_mangle]
pub extern "C" fn spqc_mldsa87_pk_len() -> usize {
    MLDSA_PK_LEN
}

#[no_mangle]
pub extern "C" fn spqc_mldsa87_sk_len() -> usize {
    MLDSA_SK_LEN
}

#[no_mangle]
pub extern "C" fn spqc_mldsa87_sig_len() -> usize {
    MLDSA_SIG_LEN
}

#[no_mangle]
pub extern "C" fn spqc_mldsa87_keygen(pk_out: *mut u8, sk_out: *mut u8) -> i32 {
    if pk_out.is_null() || sk_out.is_null() {
        return -1;
    }
    let Ok((pk, sk)) = ml_dsa_87::try_keygen_with_rng(&mut OsRng) else {
        return -1;
    };
    let pk_bytes = pk.into_bytes();
    let sk_bytes = sk.into_bytes();
    unsafe {
        std::ptr::copy_nonoverlapping(pk_bytes.as_ptr(), pk_out, MLDSA_PK_LEN);
        std::ptr::copy_nonoverlapping(sk_bytes.as_ptr(), sk_out, MLDSA_SK_LEN);
    }
    0
}

#[no_mangle]
pub extern "C" fn spqc_mldsa87_sign(
    sk_ptr: *const u8,
    msg_ptr: *const u8,
    msg_len: usize,
    sig_out: *mut u8,
) -> i32 {
    if sk_ptr.is_null() || sig_out.is_null() || (msg_len > 0 && msg_ptr.is_null()) {
        return -1;
    }
    let sk_slice = unsafe { slice::from_raw_parts(sk_ptr, MLDSA_SK_LEN) };
    let Ok(sk_arr): Result<[u8; MLDSA_SK_LEN], _> = sk_slice.try_into() else {
        return -1;
    };
    let Ok(sk) = ml_dsa_87::PrivateKey::try_from_bytes(sk_arr) else {
        return -1;
    };
    let msg = if msg_len == 0 {
        &[]
    } else {
        unsafe { slice::from_raw_parts(msg_ptr, msg_len) }
    };
    let Ok(sig) = sk.try_sign_with_rng(&mut OsRng, msg, b"") else {
        return -1;
    };
    unsafe {
        std::ptr::copy_nonoverlapping(sig.as_ptr(), sig_out, MLDSA_SIG_LEN);
    }
    0
}

#[no_mangle]
pub extern "C" fn spqc_mldsa87_verify(
    pk_ptr: *const u8,
    msg_ptr: *const u8,
    msg_len: usize,
    sig_ptr: *const u8,
    sig_len: usize,
) -> i32 {
    if pk_ptr.is_null() || sig_ptr.is_null() || (msg_len > 0 && msg_ptr.is_null()) {
        return -1;
    }
    if sig_len != MLDSA_SIG_LEN {
        return 0;
    }
    let pk_slice = unsafe { slice::from_raw_parts(pk_ptr, MLDSA_PK_LEN) };
    let Ok(pk_arr): Result<[u8; MLDSA_PK_LEN], _> = pk_slice.try_into() else {
        return -1;
    };
    let Ok(pk) = ml_dsa_87::PublicKey::try_from_bytes(pk_arr) else {
        return -1;
    };
    let sig_slice = unsafe { slice::from_raw_parts(sig_ptr, MLDSA_SIG_LEN) };
    let Ok(sig_arr): Result<[u8; MLDSA_SIG_LEN], _> = sig_slice.try_into() else {
        return 0;
    };
    let msg = if msg_len == 0 {
        &[]
    } else {
        unsafe { slice::from_raw_parts(msg_ptr, msg_len) }
    };
    if pk.verify(msg, &sig_arr, b"") {
        1
    } else {
        0
    }
}

#[no_mangle]
pub extern "C" fn spqc_slhdsa_pk_len() -> usize {
    SLH_PK_LEN
}

#[no_mangle]
pub extern "C" fn spqc_slhdsa_sk_len() -> usize {
    SLH_SK_LEN
}

#[no_mangle]
pub extern "C" fn spqc_slhdsa_sig_len() -> usize {
    SLH_SIG_LEN
}

#[no_mangle]
pub extern "C" fn spqc_slhdsa_keygen(pk_out: *mut u8, sk_out: *mut u8) -> i32 {
    if pk_out.is_null() || sk_out.is_null() {
        return -1;
    }
    let Ok((pk, sk)) = slh256f::try_keygen_with_rng(&mut OsRng) else {
        return -1;
    };
    let pk_bytes = pk.into_bytes();
    let sk_bytes = sk.into_bytes();
    unsafe {
        std::ptr::copy_nonoverlapping(pk_bytes.as_ptr(), pk_out, SLH_PK_LEN);
        std::ptr::copy_nonoverlapping(sk_bytes.as_ptr(), sk_out, SLH_SK_LEN);
    }
    0
}

#[no_mangle]
pub extern "C" fn spqc_slhdsa_sign(
    sk_ptr: *const u8,
    msg_ptr: *const u8,
    msg_len: usize,
    sig_out: *mut u8,
) -> i32 {
    if sk_ptr.is_null() || sig_out.is_null() || (msg_len > 0 && msg_ptr.is_null()) {
        return -1;
    }
    let sk_slice = unsafe { slice::from_raw_parts(sk_ptr, SLH_SK_LEN) };
    let Ok(sk_arr): Result<[u8; SLH_SK_LEN], _> = sk_slice.try_into() else {
        return -1;
    };
    let Ok(sk) = slh256f::PrivateKey::try_from_bytes(&sk_arr) else {
        return -1;
    };
    let msg = if msg_len == 0 {
        &[]
    } else {
        unsafe { slice::from_raw_parts(msg_ptr, msg_len) }
    };
    let Ok(sig) = sk.try_sign_with_rng(&mut OsRng, msg, b"", false) else {
        return -1;
    };
    unsafe {
        std::ptr::copy_nonoverlapping(sig.as_ptr(), sig_out, SLH_SIG_LEN);
    }
    0
}

#[no_mangle]
pub extern "C" fn spqc_slhdsa_verify(
    pk_ptr: *const u8,
    msg_ptr: *const u8,
    msg_len: usize,
    sig_ptr: *const u8,
    sig_len: usize,
) -> i32 {
    if pk_ptr.is_null() || sig_ptr.is_null() || (msg_len > 0 && msg_ptr.is_null()) {
        return -1;
    }
    if sig_len != SLH_SIG_LEN {
        return 0;
    }
    let pk_slice = unsafe { slice::from_raw_parts(pk_ptr, SLH_PK_LEN) };
    let Ok(pk_arr): Result<[u8; SLH_PK_LEN], _> = pk_slice.try_into() else {
        return -1;
    };
    let Ok(pk) = slh256f::PublicKey::try_from_bytes(&pk_arr) else {
        return -1;
    };
    let sig_slice = unsafe { slice::from_raw_parts(sig_ptr, SLH_SIG_LEN) };
    let Ok(sig_arr): Result<[u8; SLH_SIG_LEN], _> = sig_slice.try_into() else {
        return 0;
    };
    let msg = if msg_len == 0 {
        &[]
    } else {
        unsafe { slice::from_raw_parts(msg_ptr, msg_len) }
    };
    if pk.verify(msg, &sig_arr, b"") {
        1
    } else {
        0
    }
}

#[no_mangle]
pub extern "C" fn spqc_mlkem1024_ek_len() -> usize {
    KEM_EK_LEN
}

#[no_mangle]
pub extern "C" fn spqc_mlkem1024_dk_len() -> usize {
    KEM_DK_LEN
}

#[no_mangle]
pub extern "C" fn spqc_mlkem1024_ct_len() -> usize {
    KEM_CT_LEN
}

#[no_mangle]
pub extern "C" fn spqc_mlkem1024_keygen(ek_out: *mut u8, dk_out: *mut u8) -> i32 {
    if ek_out.is_null() || dk_out.is_null() {
        return -1;
    }
    let Ok((ek, dk)) = ml_kem_1024::KG::try_keygen_with_rng(&mut OsRng) else {
        return -1;
    };
    let ek_bytes = ek.into_bytes();
    let dk_bytes = dk.into_bytes();
    unsafe {
        std::ptr::copy_nonoverlapping(ek_bytes.as_ptr(), ek_out, KEM_EK_LEN);
        std::ptr::copy_nonoverlapping(dk_bytes.as_ptr(), dk_out, KEM_DK_LEN);
    }
    0
}

#[no_mangle]
pub extern "C" fn spqc_mlkem1024_encaps(
    ek_ptr: *const u8,
    ct_out: *mut u8,
    ss_out32: *mut u8,
) -> i32 {
    if ek_ptr.is_null() || ct_out.is_null() || ss_out32.is_null() {
        return -1;
    }
    let ek_slice = unsafe { slice::from_raw_parts(ek_ptr, KEM_EK_LEN) };
    let Ok(ek_arr): Result<[u8; KEM_EK_LEN], _> = ek_slice.try_into() else {
        return -1;
    };
    let Ok(ek) = ml_kem_1024::EncapsKey::try_from_bytes(ek_arr) else {
        return -1;
    };
    let Ok((ss, ct)) = ek.try_encaps_with_rng(&mut OsRng) else {
        return -1;
    };
    let ss_bytes = ss.into_bytes();
    let ct_bytes = ct.into_bytes();
    unsafe {
        std::ptr::copy_nonoverlapping(ct_bytes.as_ptr(), ct_out, KEM_CT_LEN);
        std::ptr::copy_nonoverlapping(ss_bytes.as_ptr(), ss_out32, 32);
    }
    0
}

#[no_mangle]
pub extern "C" fn spqc_mlkem1024_decaps(
    dk_ptr: *const u8,
    ct_ptr: *const u8,
    ss_out32: *mut u8,
) -> i32 {
    if dk_ptr.is_null() || ct_ptr.is_null() || ss_out32.is_null() {
        return -1;
    }
    let dk_slice = unsafe { slice::from_raw_parts(dk_ptr, KEM_DK_LEN) };
    let Ok(dk_arr): Result<[u8; KEM_DK_LEN], _> = dk_slice.try_into() else {
        return -1;
    };
    let Ok(dk) = ml_kem_1024::DecapsKey::try_from_bytes(dk_arr) else {
        return -1;
    };
    let ct_slice = unsafe { slice::from_raw_parts(ct_ptr, KEM_CT_LEN) };
    let Ok(ct_arr): Result<[u8; KEM_CT_LEN], _> = ct_slice.try_into() else {
        return -1;
    };
    let Ok(ct) = ml_kem_1024::CipherText::try_from_bytes(ct_arr) else {
        return -1;
    };
    let Ok(ss) = dk.try_decaps(&ct) else {
        return -1;
    };
    let ss_bytes = ss.into_bytes();
    unsafe {
        std::ptr::copy_nonoverlapping(ss_bytes.as_ptr(), ss_out32, 32);
    }
    0
}

struct SessionMlDsa65 {
    pk_bytes: [u8; MLDSA65_PK_LEN],
    sk: ml_dsa_65::PrivateKey,
}

static SESSION_MLDSA65: OnceLock<SessionMlDsa65> = OnceLock::new();

fn get_session_mldsa65() -> &'static SessionMlDsa65 {
    SESSION_MLDSA65.get_or_init(|| {
        let (pk, sk) = ml_dsa_65::try_keygen_with_rng(&mut OsRng).expect("ML-DSA-65 keygen");
        SessionMlDsa65 {
            pk_bytes: pk.into_bytes(),
            sk,
        }
    })
}

#[no_mangle]
pub extern "C" fn sq_crypto_mldsa65_sig_len() -> usize {
    MLDSA65_SIG_LEN
}

#[no_mangle]
pub extern "C" fn sq_crypto_export_mldsa_pk(out_buffer: *mut u8, max_len: usize) -> isize {
    if out_buffer.is_null() {
        return -1;
    }
    let session = get_session_mldsa65();
    if max_len < session.pk_bytes.len() {
        return -2;
    }
    unsafe {
        std::ptr::copy_nonoverlapping(session.pk_bytes.as_ptr(), out_buffer, session.pk_bytes.len());
    }
    session.pk_bytes.len() as isize
}

#[no_mangle]
pub extern "C" fn sq_crypto_mldsa65_sign(
    msg_ptr: *const u8,
    msg_len: usize,
    sig_out: *mut u8,
) -> i32 {
    if sig_out.is_null() || (msg_len > 0 && msg_ptr.is_null()) {
        return -1;
    }
    let msg = if msg_len == 0 {
        &[]
    } else {
        unsafe { slice::from_raw_parts(msg_ptr, msg_len) }
    };
    let session = get_session_mldsa65();
    let Ok(sig) = session.sk.try_sign_with_rng(&mut OsRng, msg, b"") else {
        return -1;
    };
    unsafe {
        std::ptr::copy_nonoverlapping(sig.as_ptr(), sig_out, MLDSA65_SIG_LEN);
    }
    0
}

#[no_mangle]
pub extern "C" fn sq_crypto_mldsa65_verify(
    pk_ptr: *const u8,
    msg_ptr: *const u8,
    msg_len: usize,
    sig_ptr: *const u8,
    sig_len: usize,
) -> i32 {
    if pk_ptr.is_null() || sig_ptr.is_null() || (msg_len > 0 && msg_ptr.is_null()) {
        return -1;
    }
    if sig_len != MLDSA65_SIG_LEN {
        return 0;
    }
    let pk_slice = unsafe { slice::from_raw_parts(pk_ptr, MLDSA65_PK_LEN) };
    let Ok(pk_arr): Result<[u8; MLDSA65_PK_LEN], _> = pk_slice.try_into() else {
        return -1;
    };
    let Ok(pk) = ml_dsa_65::PublicKey::try_from_bytes(pk_arr) else {
        return -1;
    };
    let sig_slice = unsafe { slice::from_raw_parts(sig_ptr, MLDSA65_SIG_LEN) };
    let Ok(sig_arr): Result<[u8; MLDSA65_SIG_LEN], _> = sig_slice.try_into() else {
        return 0;
    };
    let msg = if msg_len == 0 {
        &[]
    } else {
        unsafe { slice::from_raw_parts(msg_ptr, msg_len) }
    };
    if pk.verify(msg, &sig_arr, b"") { 1 } else { 0 }
}
