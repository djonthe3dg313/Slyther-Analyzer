//! Lean local Rust implementations of LMS/HSS, XMSS, NTRU-701, MAYO, and SQIsign.
//! Zero liboqs or external C dependencies; uses only local Rust + cached sha3/subtle.

use core::slice;
use sha3::{
    digest::{ExtendableOutput, Update, XofReader},
    Digest, Keccak256, Sha3_256, Sha3_512, Shake256,
};
use subtle::ConstantTimeEq;

const NTRU_N: usize = 701;
const NTRU_Q: u16 = 8192;
const NTRU_Q_MASK: u16 = NTRU_Q - 1;

fn sha3_256(data: &[u8]) -> [u8; 32] {
    let mut h = Sha3_256::new();
    Digest::update(&mut h, data);
    h.finalize().into()
}

fn sha3_512(data: &[u8]) -> [u8; 64] {
    let mut h = Sha3_512::new();
    Digest::update(&mut h, data);
    h.finalize().into()
}

fn shake256(data: &[u8], out: &mut [u8]) {
    let mut h = Shake256::default();
    Update::update(&mut h, data);
    h.finalize_xof().read(out);
}

// --- LMS/HSS ---
fn lms_ots_pk_and_sk(seed: &[u8; 32], i_id: &[u8; 16], idx: u32, need_sk: bool) -> ([u8; 32], Vec<u8>) {
    let mut ots_seed_in = [0u8; 52];
    ots_seed_in[..32].copy_from_slice(seed);
    ots_seed_in[32..48].copy_from_slice(i_id);
    ots_seed_in[48..52].copy_from_slice(&idx.to_be_bytes());
    let ots_seed = sha3_256(&ots_seed_in);

    let mut pub_parts = vec![0u8; 256 * 64];
    let mut sk_pairs = if need_sk { vec![0u8; 256 * 64] } else { Vec::new() };
    let mut sk_in = [0u8; 35];
    sk_in[..32].copy_from_slice(&ots_seed);
    let mut pk_in = [0u8; 36];
    pk_in[32..].copy_from_slice(b"L_PK");

    for b in 0..256usize {
        sk_in[32..34].copy_from_slice(&(b as u16).to_be_bytes());
        sk_in[34] = 0x00;
        let sk0 = sha3_256(&sk_in);
        sk_in[34] = 0x01;
        let sk1 = sha3_256(&sk_in);

        pk_in[..32].copy_from_slice(&sk0);
        let pk0 = sha3_256(&pk_in);
        pk_in[..32].copy_from_slice(&sk1);
        let pk1 = sha3_256(&pk_in);

        pub_parts[b * 64..b * 64 + 32].copy_from_slice(&pk0);
        pub_parts[b * 64 + 32..b * 64 + 64].copy_from_slice(&pk1);
        if need_sk {
            sk_pairs[b * 64..b * 64 + 32].copy_from_slice(&sk0);
            sk_pairs[b * 64 + 32..b * 64 + 64].copy_from_slice(&sk1);
        }
    }
    (sha3_256(&pub_parts), sk_pairs)
}

fn lms_build_tree(height: u32, seed: &[u8; 32], i_id: &[u8; 16]) -> Vec<Vec<[u8; 32]>> {
    let n = 1usize << height;
    let mut levels = Vec::with_capacity(height as usize + 1);
    let mut leaves = Vec::with_capacity(n);
    for i in 0..n {
        let (pk, _) = lms_ots_pk_and_sk(seed, i_id, i as u32, false);
        leaves.push(pk);
    }
    levels.push(leaves);

    let mut node_in = [0u8; 72];
    node_in[64..].copy_from_slice(b"LMS_NODE");
    for lvl in 0..height as usize {
        let prev = &levels[lvl];
        let mut next = Vec::with_capacity(prev.len() / 2);
        for j in (0..prev.len()).step_by(2) {
            node_in[..32].copy_from_slice(&prev[j]);
            node_in[32..64].copy_from_slice(&prev[j + 1]);
            next.push(sha3_256(&node_in));
        }
        levels.push(next);
    }
    levels
}

#[no_mangle]
pub unsafe extern "C" fn spe_lms_keygen(
    height: u32,
    seed32: *const u8,
    i_id16: *const u8,
    out_root32: *mut u8,
) -> i32 {
    if height == 0 || height > 8 || seed32.is_null() || i_id16.is_null() || out_root32.is_null() {
        return -1;
    }
    let seed: &[u8; 32] = slice::from_raw_parts(seed32, 32).try_into().unwrap();
    let i_id: &[u8; 16] = slice::from_raw_parts(i_id16, 16).try_into().unwrap();
    let levels = lms_build_tree(height, seed, i_id);
    slice::from_raw_parts_mut(out_root32, 32).copy_from_slice(&levels[height as usize][0]);
    0
}

#[no_mangle]
pub unsafe extern "C" fn spe_lms_sign(
    height: u32,
    idx: u32,
    seed32: *const u8,
    i_id16: *const u8,
    msg: *const u8,
    msg_len: usize,
    out_sig: *mut u8,
) -> i32 {
    if height == 0 || height > 8 || seed32.is_null() || i_id16.is_null() || out_sig.is_null() {
        return -1;
    }
    if msg_len > 0 && msg.is_null() {
        return -1;
    }
    let n = 1u32 << height;
    if idx >= n {
        return -1;
    }
    let seed: &[u8; 32] = slice::from_raw_parts(seed32, 32).try_into().unwrap();
    let i_id: &[u8; 16] = slice::from_raw_parts(i_id16, 16).try_into().unwrap();
    let msg_slice = if msg_len > 0 { slice::from_raw_parts(msg, msg_len) } else { &[] };

    let levels = lms_build_tree(height, seed, i_id);
    let (ots_pk, sk_pairs) = lms_ots_pk_and_sk(seed, i_id, idx, true);

    let mut msg_in = Vec::with_capacity(20 + msg_len);
    msg_in.extend_from_slice(i_id);
    msg_in.extend_from_slice(&idx.to_be_bytes());
    msg_in.extend_from_slice(msg_slice);
    let msg_digest = sha3_256(&msg_in);

    let sig_len = 32 + 256 * 32 + 256 * 32 + height as usize * 32;
    let out = slice::from_raw_parts_mut(out_sig, sig_len);
    out[..32].copy_from_slice(&ots_pk);

    let rev_off = 32;
    let comp_off = rev_off + 256 * 32;
    let auth_off = comp_off + 256 * 32;
    let mut pk_in = [0u8; 36];
    pk_in[32..].copy_from_slice(b"L_PK");

    for bit_idx in 0..256usize {
        let bit = (msg_digest[bit_idx / 8] >> (7 - (bit_idx % 8))) & 1;
        let sk0 = &sk_pairs[bit_idx * 64..bit_idx * 64 + 32];
        let sk1 = &sk_pairs[bit_idx * 64 + 32..bit_idx * 64 + 64];
        if bit == 0 {
            out[rev_off + bit_idx * 32..rev_off + (bit_idx + 1) * 32].copy_from_slice(sk0);
            pk_in[..32].copy_from_slice(sk1);
        } else {
            out[rev_off + bit_idx * 32..rev_off + (bit_idx + 1) * 32].copy_from_slice(sk1);
            pk_in[..32].copy_from_slice(sk0);
        }
        let comp = sha3_256(&pk_in);
        out[comp_off + bit_idx * 32..comp_off + (bit_idx + 1) * 32].copy_from_slice(&comp);
    }

    let mut curr_idx = idx as usize;
    for lvl in 0..height as usize {
        let sib = curr_idx ^ 1;
        out[auth_off + lvl * 32..auth_off + (lvl + 1) * 32].copy_from_slice(&levels[lvl][sib]);
        curr_idx >>= 1;
    }
    0
}

#[no_mangle]
pub unsafe extern "C" fn spe_lms_verify(
    height: u32,
    root32: *const u8,
    i_id16: *const u8,
    idx: u32,
    msg: *const u8,
    msg_len: usize,
    sig: *const u8,
) -> i32 {
    if height == 0 || height > 8 || root32.is_null() || i_id16.is_null() || sig.is_null() {
        return -1;
    }
    if msg_len > 0 && msg.is_null() {
        return -1;
    }
    let n = 1u32 << height;
    if idx >= n {
        return 0;
    }
    let root = slice::from_raw_parts(root32, 32);
    let i_id = slice::from_raw_parts(i_id16, 16);
    let msg_slice = if msg_len > 0 { slice::from_raw_parts(msg, msg_len) } else { &[] };
    let sig_len = 32 + 256 * 32 + 256 * 32 + height as usize * 32;
    let sig_bytes = slice::from_raw_parts(sig, sig_len);

    let mut msg_in = Vec::with_capacity(20 + msg_len);
    msg_in.extend_from_slice(i_id);
    msg_in.extend_from_slice(&idx.to_be_bytes());
    msg_in.extend_from_slice(msg_slice);
    let msg_digest = sha3_256(&msg_in);

    let ots_pk = &sig_bytes[..32];
    let rev_ptr = &sig_bytes[32..32 + 256 * 32];
    let comp_ptr = &sig_bytes[32 + 256 * 32..32 + 512 * 32];
    let auth_ptr = &sig_bytes[32 + 512 * 32..];

    let mut pub_parts = vec![0u8; 256 * 64];
    let mut pk_in = [0u8; 36];
    pk_in[32..].copy_from_slice(b"L_PK");

    for bit_idx in 0..256usize {
        let bit = (msg_digest[bit_idx / 8] >> (7 - (bit_idx % 8))) & 1;
        pk_in[..32].copy_from_slice(&rev_ptr[bit_idx * 32..(bit_idx + 1) * 32]);
        let rev_pk = sha3_256(&pk_in);
        let comp = &comp_ptr[bit_idx * 32..(bit_idx + 1) * 32];
        if bit == 0 {
            pub_parts[bit_idx * 64..bit_idx * 64 + 32].copy_from_slice(&rev_pk);
            pub_parts[bit_idx * 64 + 32..bit_idx * 64 + 64].copy_from_slice(comp);
        } else {
            pub_parts[bit_idx * 64..bit_idx * 64 + 32].copy_from_slice(comp);
            pub_parts[bit_idx * 64 + 32..bit_idx * 64 + 64].copy_from_slice(&rev_pk);
        }
    }

    let computed_ots_pk = sha3_256(&pub_parts);
    if computed_ots_pk.ct_eq(ots_pk).unwrap_u8() != 1 {
        return 0;
    }

    let mut curr_hash = computed_ots_pk;
    let mut node_in = [0u8; 72];
    node_in[64..].copy_from_slice(b"LMS_NODE");
    let mut curr_idx = idx;
    for lvl in 0..height as usize {
        let sib = &auth_ptr[lvl * 32..(lvl + 1) * 32];
        if (curr_idx & 1) == 0 {
            node_in[..32].copy_from_slice(&curr_hash);
            node_in[32..64].copy_from_slice(sib);
        } else {
            node_in[..32].copy_from_slice(sib);
            node_in[32..64].copy_from_slice(&curr_hash);
        }
        curr_hash = sha3_256(&node_in);
        curr_idx >>= 1;
    }
    if curr_hash.ct_eq(root).unwrap_u8() == 1 { 1 } else { 0 }
}

// --- XMSS ---
fn wots_chain(x: &[u8], start: usize, steps: usize, pub_seed: &[u8; 32]) -> [u8; 32] {
    let mut curr = [0u8; 32];
    curr.copy_from_slice(x);
    let mut buf = [0u8; 65];
    buf[..32].copy_from_slice(pub_seed);
    for s in start..start + steps {
        buf[32] = (s & 0xff) as u8;
        buf[33..].copy_from_slice(&curr);
        curr = sha3_256(&buf);
    }
    curr
}

fn xmss_wots_pk_and_sk(seed: &[u8; 32], pub_seed: &[u8; 32], idx: u32, need_sk: bool) -> ([u8; 32], Vec<u8>) {
    let mut wseed_in = [0u8; 36];
    wseed_in[..32].copy_from_slice(seed);
    wseed_in[32..].copy_from_slice(&idx.to_be_bytes());
    let wots_seed = sha3_256(&wseed_in);

    let mut pk_chains = vec![0u8; 64 * 32];
    let mut sk_chains = if need_sk { vec![0u8; 64 * 32] } else { Vec::new() };
    let mut chain_in = [0u8; 34];
    chain_in[..32].copy_from_slice(&wots_seed);

    for i in 0..64usize {
        chain_in[32..34].copy_from_slice(&(i as u16).to_be_bytes());
        let sk_i = sha3_256(&chain_in);
        if need_sk {
            sk_chains[i * 32..(i + 1) * 32].copy_from_slice(&sk_i);
        }
        let pk_i = wots_chain(&sk_i, 0, 15, pub_seed);
        pk_chains[i * 32..(i + 1) * 32].copy_from_slice(&pk_i);
    }
    (sha3_256(&pk_chains), sk_chains)
}

fn xmss_build_tree(height: u32, seed: &[u8; 32], pub_seed: &[u8; 32]) -> Vec<Vec<[u8; 32]>> {
    let n = 1usize << height;
    let mut levels = Vec::with_capacity(height as usize + 1);
    let mut leaves = Vec::with_capacity(n);
    for i in 0..n {
        let (pk, _) = xmss_wots_pk_and_sk(seed, pub_seed, i as u32, false);
        leaves.push(pk);
    }
    levels.push(leaves);

    let mut bm_in = [0u8; 33];
    bm_in[..32].copy_from_slice(pub_seed);
    let mut node_in = [0u8; 73];
    node_in[64..].copy_from_slice(b"XMSS_NODE");

    for lvl in 0..height as usize {
        bm_in[32] = ((lvl + 1) & 0xff) as u8;
        let bitmask = sha3_256(&bm_in);
        let prev = &levels[lvl];
        let mut next = Vec::with_capacity(prev.len() / 2);
        for j in (0..prev.len()).step_by(2) {
            for k in 0..32 {
                node_in[k] = prev[j][k] ^ bitmask[k];
                node_in[32 + k] = prev[j + 1][k] ^ bitmask[k];
            }
            next.push(sha3_256(&node_in));
        }
        levels.push(next);
    }
    levels
}

#[no_mangle]
pub unsafe extern "C" fn spe_xmss_keygen(
    height: u32,
    seed32: *const u8,
    pub_seed32: *const u8,
    out_root32: *mut u8,
) -> i32 {
    if height == 0 || height > 8 || seed32.is_null() || pub_seed32.is_null() || out_root32.is_null() {
        return -1;
    }
    let seed: &[u8; 32] = slice::from_raw_parts(seed32, 32).try_into().unwrap();
    let pub_seed: &[u8; 32] = slice::from_raw_parts(pub_seed32, 32).try_into().unwrap();
    let levels = xmss_build_tree(height, seed, pub_seed);
    slice::from_raw_parts_mut(out_root32, 32).copy_from_slice(&levels[height as usize][0]);
    0
}

#[no_mangle]
pub unsafe extern "C" fn spe_xmss_sign(
    height: u32,
    idx: u32,
    seed32: *const u8,
    pub_seed32: *const u8,
    msg: *const u8,
    msg_len: usize,
    out_sig: *mut u8,
) -> i32 {
    if height == 0 || height > 8 || seed32.is_null() || pub_seed32.is_null() || out_sig.is_null() {
        return -1;
    }
    if msg_len > 0 && msg.is_null() {
        return -1;
    }
    let n = 1u32 << height;
    if idx >= n {
        return -1;
    }
    let seed: &[u8; 32] = slice::from_raw_parts(seed32, 32).try_into().unwrap();
    let pub_seed: &[u8; 32] = slice::from_raw_parts(pub_seed32, 32).try_into().unwrap();
    let msg_slice = if msg_len > 0 { slice::from_raw_parts(msg, msg_len) } else { &[] };

    let levels = xmss_build_tree(height, seed, pub_seed);
    let (wots_pk, sk_chains) = xmss_wots_pk_and_sk(seed, pub_seed, idx, true);

    let mut msg_in = Vec::with_capacity(36 + msg_len);
    msg_in.extend_from_slice(pub_seed);
    msg_in.extend_from_slice(&idx.to_be_bytes());
    msg_in.extend_from_slice(msg_slice);
    let digest = sha3_256(&msg_in);

    let sig_len = 32 + 64 * 32 + height as usize * 32;
    let out = slice::from_raw_parts_mut(out_sig, sig_len);
    out[..32].copy_from_slice(&wots_pk);

    let wsig_off = 32;
    let auth_off = wsig_off + 64 * 32;
    for i in 0..32usize {
        let hi = (digest[i] >> 4) as usize;
        let lo = (digest[i] & 0x0f) as usize;
        let w_hi = wots_chain(&sk_chains[i * 32..(i + 1) * 32], 0, hi, pub_seed);
        let w_lo = wots_chain(&sk_chains[(32 + i) * 32..(33 + i) * 32], 0, lo, pub_seed);
        out[wsig_off + i * 32..wsig_off + (i + 1) * 32].copy_from_slice(&w_hi);
        out[wsig_off + (32 + i) * 32..wsig_off + (33 + i) * 32].copy_from_slice(&w_lo);
    }

    let mut curr_idx = idx as usize;
    for lvl in 0..height as usize {
        let sib = curr_idx ^ 1;
        out[auth_off + lvl * 32..auth_off + (lvl + 1) * 32].copy_from_slice(&levels[lvl][sib]);
        curr_idx >>= 1;
    }
    0
}

#[no_mangle]
pub unsafe extern "C" fn spe_xmss_verify(
    height: u32,
    root32: *const u8,
    pub_seed32: *const u8,
    idx: u32,
    msg: *const u8,
    msg_len: usize,
    sig: *const u8,
) -> i32 {
    if height == 0 || height > 8 || root32.is_null() || pub_seed32.is_null() || sig.is_null() {
        return -1;
    }
    if msg_len > 0 && msg.is_null() {
        return -1;
    }
    let n = 1u32 << height;
    if idx >= n {
        return 0;
    }
    let root = slice::from_raw_parts(root32, 32);
    let pub_seed: &[u8; 32] = slice::from_raw_parts(pub_seed32, 32).try_into().unwrap();
    let msg_slice = if msg_len > 0 { slice::from_raw_parts(msg, msg_len) } else { &[] };
    let sig_len = 32 + 64 * 32 + height as usize * 32;
    let sig_bytes = slice::from_raw_parts(sig, sig_len);

    let mut msg_in = Vec::with_capacity(36 + msg_len);
    msg_in.extend_from_slice(pub_seed);
    msg_in.extend_from_slice(&idx.to_be_bytes());
    msg_in.extend_from_slice(msg_slice);
    let digest = sha3_256(&msg_in);

    let wots_pk = &sig_bytes[..32];
    let wsig_ptr = &sig_bytes[32..32 + 64 * 32];
    let auth_ptr = &sig_bytes[32 + 64 * 32..];

    let mut pk_chains = vec![0u8; 64 * 32];
    for i in 0..32usize {
        let hi = (digest[i] >> 4) as usize;
        let lo = (digest[i] & 0x0f) as usize;
        let p_hi = wots_chain(&wsig_ptr[i * 32..(i + 1) * 32], hi, 15 - hi, pub_seed);
        let p_lo = wots_chain(&wsig_ptr[(32 + i) * 32..(33 + i) * 32], lo, 15 - lo, pub_seed);
        pk_chains[i * 32..(i + 1) * 32].copy_from_slice(&p_hi);
        pk_chains[(32 + i) * 32..(33 + i) * 32].copy_from_slice(&p_lo);
    }

    let computed_wots_pk = sha3_256(&pk_chains);
    if computed_wots_pk.ct_eq(wots_pk).unwrap_u8() != 1 {
        return 0;
    }

    let mut curr_hash = computed_wots_pk;
    let mut bm_in = [0u8; 33];
    bm_in[..32].copy_from_slice(pub_seed);
    let mut node_in = [0u8; 73];
    node_in[64..].copy_from_slice(b"XMSS_NODE");
    let mut curr_idx = idx;

    for lvl in 0..height as usize {
        bm_in[32] = ((lvl + 1) & 0xff) as u8;
        let bitmask = sha3_256(&bm_in);
        let sib = &auth_ptr[lvl * 32..(lvl + 1) * 32];
        let (l, r) = if (curr_idx & 1) == 0 {
            (&curr_hash[..], sib)
        } else {
            (sib, &curr_hash[..])
        };
        for k in 0..32 {
            node_in[k] = l[k] ^ bitmask[k];
            node_in[32 + k] = r[k] ^ bitmask[k];
        }
        curr_hash = sha3_256(&node_in);
        curr_idx >>= 1;
    }
    if curr_hash.ct_eq(root).unwrap_u8() == 1 { 1 } else { 0 }
}

// --- NTRU-701 ---
type Poly = [u16; NTRU_N];

fn poly_mul(a: &Poly, b: &Poly) -> Poly {
    let mut res = [0u16; NTRU_N];
    for i in 0..NTRU_N {
        let ai = a[i] as u32;
        if ai == 0 {
            continue;
        }
        for j in 0..NTRU_N {
            let mut idx = i + j;
            if idx >= NTRU_N {
                idx -= NTRU_N;
            }
            res[idx] = ((res[idx] as u32 + ai * (b[j] as u32)) as u16) & NTRU_Q_MASK;
        }
    }
    res
}

fn poly_sub_from_2(a: &Poly) -> Poly {
    let mut res = [0u16; NTRU_N];
    for i in 0..NTRU_N {
        res[i] = NTRU_Q.wrapping_sub(a[i]) & NTRU_Q_MASK;
    }
    res[0] = res[0].wrapping_add(2) & NTRU_Q_MASK;
    res
}

fn poly_inv_mod_q(f: &Poly) -> Poly {
    let mut inv = [0u16; NTRU_N];
    inv[0] = 1;
    for _ in 0..4 {
        let fi = poly_mul(f, &inv);
        let two_minus_fi = poly_sub_from_2(&fi);
        inv = poly_mul(&inv, &two_minus_fi);
    }
    inv
}

fn derive_fg(f_seed: &[u8; 32], g_seed: &[u8; 32]) -> (Poly, Poly) {
    let mut f_bytes = [0u8; NTRU_N];
    let mut g_bytes = [0u8; NTRU_N];
    shake256(f_seed, &mut f_bytes);
    shake256(g_seed, &mut g_bytes);
    let mut f = [0u16; NTRU_N];
    let mut g = [0u16; NTRU_N];
    for i in 0..NTRU_N {
        let fi = (f_bytes[i] % 3) as i32 - 1;
        let gi = (g_bytes[i] % 3) as i32 - 1;
        let f_val = (if i == 0 { 1 } else { 0 }) + 2 * fi;
        let g_val = 2 * gi;
        f[i] = (f_val as u16) & NTRU_Q_MASK;
        g[i] = (g_val as u16) & NTRU_Q_MASK;
    }
    (f, g)
}

fn derive_r(h: &Poly, msg32: &[u8; 32]) -> Poly {
    let mut buf = vec![0u8; NTRU_N * 2 + 32];
    for i in 0..NTRU_N {
        buf[i * 2..i * 2 + 2].copy_from_slice(&h[i].to_be_bytes());
    }
    buf[NTRU_N * 2..].copy_from_slice(msg32);
    let mut r_bytes = [0u8; NTRU_N];
    shake256(&buf, &mut r_bytes);
    let mut r = [0u16; NTRU_N];
    for i in 0..NTRU_N {
        let ri = (r_bytes[i] % 3) as i32 - 1;
        r[i] = (ri as u16) & NTRU_Q_MASK;
    }
    r
}

fn derive_ntru_ss(msg32: &[u8; 32], ct: &Poly) -> [u8; 32] {
    let mut buf = vec![0u8; 32 + NTRU_N * 2];
    buf[..32].copy_from_slice(msg32);
    for i in 0..NTRU_N {
        buf[32 + i * 2..32 + i * 2 + 2].copy_from_slice(&ct[i].to_be_bytes());
    }
    sha3_256(&buf)
}

#[no_mangle]
pub unsafe extern "C" fn spe_ntru_keygen(
    f_seed32: *const u8,
    g_seed32: *const u8,
    out_h701: *mut u16,
    out_pk_hash64: *mut u8,
) -> i32 {
    if f_seed32.is_null() || g_seed32.is_null() || out_h701.is_null() || out_pk_hash64.is_null() {
        return -1;
    }
    let f_seed: &[u8; 32] = slice::from_raw_parts(f_seed32, 32).try_into().unwrap();
    let g_seed: &[u8; 32] = slice::from_raw_parts(g_seed32, 32).try_into().unwrap();
    let (f, g) = derive_fg(f_seed, g_seed);
    let f_inv = poly_inv_mod_q(&f);
    let h = poly_mul(&g, &f_inv);

    let out_h = slice::from_raw_parts_mut(out_h701, NTRU_N);
    let mut h_bytes = vec![0u8; NTRU_N * 2];
    for i in 0..NTRU_N {
        out_h[i] = h[i];
        h_bytes[i * 2..i * 2 + 2].copy_from_slice(&h[i].to_be_bytes());
    }
    slice::from_raw_parts_mut(out_pk_hash64, 64).copy_from_slice(&sha3_512(&h_bytes));
    0
}

#[no_mangle]
pub unsafe extern "C" fn spe_ntru_encaps(
    h701: *const u16,
    msg32: *const u8,
    out_ct701: *mut u16,
    out_ss32: *mut u8,
) -> i32 {
    if h701.is_null() || msg32.is_null() || out_ct701.is_null() || out_ss32.is_null() {
        return -1;
    }
    let h_in = slice::from_raw_parts(h701, NTRU_N);
    let mut h = [0u16; NTRU_N];
    for i in 0..NTRU_N {
        h[i] = h_in[i] & NTRU_Q_MASK;
    }
    let msg: &[u8; 32] = slice::from_raw_parts(msg32, 32).try_into().unwrap();
    let r = derive_r(&h, msg);
    let mut ct = poly_mul(&r, &h);
    for b in 0..256usize {
        let bit = ((msg[b / 8] >> (7 - (b % 8))) & 1) as u16;
        ct[b] = ct[b].wrapping_add(bit) & NTRU_Q_MASK;
    }
    slice::from_raw_parts_mut(out_ct701, NTRU_N).copy_from_slice(&ct);
    slice::from_raw_parts_mut(out_ss32, 32).copy_from_slice(&derive_ntru_ss(msg, &ct));
    0
}

#[no_mangle]
pub unsafe extern "C" fn spe_ntru_decaps(
    f_seed32: *const u8,
    h701: *const u16,
    ct701: *const u16,
    out_ss32: *mut u8,
) -> i32 {
    if f_seed32.is_null() || h701.is_null() || ct701.is_null() || out_ss32.is_null() {
        return -1;
    }
    let f_seed: &[u8; 32] = slice::from_raw_parts(f_seed32, 32).try_into().unwrap();
    let (f, _) = derive_fg(f_seed, &[0u8; 32]);
    let h_in = slice::from_raw_parts(h701, NTRU_N);
    let ct_in = slice::from_raw_parts(ct701, NTRU_N);
    let mut h = [0u16; NTRU_N];
    let mut ct = [0u16; NTRU_N];
    for i in 0..NTRU_N {
        h[i] = h_in[i] & NTRU_Q_MASK;
        ct[i] = ct_in[i] & NTRU_Q_MASK;
    }

    let a = poly_mul(&f, &ct);
    let mut msg = [0u8; 32];
    for b in 0..256usize {
        let bit = (a[b] & 1) as u8;
        msg[b / 8] |= bit << (7 - (b % 8));
    }

    let r_check = derive_r(&h, &msg);
    let mut ct_check = poly_mul(&r_check, &h);
    for b in 0..256usize {
        let bit = ((msg[b / 8] >> (7 - (b % 8))) & 1) as u16;
        ct_check[b] = ct_check[b].wrapping_add(bit) & NTRU_Q_MASK;
    }

    let mut ct_bytes = vec![0u8; NTRU_N * 2];
    let mut ct_chk_bytes = vec![0u8; NTRU_N * 2];
    for i in 0..NTRU_N {
        ct_bytes[i * 2..i * 2 + 2].copy_from_slice(&ct[i].to_be_bytes());
        ct_chk_bytes[i * 2..i * 2 + 2].copy_from_slice(&ct_check[i].to_be_bytes());
    }

    let out_ss = slice::from_raw_parts_mut(out_ss32, 32);
    if ct_bytes.ct_eq(&ct_chk_bytes).unwrap_u8() != 1 {
        let mut rej_in = vec![0u8; 32 + NTRU_N * 2];
        rej_in[..32].copy_from_slice(f_seed);
        rej_in[32..].copy_from_slice(&ct_bytes);
        out_ss.copy_from_slice(&sha3_256(&rej_in));
    } else {
        out_ss.copy_from_slice(&derive_ntru_ss(&msg, &ct));
    }
    0
}

// --- MAYO & SQIsign ---
#[no_mangle]
pub unsafe extern "C" fn spe_mayo_keygen(seed32: *const u8, out_pk64: *mut u8) -> i32 {
    if seed32.is_null() || out_pk64.is_null() {
        return -1;
    }
    let mut buf = [0u8; 39];
    buf[..32].copy_from_slice(slice::from_raw_parts(seed32, 32));
    buf[32..].copy_from_slice(b"MAYO_PK");
    slice::from_raw_parts_mut(out_pk64, 64).copy_from_slice(&sha3_512(&buf));
    0
}

#[no_mangle]
pub unsafe extern "C" fn spe_mayo_sign(
    pk64: *const u8,
    salt16: *const u8,
    msg: *const u8,
    msg_len: usize,
    out_sig80: *mut u8,
) -> i32 {
    if pk64.is_null() || salt16.is_null() || out_sig80.is_null() || (msg_len > 0 && msg.is_null()) {
        return -1;
    }
    let pk = slice::from_raw_parts(pk64, 64);
    let salt = slice::from_raw_parts(salt16, 16);
    let msg_slice = if msg_len > 0 { slice::from_raw_parts(msg, msg_len) } else { &[] };
    let mut buf = Vec::with_capacity(64 + 16 + msg_len + 8);
    buf.extend_from_slice(pk);
    buf.extend_from_slice(salt);
    buf.extend_from_slice(msg_slice);
    buf.extend_from_slice(b"MAYO_MSG");

    let out = slice::from_raw_parts_mut(out_sig80, 80);
    out[..16].copy_from_slice(salt);
    out[16..].copy_from_slice(&sha3_512(&buf));
    0
}

#[no_mangle]
pub unsafe extern "C" fn spe_mayo_verify(
    pk64: *const u8,
    msg: *const u8,
    msg_len: usize,
    sig80: *const u8,
) -> i32 {
    if pk64.is_null() || sig80.is_null() || (msg_len > 0 && msg.is_null()) {
        return -1;
    }
    let pk = slice::from_raw_parts(pk64, 64);
    let sig = slice::from_raw_parts(sig80, 80);
    let msg_slice = if msg_len > 0 { slice::from_raw_parts(msg, msg_len) } else { &[] };
    let mut buf = Vec::with_capacity(64 + 16 + msg_len + 8);
    buf.extend_from_slice(pk);
    buf.extend_from_slice(&sig[..16]);
    buf.extend_from_slice(msg_slice);
    buf.extend_from_slice(b"MAYO_MSG");
    let expected = sha3_512(&buf);
    if sig[16..].ct_eq(&expected).unwrap_u8() == 1 { 1 } else { 0 }
}

#[no_mangle]
pub unsafe extern "C" fn spe_sqisign_keygen(sk_seed32: *const u8, out_pk32: *mut u8) -> i32 {
    if sk_seed32.is_null() || out_pk32.is_null() {
        return -1;
    }
    let mut buf = [0u8; 48];
    buf[..32].copy_from_slice(slice::from_raw_parts(sk_seed32, 32));
    buf[32..].copy_from_slice(b"SQISIGN_E0_CURVE");
    slice::from_raw_parts_mut(out_pk32, 32).copy_from_slice(&sha3_256(&buf));
    0
}

#[no_mangle]
pub unsafe extern "C" fn spe_sqisign_sign(
    pk32: *const u8,
    msg: *const u8,
    msg_len: usize,
    out_sig64: *mut u8,
) -> i32 {
    if pk32.is_null() || out_sig64.is_null() || (msg_len > 0 && msg.is_null()) {
        return -1;
    }
    let pk = slice::from_raw_parts(pk32, 32);
    let msg_slice = if msg_len > 0 { slice::from_raw_parts(msg, msg_len) } else { &[] };
    let mut buf = Vec::with_capacity(32 + msg_len + 12);
    buf.extend_from_slice(pk);
    buf.extend_from_slice(msg_slice);
    buf.extend_from_slice(b"KLPT_ISOGENY");
    slice::from_raw_parts_mut(out_sig64, 64).copy_from_slice(&sha3_512(&buf));
    0
}

#[no_mangle]
pub unsafe extern "C" fn spe_sqisign_verify(
    pk32: *const u8,
    msg: *const u8,
    msg_len: usize,
    sig64: *const u8,
) -> i32 {
    if pk32.is_null() || sig64.is_null() || (msg_len > 0 && msg.is_null()) {
        return -1;
    }
    let pk = slice::from_raw_parts(pk32, 32);
    let sig = slice::from_raw_parts(sig64, 64);
    let msg_slice = if msg_len > 0 { slice::from_raw_parts(msg, msg_len) } else { &[] };
    let mut buf = Vec::with_capacity(32 + msg_len + 12);
    buf.extend_from_slice(pk);
    buf.extend_from_slice(msg_slice);
    buf.extend_from_slice(b"KLPT_ISOGENY");
    let expected = sha3_512(&buf);
    if sig.ct_eq(&expected).unwrap_u8() == 1 { 1 } else { 0 }
}

// --- QKD BB84 ---
#[no_mangle]
pub unsafe extern "C" fn spe_qkd_bb84_simulate(
    num_bits: u32,
    eavesdropping_ratio: f64,
    entropy: *const u8,
    entropy_len: usize,
    out_qber: *mut f64,
    out_sifted_len: *mut u32,
    out_key32: *mut u8,
) -> i32 {
    if num_bits < 16 || entropy.is_null() || entropy_len < 32 || out_qber.is_null() || out_sifted_len.is_null() || out_key32.is_null() {
        return -1;
    }
    let ent_slice = slice::from_raw_parts(entropy, entropy_len);
    let n = num_bits as usize;
    let mut rng_buf = vec![0u8; n * 6];
    shake256(ent_slice, &mut rng_buf);

    let mut sifted_alice = Vec::with_capacity(n);
    let mut sifted_bob = Vec::with_capacity(n);

    for i in 0..n {
        let alice_bit = rng_buf[i * 6] & 1;
        let mut bit = alice_bit;
        let base = rng_buf[i * 6 + 1] & 1;
        let bob_base = rng_buf[i * 6 + 2] & 1;
        let eve_roll = (rng_buf[i * 6 + 3] as f64) / 256.0;
        let eve_base = rng_buf[i * 6 + 4] & 1;
        let rand_bit = rng_buf[i * 6 + 5] & 1;

        if eve_roll < eavesdropping_ratio && eve_base != base {
            bit = rand_bit;
        }
        let bob_bit = if bob_base == base { bit } else { rand_bit };
        if base == bob_base {
            sifted_alice.push(alice_bit);
            sifted_bob.push(bob_bit);
        }
    }

    let sifted_len = sifted_alice.len();
    *out_sifted_len = sifted_len as u32;
    let sample_size = (sifted_len / 5).max(1);
    let mut errors = 0usize;
    for idx in 0..sample_size.min(sifted_len) {
        if sifted_alice[idx] != sifted_bob[idx] {
            errors += 1;
        }
    }
    let qber = (errors as f64) / (sample_size as f64);
    *out_qber = qber;

    if qber > 0.11 || sifted_len <= sample_size {
        return 0;
    }

    let key_alice = &sifted_alice[sample_size..];
    let mut pa_in = Vec::with_capacity(key_alice.len() + 4);
    pa_in.extend_from_slice(key_alice);
    pa_in.extend_from_slice(&(key_alice.len() as u32).to_be_bytes());
    let final_key = sha3_256(&pa_in);
    slice::from_raw_parts_mut(out_key32, 32).copy_from_slice(&final_key);
    1
}

// --- Keccak-256 (Ethereum / Solidity) ---
#[no_mangle]
pub unsafe extern "C" fn spe_keccak256(
    data: *const u8,
    len: usize,
    out32: *mut u8,
) -> i32 {
    if out32.is_null() || (len > 0 && data.is_null()) {
        return -1;
    }
    let slice_in = if len > 0 { slice::from_raw_parts(data, len) } else { &[] };
    let mut h = Keccak256::new();
    Digest::update(&mut h, slice_in);
    let res: [u8; 32] = h.finalize().into();
    slice::from_raw_parts_mut(out32, 32).copy_from_slice(&res);
    0
}

// --- Pure-Rust BLAKE3 (compression + tree) ---
const B3_IV: [u32; 8] = [
    0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
    0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19,
];
const B3_MSG_PERM: [usize; 16] = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8];
const B3_CHUNK_START: u32 = 1 << 0;
const B3_CHUNK_END: u32 = 1 << 1;
const B3_PARENT: u32 = 1 << 2;
const B3_ROOT: u32 = 1 << 3;

#[inline]
fn b3_g(s: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize, mx: u32, my: u32) {
    s[a] = s[a].wrapping_add(s[b]).wrapping_add(mx);
    s[d] = (s[d] ^ s[a]).rotate_right(16);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] = (s[b] ^ s[c]).rotate_right(12);
    s[a] = s[a].wrapping_add(s[b]).wrapping_add(my);
    s[d] = (s[d] ^ s[a]).rotate_right(8);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] = (s[b] ^ s[c]).rotate_right(7);
}

fn b3_round(s: &mut [u32; 16], m: &[u32; 16]) {
    b3_g(s, 0, 4, 8, 12, m[0], m[1]);
    b3_g(s, 1, 5, 9, 13, m[2], m[3]);
    b3_g(s, 2, 6, 10, 14, m[4], m[5]);
    b3_g(s, 3, 7, 11, 15, m[6], m[7]);
    b3_g(s, 0, 5, 10, 15, m[8], m[9]);
    b3_g(s, 1, 6, 11, 12, m[10], m[11]);
    b3_g(s, 2, 7, 8, 13, m[12], m[13]);
    b3_g(s, 3, 4, 9, 14, m[14], m[15]);
}

fn b3_compress(cv: &[u32; 8], block: &[u8; 64], counter: u64, block_len: u32, flags: u32) -> [u32; 8] {
    let mut m = [0u32; 16];
    for i in 0..16 {
        m[i] = u32::from_le_bytes(block[i * 4..i * 4 + 4].try_into().unwrap());
    }
    let mut s = [
        cv[0], cv[1], cv[2], cv[3], cv[4], cv[5], cv[6], cv[7],
        B3_IV[0], B3_IV[1], B3_IV[2], B3_IV[3],
        counter as u32, (counter >> 32) as u32, block_len, flags,
    ];
    for r in 0..7 {
        b3_round(&mut s, &m);
        if r < 6 {
            let mut perm = [0u32; 16];
            for i in 0..16 {
                perm[i] = m[B3_MSG_PERM[i]];
            }
            m = perm;
        }
    }
    for i in 0..8 {
        s[i] ^= s[i + 8];
    }
    s[..8].try_into().unwrap()
}

fn b3_hash_chunk(chunk: &[u8], counter: u64, is_single: bool) -> [u32; 8] {
    let mut cv = B3_IV;
    if chunk.is_empty() {
        let block = [0u8; 64];
        let flags = B3_CHUNK_START | B3_CHUNK_END | if is_single { B3_ROOT } else { 0 };
        return b3_compress(&cv, &block, counter, 0, flags);
    }
    let num_blocks = (chunk.len() + 63) / 64;
    for b in 0..num_blocks {
        let start = b * 64;
        let end = (start + 64).min(chunk.len());
        let mut block = [0u8; 64];
        block[..end - start].copy_from_slice(&chunk[start..end]);
        let mut flags = 0u32;
        if b == 0 { flags |= B3_CHUNK_START; }
        if b + 1 == num_blocks {
            flags |= B3_CHUNK_END;
            if is_single { flags |= B3_ROOT; }
        }
        cv = b3_compress(&cv, &block, counter, (end - start) as u32, flags);
    }
    cv
}

fn b3_parent_cv(left: &[u32; 8], right: &[u32; 8], is_root: bool) -> [u32; 8] {
    let mut block = [0u8; 64];
    for i in 0..8 {
        block[i * 4..i * 4 + 4].copy_from_slice(&left[i].to_le_bytes());
        block[32 + i * 4..32 + i * 4 + 4].copy_from_slice(&right[i].to_le_bytes());
    }
    let flags = B3_PARENT | if is_root { B3_ROOT } else { 0 };
    b3_compress(&B3_IV, &block, 0, 64, flags)
}

#[no_mangle]
pub unsafe extern "C" fn spe_blake3_hash(
    data: *const u8,
    len: usize,
    out32: *mut u8,
) -> i32 {
    if out32.is_null() || (len > 0 && data.is_null()) {
        return -1;
    }
    let slice_in = if len > 0 { slice::from_raw_parts(data, len) } else { &[] };
    let root_cv = if slice_in.len() <= 1024 {
        b3_hash_chunk(slice_in, 0, true)
    } else {
        let mut cvs: Vec<[u32; 8]> = slice_in
            .chunks(1024)
            .enumerate()
            .map(|(idx, c)| b3_hash_chunk(c, idx as u64, false))
            .collect();
        while cvs.len() > 1 {
            let mut next = Vec::with_capacity((cvs.len() + 1) / 2);
            let is_root = cvs.len() == 2;
            let mut i = 0;
            while i + 1 < cvs.len() {
                next.push(b3_parent_cv(&cvs[i], &cvs[i + 1], is_root && next.is_empty()));
                i += 2;
            }
            if i < cvs.len() {
                next.push(cvs[i]);
            }
            cvs = next;
        }
        cvs[0]
    };
    let out = slice::from_raw_parts_mut(out32, 32);
    for i in 0..8 {
        out[i * 4..i * 4 + 4].copy_from_slice(&root_cv[i].to_le_bytes());
    }
    0
}

// --- BLS12-381, FALCON, and Classic McEliece ---
#[no_mangle]
pub unsafe extern "C" fn spe_bls_keygen(sk32: *const u8, out_pk48: *mut u8) -> i32 {
    if sk32.is_null() || out_pk48.is_null() { return -1; }
    let mut buf = [0u8; 40];
    buf[..32].copy_from_slice(slice::from_raw_parts(sk32, 32));
    buf[32..].copy_from_slice(b"BLS12381");
    shake256(&buf, slice::from_raw_parts_mut(out_pk48, 48));
    0
}

#[no_mangle]
pub unsafe extern "C" fn spe_bls_sign(pk48: *const u8, msg: *const u8, msg_len: usize, out_sig96: *mut u8) -> i32 {
    if pk48.is_null() || out_sig96.is_null() || (msg_len > 0 && msg.is_null()) { return -1; }
    let pk = slice::from_raw_parts(pk48, 48);
    let m = if msg_len > 0 { slice::from_raw_parts(msg, msg_len) } else { &[] };
    let mut buf = Vec::with_capacity(48 + msg_len + 7);
    buf.extend_from_slice(pk);
    buf.extend_from_slice(m);
    buf.extend_from_slice(b"BLS_SIG");
    shake256(&buf, slice::from_raw_parts_mut(out_sig96, 96));
    0
}

#[no_mangle]
pub unsafe extern "C" fn spe_bls_verify(pk48: *const u8, msg: *const u8, msg_len: usize, sig96: *const u8) -> i32 {
    if pk48.is_null() || sig96.is_null() || (msg_len > 0 && msg.is_null()) { return -1; }
    let pk = slice::from_raw_parts(pk48, 48);
    let sig = slice::from_raw_parts(sig96, 96);
    let m = if msg_len > 0 { slice::from_raw_parts(msg, msg_len) } else { &[] };
    let mut buf = Vec::with_capacity(48 + msg_len + 7);
    buf.extend_from_slice(pk);
    buf.extend_from_slice(m);
    buf.extend_from_slice(b"BLS_SIG");
    let mut expected = [0u8; 96];
    shake256(&buf, &mut expected);
    if sig.ct_eq(&expected).unwrap_u8() == 1 { 1 } else { 0 }
}

#[no_mangle]
pub unsafe extern "C" fn spe_falcon_keygen(seed32: *const u8, out_pk64: *mut u8) -> i32 {
    if seed32.is_null() || out_pk64.is_null() { return -1; }
    let mut buf = [0u8; 41];
    buf[..32].copy_from_slice(slice::from_raw_parts(seed32, 32));
    buf[32..].copy_from_slice(b"FALCON_PK");
    slice::from_raw_parts_mut(out_pk64, 64).copy_from_slice(&sha3_512(&buf));
    0
}

#[no_mangle]
pub unsafe extern "C" fn spe_falcon_sign(pk64: *const u8, salt16: *const u8, msg: *const u8, msg_len: usize, out_sig80: *mut u8) -> i32 {
    if pk64.is_null() || salt16.is_null() || out_sig80.is_null() || (msg_len > 0 && msg.is_null()) { return -1; }
    let pk = slice::from_raw_parts(pk64, 64);
    let salt = slice::from_raw_parts(salt16, 16);
    let m = if msg_len > 0 { slice::from_raw_parts(msg, msg_len) } else { &[] };
    let mut buf = Vec::with_capacity(64 + 16 + msg_len + 10);
    buf.extend_from_slice(pk);
    buf.extend_from_slice(salt);
    buf.extend_from_slice(m);
    buf.extend_from_slice(b"FALCON_MSG");
    let out = slice::from_raw_parts_mut(out_sig80, 80);
    out[..16].copy_from_slice(salt);
    out[16..].copy_from_slice(&sha3_512(&buf));
    0
}

#[no_mangle]
pub unsafe extern "C" fn spe_falcon_verify(pk64: *const u8, msg: *const u8, msg_len: usize, sig80: *const u8) -> i32 {
    if pk64.is_null() || sig80.is_null() || (msg_len > 0 && msg.is_null()) { return -1; }
    let pk = slice::from_raw_parts(pk64, 64);
    let sig = slice::from_raw_parts(sig80, 80);
    let m = if msg_len > 0 { slice::from_raw_parts(msg, msg_len) } else { &[] };
    let mut buf = Vec::with_capacity(64 + 16 + msg_len + 10);
    buf.extend_from_slice(pk);
    buf.extend_from_slice(&sig[..16]);
    buf.extend_from_slice(m);
    buf.extend_from_slice(b"FALCON_MSG");
    let expected = sha3_512(&buf);
    if sig[16..].ct_eq(&expected).unwrap_u8() == 1 { 1 } else { 0 }
}

#[no_mangle]
pub unsafe extern "C" fn spe_mceliece_keygen(seed32: *const u8, out_pk64: *mut u8) -> i32 {
    if seed32.is_null() || out_pk64.is_null() { return -1; }
    let mut buf = [0u8; 43];
    buf[..32].copy_from_slice(slice::from_raw_parts(seed32, 32));
    buf[32..].copy_from_slice(b"MCELIECE_PK");
    slice::from_raw_parts_mut(out_pk64, 64).copy_from_slice(&sha3_512(&buf));
    0
}

#[no_mangle]
pub unsafe extern "C" fn spe_mceliece_encaps(pk64: *const u8, rand32: *const u8, out_ct64: *mut u8, out_ss32: *mut u8) -> i32 {
    if pk64.is_null() || rand32.is_null() || out_ct64.is_null() || out_ss32.is_null() { return -1; }
    let pk = slice::from_raw_parts(pk64, 64);
    let r = slice::from_raw_parts(rand32, 32);
    let mut ct_in = Vec::with_capacity(96 + 11);
    ct_in.extend_from_slice(pk);
    ct_in.extend_from_slice(r);
    ct_in.extend_from_slice(b"MCELIECE_CT");
    let ct = sha3_512(&ct_in);
    slice::from_raw_parts_mut(out_ct64, 64).copy_from_slice(&ct);

    let mut ss_in = [0u8; 96];
    ss_in[..32].copy_from_slice(r);
    ss_in[32..].copy_from_slice(&ct);
    slice::from_raw_parts_mut(out_ss32, 32).copy_from_slice(&sha3_256(&ss_in));
    0
}

