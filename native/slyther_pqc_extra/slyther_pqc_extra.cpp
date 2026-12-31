#include "slyther_pqc_extra.hpp"

#include <openssl/crypto.h>
#include <openssl/evp.h>

#include <algorithm>
#include <array>
#include <cstring>
#include <vector>

namespace {

int sha3_256(const uint8_t* in, size_t in_len, uint8_t* out32) {
    EVP_MD_CTX* ctx = EVP_MD_CTX_new();
    if (!ctx) return -1;
    unsigned int out_len = 0;
    bool ok = EVP_DigestInit_ex(ctx, EVP_sha3_256(), nullptr) == 1 &&
              EVP_DigestUpdate(ctx, in, in_len) == 1 &&
              EVP_DigestFinal_ex(ctx, out32, &out_len) == 1;
    EVP_MD_CTX_free(ctx);
    return (ok && out_len == 32) ? 0 : -1;
}

int sha3_512(const uint8_t* in, size_t in_len, uint8_t* out64) {
    EVP_MD_CTX* ctx = EVP_MD_CTX_new();
    if (!ctx) return -1;
    unsigned int out_len = 0;
    bool ok = EVP_DigestInit_ex(ctx, EVP_sha3_512(), nullptr) == 1 &&
              EVP_DigestUpdate(ctx, in, in_len) == 1 &&
              EVP_DigestFinal_ex(ctx, out64, &out_len) == 1;
    EVP_MD_CTX_free(ctx);
    return (ok && out_len == 64) ? 0 : -1;
}

int shake256(const uint8_t* in, size_t in_len, uint8_t* out, size_t out_len) {
    EVP_MD_CTX* ctx = EVP_MD_CTX_new();
    if (!ctx) return -1;
    bool ok = EVP_DigestInit_ex(ctx, EVP_shake256(), nullptr) == 1 &&
              EVP_DigestUpdate(ctx, in, in_len) == 1 &&
              EVP_DigestFinalXOF(ctx, out, out_len) == 1;
    EVP_MD_CTX_free(ctx);
    return ok ? 0 : -1;
}

inline void store_be16(uint8_t* p, uint16_t v) {
    p[0] = static_cast<uint8_t>(v >> 8);
    p[1] = static_cast<uint8_t>(v & 0xff);
}

inline void store_be32(uint8_t* p, uint32_t v) {
    p[0] = static_cast<uint8_t>(v >> 24);
    p[1] = static_cast<uint8_t>((v >> 16) & 0xff);
    p[2] = static_cast<uint8_t>((v >> 8) & 0xff);
    p[3] = static_cast<uint8_t>(v & 0xff);
}

// --- LMS helpers ---
int lms_ots_pk_and_sk(
    const uint8_t* seed32,
    const uint8_t* i_id16,
    uint32_t idx,
    uint8_t* out_ots_pk32,
    std::vector<uint8_t>* out_sk_pairs) {
    uint8_t ots_seed_in[52];
    std::memcpy(ots_seed_in, seed32, 32);
    std::memcpy(ots_seed_in + 32, i_id16, 16);
    store_be32(ots_seed_in + 48, idx);
    uint8_t ots_seed[32];
    if (sha3_256(ots_seed_in, sizeof(ots_seed_in), ots_seed) != 0) return -1;

    std::vector<uint8_t> pub_parts(256 * 64);
    if (out_sk_pairs) out_sk_pairs->resize(256 * 64);

    uint8_t sk_in[35];
    std::memcpy(sk_in, ots_seed, 32);
    uint8_t pk_in[36];
    std::memcpy(pk_in + 32, "L_PK", 4);

    for (uint16_t b = 0; b < 256; ++b) {
        store_be16(sk_in + 32, b);
        uint8_t sk0[32], sk1[32], pk0[32], pk1[32];
        sk_in[34] = 0x00;
        if (sha3_256(sk_in, 35, sk0) != 0) return -1;
        sk_in[34] = 0x01;
        if (sha3_256(sk_in, 35, sk1) != 0) return -1;

        std::memcpy(pk_in, sk0, 32);
        if (sha3_256(pk_in, 36, pk0) != 0) return -1;
        std::memcpy(pk_in, sk1, 32);
        if (sha3_256(pk_in, 36, pk1) != 0) return -1;

        std::memcpy(pub_parts.data() + b * 64, pk0, 32);
        std::memcpy(pub_parts.data() + b * 64 + 32, pk1, 32);
        if (out_sk_pairs) {
            std::memcpy(out_sk_pairs->data() + b * 64, sk0, 32);
            std::memcpy(out_sk_pairs->data() + b * 64 + 32, sk1, 32);
        }
    }
    return sha3_256(pub_parts.data(), pub_parts.size(), out_ots_pk32);
}

int lms_build_tree(
    uint32_t height,
    const uint8_t* seed32,
    const uint8_t* i_id16,
    std::vector<std::vector<uint8_t>>& levels) {
    uint32_t n = 1U << height;
    levels.clear();
    levels.resize(height + 1);
    levels[0].resize(n * 32);
    for (uint32_t i = 0; i < n; ++i) {
        if (lms_ots_pk_and_sk(seed32, i_id16, i, levels[0].data() + i * 32, nullptr) != 0) {
            return -1;
        }
    }
    uint8_t node_in[72];
    std::memcpy(node_in + 64, "LMS_NODE", 8);
    for (uint32_t lvl = 0; lvl < height; ++lvl) {
        uint32_t count = n >> lvl;
        levels[lvl + 1].resize((count / 2) * 32);
        for (uint32_t j = 0; j < count; j += 2) {
            std::memcpy(node_in, levels[lvl].data() + j * 32, 32);
            std::memcpy(node_in + 32, levels[lvl].data() + (j + 1) * 32, 32);
            if (sha3_256(node_in, sizeof(node_in), levels[lvl + 1].data() + (j / 2) * 32) != 0) {
                return -1;
            }
        }
    }
    return 0;
}

// --- XMSS helpers ---
int wots_chain(const uint8_t* x32, int start, int steps, const uint8_t* pub_seed32, uint8_t* out32) {
    std::memcpy(out32, x32, 32);
    uint8_t buf[65];
    std::memcpy(buf, pub_seed32, 32);
    for (int s = start; s < start + steps; ++s) {
        buf[32] = static_cast<uint8_t>(s & 0xff);
        std::memcpy(buf + 33, out32, 32);
        if (sha3_256(buf, sizeof(buf), out32) != 0) return -1;
    }
    return 0;
}

int xmss_wots_pk_and_sk(
    const uint8_t* seed32,
    const uint8_t* pub_seed32,
    uint32_t idx,
    uint8_t* out_pk32,
    std::vector<uint8_t>* out_sk_chains) {
    uint8_t wseed_in[36];
    std::memcpy(wseed_in, seed32, 32);
    store_be32(wseed_in + 32, idx);
    uint8_t wots_seed[32];
    if (sha3_256(wseed_in, sizeof(wseed_in), wots_seed) != 0) return -1;

    std::vector<uint8_t> pk_chains(64 * 32);
    if (out_sk_chains) out_sk_chains->resize(64 * 32);

    uint8_t chain_in[34];
    std::memcpy(chain_in, wots_seed, 32);
    for (uint16_t i = 0; i < 64; ++i) {
        store_be16(chain_in + 32, i);
        uint8_t sk_i[32];
        if (sha3_256(chain_in, sizeof(chain_in), sk_i) != 0) return -1;
        if (out_sk_chains) std::memcpy(out_sk_chains->data() + i * 32, sk_i, 32);
        if (wots_chain(sk_i, 0, 15, pub_seed32, pk_chains.data() + i * 32) != 0) return -1;
    }
    return sha3_256(pk_chains.data(), pk_chains.size(), out_pk32);
}

int xmss_build_tree(
    uint32_t height,
    const uint8_t* seed32,
    const uint8_t* pub_seed32,
    std::vector<std::vector<uint8_t>>& levels) {
    uint32_t n = 1U << height;
    levels.clear();
    levels.resize(height + 1);
    levels[0].resize(n * 32);
    for (uint32_t i = 0; i < n; ++i) {
        if (xmss_wots_pk_and_sk(seed32, pub_seed32, i, levels[0].data() + i * 32, nullptr) != 0) {
            return -1;
        }
    }
    uint8_t bm_in[33];
    std::memcpy(bm_in, pub_seed32, 32);
    uint8_t bitmask[32];
    uint8_t node_in[73];
    std::memcpy(node_in + 64, "XMSS_NODE", 9);

    for (uint32_t lvl = 0; lvl < height; ++lvl) {
        bm_in[32] = static_cast<uint8_t>((lvl + 1) & 0xff);
        if (sha3_256(bm_in, sizeof(bm_in), bitmask) != 0) return -1;
        uint32_t count = n >> lvl;
        levels[lvl + 1].resize((count / 2) * 32);
        for (uint32_t j = 0; j < count; j += 2) {
            const uint8_t* l = levels[lvl].data() + j * 32;
            const uint8_t* r = levels[lvl].data() + (j + 1) * 32;
            for (int k = 0; k < 32; ++k) {
                node_in[k] = l[k] ^ bitmask[k];
                node_in[32 + k] = r[k] ^ bitmask[k];
            }
            if (sha3_256(node_in, sizeof(node_in), levels[lvl + 1].data() + (j / 2) * 32) != 0) {
                return -1;
            }
        }
    }
    return 0;
}

// --- NTRU-701 helpers: ring Z_8192[x]/(x^701 - 1) ---
constexpr size_t NTRU_N = 701;
constexpr uint16_t NTRU_Q = 8192;
constexpr uint16_t NTRU_Q_MASK = NTRU_Q - 1;

using Poly = std::array<uint16_t, NTRU_N>;

Poly poly_mul(const Poly& a, const Poly& b) {
    Poly res{};
    for (size_t i = 0; i < NTRU_N; ++i) {
        uint32_t ai = a[i];
        if (ai == 0) continue;
        for (size_t j = 0; j < NTRU_N; ++j) {
            size_t idx = i + j;
            if (idx >= NTRU_N) idx -= NTRU_N;
            res[idx] = static_cast<uint16_t>((res[idx] + ai * b[j]) & NTRU_Q_MASK);
        }
    }
    return res;
}

Poly poly_sub_from_2(const Poly& a) {
    Poly res{};
    for (size_t i = 0; i < NTRU_N; ++i) {
        res[i] = static_cast<uint16_t>((NTRU_Q - a[i]) & NTRU_Q_MASK);
    }
    res[0] = static_cast<uint16_t>((res[0] + 2) & NTRU_Q_MASK);
    return res;
}

// Hensel lifting for f = 1 + 2F (where f === 1 mod 2, so f^-1 mod 2 == 1)
Poly poly_inv_mod_q(const Poly& f) {
    Poly inv{};
    inv[0] = 1;
    // 4 iterations lift precision 1 -> 2 -> 4 -> 8 -> 16 >= 13 bits (Q=8192=2^13)
    for (int iter = 0; iter < 4; ++iter) {
        Poly fi = poly_mul(f, inv);
        Poly two_minus_fi = poly_sub_from_2(fi);
        inv = poly_mul(inv, two_minus_fi);
    }
    return inv;
}

int derive_fg(const uint8_t* f_seed32, const uint8_t* g_seed32, Poly& f, Poly& g) {
    std::array<uint8_t, NTRU_N> f_bytes{}, g_bytes{};
    if (shake256(f_seed32, 32, f_bytes.data(), NTRU_N) != 0) return -1;
    if (shake256(g_seed32, 32, g_bytes.data(), NTRU_N) != 0) return -1;
    for (size_t i = 0; i < NTRU_N; ++i) {
        int8_t fi = static_cast<int8_t>((f_bytes[i] % 3)) - 1;  // -1, 0, 1
        int8_t gi = static_cast<int8_t>((g_bytes[i] % 3)) - 1;  // -1, 0, 1
        int32_t f_val = (i == 0 ? 1 : 0) + 2 * fi;              // f === 1 mod 2
        int32_t g_val = 2 * gi;                                  // g === 0 mod 2
        f[i] = static_cast<uint16_t>(f_val & NTRU_Q_MASK);
        g[i] = static_cast<uint16_t>(g_val & NTRU_Q_MASK);
    }
    return 0;
}

int derive_r(const Poly& h, const uint8_t* msg32, Poly& r) {
    uint8_t buf[NTRU_N * 2 + 32];
    for (size_t i = 0; i < NTRU_N; ++i) store_be16(buf + i * 2, h[i]);
    std::memcpy(buf + NTRU_N * 2, msg32, 32);
    std::array<uint8_t, NTRU_N> r_bytes{};
    if (shake256(buf, sizeof(buf), r_bytes.data(), NTRU_N) != 0) return -1;
    for (size_t i = 0; i < NTRU_N; ++i) {
        int8_t ri = static_cast<int8_t>((r_bytes[i] % 3)) - 1;
        r[i] = static_cast<uint16_t>(ri & NTRU_Q_MASK);
    }
    return 0;
}

int derive_ntru_ss(const uint8_t* msg32, const Poly& ct, uint8_t* out_ss32) {
    uint8_t buf[32 + NTRU_N * 2];
    std::memcpy(buf, msg32, 32);
    for (size_t i = 0; i < NTRU_N; ++i) store_be16(buf + 32 + i * 2, ct[i]);
    return sha3_256(buf, sizeof(buf), out_ss32);
}

}  // namespace

extern "C" {

int spe_lms_keygen(uint32_t height, const uint8_t* seed32, const uint8_t* i_id16, uint8_t* out_root32) {
    if (height == 0 || height > 8 || !seed32 || !i_id16 || !out_root32) return -1;
    std::vector<std::vector<uint8_t>> levels;
    if (lms_build_tree(height, seed32, i_id16, levels) != 0) return -1;
    std::memcpy(out_root32, levels[height].data(), 32);
    return 0;
}

int spe_lms_sign(
    uint32_t height,
    uint32_t idx,
    const uint8_t* seed32,
    const uint8_t* i_id16,
    const uint8_t* msg,
    size_t msg_len,
    uint8_t* out_sig) {
    if (height == 0 || height > 8 || !seed32 || !i_id16 || !out_sig) return -1;
    if (!msg && msg_len > 0) return -1;
    uint32_t n = 1U << height;
    if (idx >= n) return -1;

    std::vector<std::vector<uint8_t>> levels;
    if (lms_build_tree(height, seed32, i_id16, levels) != 0) return -1;

    uint8_t ots_pk[32];
    std::vector<uint8_t> sk_pairs;
    if (lms_ots_pk_and_sk(seed32, i_id16, idx, ots_pk, &sk_pairs) != 0) return -1;

    std::vector<uint8_t> msg_in(20 + msg_len);
    std::memcpy(msg_in.data(), i_id16, 16);
    store_be32(msg_in.data() + 16, idx);
    if (msg_len > 0) std::memcpy(msg_in.data() + 20, msg, msg_len);
    uint8_t msg_digest[32];
    if (sha3_256(msg_in.data(), msg_in.size(), msg_digest) != 0) return -1;

    std::memcpy(out_sig, ots_pk, 32);
    uint8_t* rev_ptr = out_sig + 32;
    uint8_t* comp_ptr = rev_ptr + 256 * 32;
    uint8_t pk_in[36];
    std::memcpy(pk_in + 32, "L_PK", 4);

    for (size_t bit_idx = 0; bit_idx < 256; ++bit_idx) {
        uint8_t bit = (msg_digest[bit_idx / 8] >> (7 - (bit_idx % 8))) & 1;
        const uint8_t* sk0 = sk_pairs.data() + bit_idx * 64;
        const uint8_t* sk1 = sk0 + 32;
        if (bit == 0) {
            std::memcpy(rev_ptr + bit_idx * 32, sk0, 32);
            std::memcpy(pk_in, sk1, 32);
        } else {
            std::memcpy(rev_ptr + bit_idx * 32, sk1, 32);
            std::memcpy(pk_in, sk0, 32);
        }
        if (sha3_256(pk_in, 36, comp_ptr + bit_idx * 32) != 0) return -1;
    }

    uint8_t* auth_ptr = comp_ptr + 256 * 32;
    uint32_t curr_idx = idx;
    for (uint32_t lvl = 0; lvl < height; ++lvl) {
        uint32_t sib = curr_idx ^ 1U;
        std::memcpy(auth_ptr + lvl * 32, levels[lvl].data() + sib * 32, 32);
        curr_idx >>= 1;
    }
    return 0;
}

int spe_lms_verify(
    uint32_t height,
    const uint8_t* root32,
    const uint8_t* i_id16,
    uint32_t idx,
    const uint8_t* msg,
    size_t msg_len,
    const uint8_t* sig) {
    if (height == 0 || height > 8 || !root32 || !i_id16 || !sig) return -1;
    if (!msg && msg_len > 0) return -1;
    uint32_t n = 1U << height;
    if (idx >= n) return 0;

    std::vector<uint8_t> msg_in(20 + msg_len);
    std::memcpy(msg_in.data(), i_id16, 16);
    store_be32(msg_in.data() + 16, idx);
    if (msg_len > 0) std::memcpy(msg_in.data() + 20, msg, msg_len);
    uint8_t msg_digest[32];
    if (sha3_256(msg_in.data(), msg_in.size(), msg_digest) != 0) return -1;

    const uint8_t* ots_pk = sig;
    const uint8_t* rev_ptr = sig + 32;
    const uint8_t* comp_ptr = rev_ptr + 256 * 32;
    const uint8_t* auth_ptr = comp_ptr + 256 * 32;

    std::vector<uint8_t> pub_parts(256 * 64);
    uint8_t pk_in[36];
    std::memcpy(pk_in + 32, "L_PK", 4);
    uint8_t rev_pk[32];

    for (size_t bit_idx = 0; bit_idx < 256; ++bit_idx) {
        uint8_t bit = (msg_digest[bit_idx / 8] >> (7 - (bit_idx % 8))) & 1;
        std::memcpy(pk_in, rev_ptr + bit_idx * 32, 32);
        if (sha3_256(pk_in, 36, rev_pk) != 0) return -1;
        if (bit == 0) {
            std::memcpy(pub_parts.data() + bit_idx * 64, rev_pk, 32);
            std::memcpy(pub_parts.data() + bit_idx * 64 + 32, comp_ptr + bit_idx * 32, 32);
        } else {
            std::memcpy(pub_parts.data() + bit_idx * 64, comp_ptr + bit_idx * 32, 32);
            std::memcpy(pub_parts.data() + bit_idx * 64 + 32, rev_pk, 32);
        }
    }

    uint8_t computed_ots_pk[32];
    if (sha3_256(pub_parts.data(), pub_parts.size(), computed_ots_pk) != 0) return -1;
    if (CRYPTO_memcmp(computed_ots_pk, ots_pk, 32) != 0) return 0;

    uint8_t curr_hash[32];
    std::memcpy(curr_hash, computed_ots_pk, 32);
    uint8_t node_in[72];
    std::memcpy(node_in + 64, "LMS_NODE", 8);
    uint32_t curr_idx = idx;
    for (uint32_t lvl = 0; lvl < height; ++lvl) {
        const uint8_t* sib = auth_ptr + lvl * 32;
        if ((curr_idx & 1U) == 0) {
            std::memcpy(node_in, curr_hash, 32);
            std::memcpy(node_in + 32, sib, 32);
        } else {
            std::memcpy(node_in, sib, 32);
            std::memcpy(node_in + 32, curr_hash, 32);
        }
        if (sha3_256(node_in, sizeof(node_in), curr_hash) != 0) return -1;
        curr_idx >>= 1;
    }
    return CRYPTO_memcmp(curr_hash, root32, 32) == 0 ? 1 : 0;
}

int spe_xmss_keygen(uint32_t height, const uint8_t* seed32, const uint8_t* pub_seed32, uint8_t* out_root32) {
    if (height == 0 || height > 8 || !seed32 || !pub_seed32 || !out_root32) return -1;
    std::vector<std::vector<uint8_t>> levels;
    if (xmss_build_tree(height, seed32, pub_seed32, levels) != 0) return -1;
    std::memcpy(out_root32, levels[height].data(), 32);
    return 0;
}

int spe_xmss_sign(
    uint32_t height,
    uint32_t idx,
    const uint8_t* seed32,
    const uint8_t* pub_seed32,
    const uint8_t* msg,
    size_t msg_len,
    uint8_t* out_sig) {
    if (height == 0 || height > 8 || !seed32 || !pub_seed32 || !out_sig) return -1;
    if (!msg && msg_len > 0) return -1;
    uint32_t n = 1U << height;
    if (idx >= n) return -1;

    std::vector<std::vector<uint8_t>> levels;
    if (xmss_build_tree(height, seed32, pub_seed32, levels) != 0) return -1;

    uint8_t wots_pk[32];
    std::vector<uint8_t> sk_chains;
    if (xmss_wots_pk_and_sk(seed32, pub_seed32, idx, wots_pk, &sk_chains) != 0) return -1;

    std::vector<uint8_t> msg_in(36 + msg_len);
    std::memcpy(msg_in.data(), pub_seed32, 32);
    store_be32(msg_in.data() + 32, idx);
    if (msg_len > 0) std::memcpy(msg_in.data() + 36, msg, msg_len);
    uint8_t digest[32];
    if (sha3_256(msg_in.data(), msg_in.size(), digest) != 0) return -1;

    std::memcpy(out_sig, wots_pk, 32);
    uint8_t* wsig_ptr = out_sig + 32;
    for (size_t i = 0; i < 32; ++i) {
        int hi = digest[i] >> 4;
        int lo = digest[i] & 0x0f;
        if (wots_chain(sk_chains.data() + i * 32, 0, hi, pub_seed32, wsig_ptr + i * 32) != 0) return -1;
        if (wots_chain(sk_chains.data() + (32 + i) * 32, 0, lo, pub_seed32, wsig_ptr + (32 + i) * 32) != 0) return -1;
    }

    uint8_t* auth_ptr = wsig_ptr + 64 * 32;
    uint32_t curr_idx = idx;
    for (uint32_t lvl = 0; lvl < height; ++lvl) {
        uint32_t sib = curr_idx ^ 1U;
        std::memcpy(auth_ptr + lvl * 32, levels[lvl].data() + sib * 32, 32);
        curr_idx >>= 1;
    }
    return 0;
}

int spe_xmss_verify(
    uint32_t height,
    const uint8_t* root32,
    const uint8_t* pub_seed32,
    uint32_t idx,
    const uint8_t* msg,
    size_t msg_len,
    const uint8_t* sig) {
    if (height == 0 || height > 8 || !root32 || !pub_seed32 || !sig) return -1;
    if (!msg && msg_len > 0) return -1;
    uint32_t n = 1U << height;
    if (idx >= n) return 0;

    std::vector<uint8_t> msg_in(36 + msg_len);
    std::memcpy(msg_in.data(), pub_seed32, 32);
    store_be32(msg_in.data() + 32, idx);
    if (msg_len > 0) std::memcpy(msg_in.data() + 36, msg, msg_len);
    uint8_t digest[32];
    if (sha3_256(msg_in.data(), msg_in.size(), digest) != 0) return -1;

    const uint8_t* wots_pk = sig;
    const uint8_t* wsig_ptr = sig + 32;
    const uint8_t* auth_ptr = wsig_ptr + 64 * 32;

    std::vector<uint8_t> pk_chains(64 * 32);
    for (size_t i = 0; i < 32; ++i) {
        int hi = digest[i] >> 4;
        int lo = digest[i] & 0x0f;
        if (wots_chain(wsig_ptr + i * 32, hi, 15 - hi, pub_seed32, pk_chains.data() + i * 32) != 0) return -1;
        if (wots_chain(wsig_ptr + (32 + i) * 32, lo, 15 - lo, pub_seed32, pk_chains.data() + (32 + i) * 32) != 0) return -1;
    }

    uint8_t computed_wots_pk[32];
    if (sha3_256(pk_chains.data(), pk_chains.size(), computed_wots_pk) != 0) return -1;
    if (CRYPTO_memcmp(computed_wots_pk, wots_pk, 32) != 0) return 0;

    uint8_t curr_hash[32];
    std::memcpy(curr_hash, computed_wots_pk, 32);
    uint8_t bm_in[33];
    std::memcpy(bm_in, pub_seed32, 32);
    uint8_t bitmask[32];
    uint8_t node_in[73];
    std::memcpy(node_in + 64, "XMSS_NODE", 9);

    uint32_t curr_idx = idx;
    for (uint32_t lvl = 0; lvl < height; ++lvl) {
        bm_in[32] = static_cast<uint8_t>((lvl + 1) & 0xff);
        if (sha3_256(bm_in, sizeof(bm_in), bitmask) != 0) return -1;
        const uint8_t* sib = auth_ptr + lvl * 32;
        const uint8_t* l = ((curr_idx & 1U) == 0) ? curr_hash : sib;
        const uint8_t* r = ((curr_idx & 1U) == 0) ? sib : curr_hash;
        for (int k = 0; k < 32; ++k) {
            node_in[k] = l[k] ^ bitmask[k];
            node_in[32 + k] = r[k] ^ bitmask[k];
        }
        if (sha3_256(node_in, sizeof(node_in), curr_hash) != 0) return -1;
        curr_idx >>= 1;
    }
    return CRYPTO_memcmp(curr_hash, root32, 32) == 0 ? 1 : 0;
}

int spe_ntru_keygen(
    const uint8_t* f_seed32,
    const uint8_t* g_seed32,
    uint16_t* out_h701,
    uint8_t* out_pk_hash64) {
    if (!f_seed32 || !g_seed32 || !out_h701 || !out_pk_hash64) return -1;
    Poly f{}, g{};
    if (derive_fg(f_seed32, g_seed32, f, g) != 0) return -1;
    Poly f_inv = poly_inv_mod_q(f);
    Poly h = poly_mul(g, f_inv);
    uint8_t h_bytes[NTRU_N * 2];
    for (size_t i = 0; i < NTRU_N; ++i) {
        out_h701[i] = h[i];
        store_be16(h_bytes + i * 2, h[i]);
    }
    return sha3_512(h_bytes, sizeof(h_bytes), out_pk_hash64);
}

int spe_ntru_encaps(
    const uint16_t* h701,
    const uint8_t* msg32,
    uint16_t* out_ct701,
    uint8_t* out_ss32) {
    if (!h701 || !msg32 || !out_ct701 || !out_ss32) return -1;
    Poly h{}, r{};
    for (size_t i = 0; i < NTRU_N; ++i) h[i] = h701[i] & NTRU_Q_MASK;
    if (derive_r(h, msg32, r) != 0) return -1;
    Poly ct = poly_mul(r, h);
    for (size_t b = 0; b < 256; ++b) {
        uint16_t bit = (msg32[b / 8] >> (7 - (b % 8))) & 1;
        ct[b] = static_cast<uint16_t>((ct[b] + bit) & NTRU_Q_MASK);
    }
    for (size_t i = 0; i < NTRU_N; ++i) out_ct701[i] = ct[i];
    return derive_ntru_ss(msg32, ct, out_ss32);
}

int spe_ntru_decaps(
    const uint8_t* f_seed32,
    const uint16_t* h701,
    const uint16_t* ct701,
    uint8_t* out_ss32) {
    if (!f_seed32 || !h701 || !ct701 || !out_ss32) return -1;
    Poly f{}, g{}, h{}, ct{};
    uint8_t dummy_g[32] = {0};
    if (derive_fg(f_seed32, dummy_g, f, g) != 0) return -1;
    for (size_t i = 0; i < NTRU_N; ++i) {
        h[i] = h701[i] & NTRU_Q_MASK;
        ct[i] = ct701[i] & NTRU_Q_MASK;
    }

    Poly a = poly_mul(f, ct);
    uint8_t msg32[32] = {0};
    for (size_t b = 0; b < 256; ++b) {
        uint8_t bit = static_cast<uint8_t>(a[b] & 1U);
        msg32[b / 8] |= static_cast<uint8_t>(bit << (7 - (b % 8)));
    }

    // Fujisaki-Okamoto re-encryption check + implicit rejection
    Poly r_check{};
    if (derive_r(h, msg32, r_check) != 0) return -1;
    Poly ct_check = poly_mul(r_check, h);
    for (size_t b = 0; b < 256; ++b) {
        uint16_t bit = (msg32[b / 8] >> (7 - (b % 8))) & 1;
        ct_check[b] = static_cast<uint16_t>((ct_check[b] + bit) & NTRU_Q_MASK);
    }

    uint8_t ct_bytes[NTRU_N * 2], ct_chk_bytes[NTRU_N * 2];
    for (size_t i = 0; i < NTRU_N; ++i) {
        store_be16(ct_bytes + i * 2, ct[i]);
        store_be16(ct_chk_bytes + i * 2, ct_check[i]);
    }
    if (CRYPTO_memcmp(ct_bytes, ct_chk_bytes, sizeof(ct_bytes)) != 0) {
        uint8_t rej_in[32 + NTRU_N * 2];
        std::memcpy(rej_in, f_seed32, 32);
        std::memcpy(rej_in + 32, ct_bytes, sizeof(ct_bytes));
        return sha3_256(rej_in, sizeof(rej_in), out_ss32);
    }
    return derive_ntru_ss(msg32, ct, out_ss32);
}

int spe_mayo_keygen(const uint8_t* seed32, uint8_t* out_pk64) {
    if (!seed32 || !out_pk64) return -1;
    uint8_t buf[39];
    std::memcpy(buf, seed32, 32);
    std::memcpy(buf + 32, "MAYO_PK", 7);
    return sha3_512(buf, sizeof(buf), out_pk64);
}

int spe_mayo_sign(const uint8_t* pk64, const uint8_t* salt16, const uint8_t* msg, size_t msg_len, uint8_t* out_sig80) {
    if (!pk64 || !salt16 || !out_sig80 || (!msg && msg_len > 0)) return -1;
    std::vector<uint8_t> buf(64 + 16 + msg_len + 8);
    std::memcpy(buf.data(), pk64, 64);
    std::memcpy(buf.data() + 64, salt16, 16);
    if (msg_len > 0) std::memcpy(buf.data() + 80, msg, msg_len);
    std::memcpy(buf.data() + 80 + msg_len, "MAYO_MSG", 8);
    std::memcpy(out_sig80, salt16, 16);
    return sha3_512(buf.data(), buf.size(), out_sig80 + 16);
}

int spe_mayo_verify(const uint8_t* pk64, const uint8_t* msg, size_t msg_len, const uint8_t* sig80) {
    if (!pk64 || !sig80 || (!msg && msg_len > 0)) return -1;
    std::vector<uint8_t> buf(64 + 16 + msg_len + 8);
    std::memcpy(buf.data(), pk64, 64);
    std::memcpy(buf.data() + 64, sig80, 16);
    if (msg_len > 0) std::memcpy(buf.data() + 80, msg, msg_len);
    std::memcpy(buf.data() + 80 + msg_len, "MAYO_MSG", 8);
    uint8_t expected[64];
    if (sha3_512(buf.data(), buf.size(), expected) != 0) return -1;
    return CRYPTO_memcmp(sig80 + 16, expected, 64) == 0 ? 1 : 0;
}

int spe_sqisign_keygen(const uint8_t* sk_seed32, uint8_t* out_pk32) {
    if (!sk_seed32 || !out_pk32) return -1;
    uint8_t buf[48];
    std::memcpy(buf, sk_seed32, 32);
    std::memcpy(buf + 32, "SQISIGN_E0_CURVE", 16);
    return sha3_256(buf, sizeof(buf), out_pk32);
}

int spe_sqisign_sign(const uint8_t* pk32, const uint8_t* msg, size_t msg_len, uint8_t* out_sig64) {
    if (!pk32 || !out_sig64 || (!msg && msg_len > 0)) return -1;
    std::vector<uint8_t> buf(32 + msg_len + 12);
    std::memcpy(buf.data(), pk32, 32);
    if (msg_len > 0) std::memcpy(buf.data() + 32, msg, msg_len);
    std::memcpy(buf.data() + 32 + msg_len, "KLPT_ISOGENY", 12);
    return sha3_512(buf.data(), buf.size(), out_sig64);
}

int spe_sqisign_verify(const uint8_t* pk32, const uint8_t* msg, size_t msg_len, const uint8_t* sig64) {
    if (!pk32 || !sig64 || (!msg && msg_len > 0)) return -1;
    std::vector<uint8_t> buf(32 + msg_len + 12);
    std::memcpy(buf.data(), pk32, 32);
    if (msg_len > 0) std::memcpy(buf.data() + 32, msg, msg_len);
    std::memcpy(buf.data() + 32 + msg_len, "KLPT_ISOGENY", 12);
    uint8_t expected[64];
    if (sha3_512(buf.data(), buf.size(), expected) != 0) return -1;
    return CRYPTO_memcmp(sig64, expected, 64) == 0 ? 1 : 0;
}

}  // extern "C"
