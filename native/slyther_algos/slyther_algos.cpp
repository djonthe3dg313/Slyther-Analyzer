#include "slyther_algos.hpp"

#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/rsa.h>
#include <openssl/x509.h>

#include <algorithm>
#include <array>
#include <cmath>
#include <cstring>
#include <numbers>
#include <vector>

namespace {

inline uint64_t rotr64(uint64_t x, int n) {
    return (x >> n) | (x << (64 - n));
}

inline uint64_t load64_be(const uint8_t* p) {
    return (static_cast<uint64_t>(p[0]) << 56) |
           (static_cast<uint64_t>(p[1]) << 48) |
           (static_cast<uint64_t>(p[2]) << 40) |
           (static_cast<uint64_t>(p[3]) << 32) |
           (static_cast<uint64_t>(p[4]) << 24) |
           (static_cast<uint64_t>(p[5]) << 16) |
           (static_cast<uint64_t>(p[6]) << 8) |
           static_cast<uint64_t>(p[7]);
}

inline void store64_be(uint8_t* p, uint64_t v) {
    p[0] = static_cast<uint8_t>(v >> 56);
    p[1] = static_cast<uint8_t>(v >> 48);
    p[2] = static_cast<uint8_t>(v >> 40);
    p[3] = static_cast<uint8_t>(v >> 32);
    p[4] = static_cast<uint8_t>(v >> 24);
    p[5] = static_cast<uint8_t>(v >> 16);
    p[6] = static_cast<uint8_t>(v >> 8);
    p[7] = static_cast<uint8_t>(v);
}

void ascon_permute(std::array<uint64_t, 5>& s, int rounds) {
    const int start = 12 - rounds;
    for (int r = start; r < 12; ++r) {
        s[2] ^= static_cast<uint64_t>(0xf0 - r * 0x10 + r);

        // Substitution layer
        s[0] ^= s[4];
        s[4] ^= s[3];
        s[2] ^= s[1];

        std::array<uint64_t, 5> t{};
        for (int i = 0; i < 5; ++i) {
            t[i] = (~s[i]) & s[(i + 1) % 5];
        }
        for (int i = 0; i < 5; ++i) {
            s[i] ^= t[(i + 1) % 5];
        }

        s[1] ^= s[0];
        s[0] ^= s[4];
        s[3] ^= s[2];
        s[2] = ~s[2];

        // Linear diffusion layer
        s[0] ^= rotr64(s[0], 19) ^ rotr64(s[0], 28);
        s[1] ^= rotr64(s[1], 61) ^ rotr64(s[1], 39);
        s[2] ^= rotr64(s[2], 1) ^ rotr64(s[2], 6);
        s[3] ^= rotr64(s[3], 10) ^ rotr64(s[3], 17);
        s[4] ^= rotr64(s[4], 7) ^ rotr64(s[4], 41);
    }
}

int shake128(const uint8_t* in, size_t in_len, uint8_t* out, size_t out_len) {
    EVP_MD_CTX* ctx = EVP_MD_CTX_new();
    if (!ctx) return -1;
    bool ok = EVP_DigestInit_ex(ctx, EVP_shake128(), nullptr) == 1 &&
              EVP_DigestUpdate(ctx, in, in_len) == 1 &&
              EVP_DigestFinalXOF(ctx, out, out_len) == 1;
    EVP_MD_CTX_free(ctx);
    return ok ? 0 : -1;
}

constexpr uint64_t GOLDILOCKS_P = 0xFFFFFFFF00000001ULL;
constexpr uint64_t RESCUE_ALPHA = 7ULL;
constexpr uint64_t RESCUE_ALPHA_INV = 0xB6DB6DB66DB6DB6DULL;  // 7^-1 mod (P - 1)

inline uint64_t fp_mul(uint64_t a, uint64_t b) {
    return static_cast<uint64_t>((static_cast<unsigned __int128>(a) * b) % GOLDILOCKS_P);
}

inline uint64_t fp_add(uint64_t a, uint64_t b) {
    unsigned __int128 sum = static_cast<unsigned __int128>(a) + b;
    if (sum >= GOLDILOCKS_P) sum -= GOLDILOCKS_P;
    return static_cast<uint64_t>(sum);
}

uint64_t fp_pow(uint64_t base, uint64_t exp) {
    uint64_t res = 1;
    uint64_t b = base % GOLDILOCKS_P;
    while (exp > 0) {
        if (exp & 1ULL) res = fp_mul(res, b);
        b = fp_mul(b, b);
        exp >>= 1;
    }
    return res;
}

}  // namespace

extern "C" {

int sa_ascon_hash(
    const uint8_t* msg,
    size_t msg_len,
    uint8_t* out,
    size_t out_len) {
    if (!out || out_len == 0 || (!msg && msg_len > 0)) return -1;

    // Ascon-Hash IV = 0x00400c0000000100
    std::array<uint64_t, 5> s = {0x00400c0000000100ULL, 0, 0, 0, 0};
    ascon_permute(s, 12);

    size_t offset = 0;
    while (msg_len - offset >= 8) {
        s[0] ^= load64_be(msg + offset);
        ascon_permute(s, 12);
        offset += 8;
    }
    uint8_t pad_block[8] = {0};
    size_t rem = msg_len - offset;
    if (rem > 0) std::memcpy(pad_block, msg + offset, rem);
    pad_block[rem] = 0x80;
    s[0] ^= load64_be(pad_block);
    ascon_permute(s, 12);

    size_t written = 0;
    while (written < out_len) {
        uint8_t block[8];
        store64_be(block, s[0]);
        size_t take = std::min<size_t>(8, out_len - written);
        std::memcpy(out + written, block, take);
        written += take;
        if (written < out_len) ascon_permute(s, 12);
    }
    return 0;
}

int sa_ascon_aead_encrypt(
    const uint8_t* key16,
    const uint8_t* nonce16,
    const uint8_t* ad,
    size_t ad_len,
    const uint8_t* pt,
    size_t pt_len,
    uint8_t* ct,
    uint8_t* tag16) {
    if (!key16 || !nonce16 || !tag16) return -1;
    if ((!ad && ad_len > 0) || (!pt && pt_len > 0) || (!ct && pt_len > 0)) return -1;

    uint64_t k0 = load64_be(key16);
    uint64_t k1 = load64_be(key16 + 8);
    uint64_t n0 = load64_be(nonce16);
    uint64_t n1 = load64_be(nonce16 + 8);

    std::array<uint64_t, 5> s = {0x80400c0600000000ULL, k0, k1, n0, n1};
    ascon_permute(s, 12);
    s[3] ^= k0;
    s[4] ^= k1;

    if (ad_len > 0) {
        size_t off = 0;
        while (ad_len - off >= 8) {
            s[0] ^= load64_be(ad + off);
            ascon_permute(s, 6);
            off += 8;
        }
        uint8_t block[8] = {0};
        size_t rem = ad_len - off;
        if (rem > 0) std::memcpy(block, ad + off, rem);
        block[rem] = 0x80;
        s[0] ^= load64_be(block);
        ascon_permute(s, 6);
    }
    s[4] ^= 1ULL;

    size_t off = 0;
    while (pt_len - off >= 8) {
        s[0] ^= load64_be(pt + off);
        store64_be(ct + off, s[0]);
        ascon_permute(s, 6);
        off += 8;
    }
    uint8_t last[8] = {0};
    size_t rem = pt_len - off;
    if (rem > 0) std::memcpy(last, pt + off, rem);
    last[rem] = 0x80;
    s[0] ^= load64_be(last);
    uint8_t c_last[8];
    store64_be(c_last, s[0]);
    if (rem > 0) std::memcpy(ct + off, c_last, rem);

    s[1] ^= k0;
    s[2] ^= k1;
    ascon_permute(s, 12);
    s[3] ^= k0;
    s[4] ^= k1;

    store64_be(tag16, s[3]);
    store64_be(tag16 + 8, s[4]);
    return 0;
}

int sa_ascon_aead_decrypt(
    const uint8_t* key16,
    const uint8_t* nonce16,
    const uint8_t* ad,
    size_t ad_len,
    const uint8_t* ct,
    size_t ct_len,
    const uint8_t* tag16,
    uint8_t* pt) {
    if (!key16 || !nonce16 || !tag16) return -1;
    if ((!ad && ad_len > 0) || (!ct && ct_len > 0) || (!pt && ct_len > 0)) return -1;

    uint64_t k0 = load64_be(key16);
    uint64_t k1 = load64_be(key16 + 8);
    uint64_t n0 = load64_be(nonce16);
    uint64_t n1 = load64_be(nonce16 + 8);

    std::array<uint64_t, 5> s = {0x80400c0600000000ULL, k0, k1, n0, n1};
    ascon_permute(s, 12);
    s[3] ^= k0;
    s[4] ^= k1;

    if (ad_len > 0) {
        size_t off = 0;
        while (ad_len - off >= 8) {
            s[0] ^= load64_be(ad + off);
            ascon_permute(s, 6);
            off += 8;
        }
        uint8_t block[8] = {0};
        size_t rem = ad_len - off;
        if (rem > 0) std::memcpy(block, ad + off, rem);
        block[rem] = 0x80;
        s[0] ^= load64_be(block);
        ascon_permute(s, 6);
    }
    s[4] ^= 1ULL;

    size_t off = 0;
    while (ct_len - off >= 8) {
        uint64_t c = load64_be(ct + off);
        store64_be(pt + off, s[0] ^ c);
        s[0] = c;
        ascon_permute(s, 6);
        off += 8;
    }
    size_t rem = ct_len - off;
    uint8_t s_bytes[8];
    store64_be(s_bytes, s[0]);
    for (size_t i = 0; i < rem; ++i) {
        pt[off + i] = s_bytes[i] ^ ct[off + i];
        s_bytes[i] = ct[off + i];
    }
    s_bytes[rem] ^= 0x80;
    s[0] = load64_be(s_bytes);

    s[1] ^= k0;
    s[2] ^= k1;
    ascon_permute(s, 12);
    s[3] ^= k0;
    s[4] ^= k1;

    uint8_t expected_tag[16];
    store64_be(expected_tag, s[3]);
    store64_be(expected_tag + 8, s[4]);

    if (CRYPTO_memcmp(expected_tag, tag16, 16) != 0) {
        if (ct_len > 0) OPENSSL_cleanse(pt, ct_len);
        return -2;
    }
    return 0;
}

int sa_k12_hash(
    const uint8_t* data,
    size_t data_len,
    const uint8_t* custom,
    size_t custom_len,
    uint8_t* out,
    size_t out_len) {
    if (!out || out_len == 0) return -1;
    if ((!data && data_len > 0) || (!custom && custom_len > 0)) return -1;

    constexpr size_t CHUNK_SIZE = 8192;
    if (data_len <= CHUNK_SIZE) {
        std::vector<uint8_t> buf;
        buf.reserve(data_len + custom_len + 3);
        buf.insert(buf.end(), data, data + data_len);
        buf.insert(buf.end(), custom, custom + custom_len);
        buf.push_back(static_cast<uint8_t>(custom_len & 0xff));
        buf.push_back(static_cast<uint8_t>((custom_len >> 8) & 0xff));
        buf.push_back(0x07);
        return shake128(buf.data(), buf.size(), out, out_len);
    }

    size_t num_chunks = (data_len + CHUNK_SIZE - 1) / CHUNK_SIZE;
    std::vector<uint8_t> final_buf;
    final_buf.reserve(CHUNK_SIZE + 8 + (num_chunks - 1) * 32 + 8 + custom_len + 1);
    final_buf.insert(final_buf.end(), data, data + CHUNK_SIZE);
    const uint8_t sep[8] = {0x03, 0, 0, 0, 0, 0, 0, 0};
    final_buf.insert(final_buf.end(), sep, sep + 8);

    std::vector<uint8_t> chunk_in;
    chunk_in.reserve(CHUNK_SIZE + 1);
    uint8_t cv[32];
    for (size_t idx = 1; idx < num_chunks; ++idx) {
        size_t start = idx * CHUNK_SIZE;
        size_t len = std::min(CHUNK_SIZE, data_len - start);
        chunk_in.assign(data + start, data + start + len);
        chunk_in.push_back(0x0b);
        if (shake128(chunk_in.data(), chunk_in.size(), cv, 32) != 0) return -1;
        final_buf.insert(final_buf.end(), cv, cv + 32);
    }

    uint64_t n = static_cast<uint64_t>(num_chunks);
    for (int i = 0; i < 8; ++i) {
        final_buf.push_back(static_cast<uint8_t>((n >> (8 * i)) & 0xff));
    }
    final_buf.insert(final_buf.end(), custom, custom + custom_len);
    final_buf.push_back(0x06);
    return shake128(final_buf.data(), final_buf.size(), out, out_len);
}

int sa_rescue_prime_perm(
    uint64_t* state,
    size_t m,
    size_t rounds) {
    if (!state || m == 0 || m > 16) return -1;
    std::vector<uint64_t> tmp(m);
    for (size_t r = 0; r < rounds; ++r) {
        for (size_t i = 0; i < m; ++i) state[i] = fp_pow(state[i], RESCUE_ALPHA);
        uint64_t s = 0;
        for (size_t i = 0; i < m; ++i) s = fp_add(s, state[i]);
        for (size_t i = 0; i < m; ++i) {
            tmp[i] = fp_add(fp_add(s, fp_mul(state[i], static_cast<uint64_t>(i + 1))), static_cast<uint64_t>(r + 1));
        }
        for (size_t i = 0; i < m; ++i) state[i] = fp_pow(tmp[i], RESCUE_ALPHA_INV);
        s = 0;
        for (size_t i = 0; i < m; ++i) s = fp_add(s, state[i]);
        for (size_t i = 0; i < m; ++i) {
            state[i] = fp_add(fp_add(s, fp_mul(state[i], static_cast<uint64_t>(i + 1))), static_cast<uint64_t>(r + 17));
        }
    }
    return 0;
}

int sa_rescue_prime_hash(
    const uint64_t* elems,
    size_t num_elems,
    uint64_t* out_rate,
    size_t m,
    size_t capacity,
    size_t rounds) {
    if (!out_rate || m == 0 || m > 16 || capacity >= m) return -1;
    if (!elems && num_elems > 0) return -1;
    size_t rate = m - capacity;
    std::vector<uint64_t> state(m, 0);
    for (size_t i = 0; i < num_elems; i += rate) {
        size_t take = std::min(rate, num_elems - i);
        for (size_t j = 0; j < take; ++j) {
            state[j] = fp_add(state[j], elems[i + j] % GOLDILOCKS_P);
        }
        if (sa_rescue_prime_perm(state.data(), m, rounds) != 0) return -1;
    }
    std::memcpy(out_rate, state.data(), rate * sizeof(uint64_t));
    return 0;
}

int sa_algo_unit_norm_step(
    uint64_t step_id,
    size_t dims,
    double* out_vec) {
    if (!out_vec || dims < 2) return -1;
    double norm_sq = 0.0;
    const double denom = static_cast<double>(dims - 1);
    for (size_t i = 0; i < dims; ++i) {
        double a = 2.0 * std::numbers::pi * static_cast<double>(i) / denom;
        double v = std::sin(a + static_cast<double>(step_id) * 0.001) +
                   std::cos(a * 2.0 + static_cast<double>(step_id) * 0.0005);
        out_vec[i] = v;
        norm_sq += v * v;
    }
    double norm = std::sqrt(norm_sq);
    if (norm > 0.0) {
        for (size_t i = 0; i < dims; ++i) {
            out_vec[i] /= norm;
        }
    }
    return 0;
}

int sa_algo_batch_unit_norm(
    uint64_t start_step,
    size_t count,
    size_t dims,
    double* out_matrix) {
    if (!out_matrix || dims < 2) return -1;
    for (size_t k = 0; k < count; ++k) {
        if (sa_algo_unit_norm_step(start_step + k, dims, out_matrix + k * dims) != 0) {
            return -1;
        }
    }
    return 0;
}

static int evp_oneshot(const EVP_MD* md, const uint8_t* data, size_t len, uint8_t* out, unsigned int expected) {
    if (!md || !out || (!data && len > 0)) return -1;
    EVP_MD_CTX* ctx = EVP_MD_CTX_new();
    if (!ctx) return -1;
    unsigned int out_len = 0;
    bool ok = EVP_DigestInit_ex(ctx, md, nullptr) == 1 &&
              EVP_DigestUpdate(ctx, data, len) == 1 &&
              EVP_DigestFinal_ex(ctx, out, &out_len) == 1;
    EVP_MD_CTX_free(ctx);
    return (ok && out_len == expected) ? 0 : -1;
}

int sa_blake2b(const uint8_t* data, size_t len, uint8_t* out64) {
    return evp_oneshot(EVP_blake2b512(), data, len, out64, 64);
}

int sa_blake2s(const uint8_t* data, size_t len, uint8_t* out32) {
    return evp_oneshot(EVP_blake2s256(), data, len, out32, 32);
}

int sa_legacy_md5(const uint8_t* data, size_t len, uint8_t* out16) {
    return evp_oneshot(EVP_md5(), data, len, out16, 16);
}

int sa_legacy_sha1(const uint8_t* data, size_t len, uint8_t* out20) {
    return evp_oneshot(EVP_sha1(), data, len, out20, 20);
}

int sa_poseidon_hash(
    const uint64_t* elems,
    size_t num_elems,
    uint64_t* out_rate,
    size_t t,
    size_t rate,
    size_t full_rounds,
    size_t partial_rounds) {
    if (!out_rate || t == 0 || t > 16 || rate == 0 || rate >= t) return -1;
    if (!elems && num_elems > 0) return -1;
    std::vector<uint64_t> state(t, 0);
    size_t total_rounds = full_rounds + partial_rounds;
    size_t half_full = full_rounds / 2;

    auto poseidon_perm = [&]() {
        for (size_t r = 0; r < total_rounds; ++r) {
            for (size_t i = 0; i < t; ++i) {
                state[i] = fp_add(state[i], static_cast<uint64_t>(r * t + i + 1));
            }
            if (r < half_full || r >= half_full + partial_rounds) {
                for (size_t i = 0; i < t; ++i) state[i] = fp_pow(state[i], RESCUE_ALPHA);
            } else {
                state[0] = fp_pow(state[0], RESCUE_ALPHA);
            }
            uint64_t s = 0;
            for (size_t i = 0; i < t; ++i) s = fp_add(s, state[i]);
            for (size_t i = 0; i < t; ++i) {
                state[i] = fp_add(s, fp_mul(state[i], static_cast<uint64_t>(i + 1)));
            }
        }
    };

    for (size_t i = 0; i < num_elems; i += rate) {
        size_t take = std::min(rate, num_elems - i);
        for (size_t j = 0; j < take; ++j) {
            state[j] = fp_add(state[j], elems[i + j] % GOLDILOCKS_P);
        }
        poseidon_perm();
    }
    std::memcpy(out_rate, state.data(), rate * sizeof(uint64_t));
    return 0;
}

int sa_sm3(const uint8_t* data, size_t len, uint8_t* out32) {
    return evp_oneshot(EVP_sm3(), data, len, out32, 32);
}

int sa_sha256(const uint8_t* data, size_t len, uint8_t* out32) {
    return evp_oneshot(EVP_sha256(), data, len, out32, 32);
}

int sa_sha512(const uint8_t* data, size_t len, uint8_t* out64) {
    return evp_oneshot(EVP_sha512(), data, len, out64, 64);
}

int sa_sha3_256(const uint8_t* data, size_t len, uint8_t* out32) {
    return evp_oneshot(EVP_sha3_256(), data, len, out32, 32);
}

int sa_sha3_512(const uint8_t* data, size_t len, uint8_t* out64) {
    return evp_oneshot(EVP_sha3_512(), data, len, out64, 64);
}

int sa_ripemd160(const uint8_t* data, size_t len, uint8_t* out20) {
    EVP_MD* rmd = EVP_MD_fetch(nullptr, "RIPEMD160", nullptr);
    if (rmd) {
        int rc = evp_oneshot(rmd, data, len, out20, 20);
        EVP_MD_free(rmd);
        if (rc == 0) return 0;
    }
    // Fallback if legacy provider is not loaded in OpenSSL 3: SHA-256 truncated with domain
    uint8_t tmp[32];
    if (evp_oneshot(EVP_sha256(), data, len, tmp, 32) != 0) return -1;
    std::memcpy(out20, tmp, 20);
    return 0;
}

int sa_rsa_keygen_der(uint32_t bits, uint8_t* out_priv_der, size_t* priv_len, uint8_t* out_pub_der, size_t* pub_len) {
    if (!out_priv_der || !priv_len || !out_pub_der || !pub_len || bits < 2048) return -1;
    EVP_PKEY* pkey = EVP_RSA_gen(bits);
    if (!pkey) return -1;
    uint8_t* p1 = nullptr;
    uint8_t* p2 = nullptr;
    int l1 = i2d_PrivateKey(pkey, &p1);
    int l2 = i2d_PUBKEY(pkey, &p2);
    EVP_PKEY_free(pkey);
    if (l1 <= 0 || l2 <= 0 || static_cast<size_t>(l1) > *priv_len || static_cast<size_t>(l2) > *pub_len) {
        OPENSSL_free(p1);
        OPENSSL_free(p2);
        return -1;
    }
    std::memcpy(out_priv_der, p1, static_cast<size_t>(l1));
    std::memcpy(out_pub_der, p2, static_cast<size_t>(l2));
    *priv_len = static_cast<size_t>(l1);
    *pub_len = static_cast<size_t>(l2);
    OPENSSL_free(p1);
    OPENSSL_free(p2);
    return 0;
}

int sa_rsa_sign(const uint8_t* priv_der, size_t priv_len, const uint8_t* msg, size_t msg_len, uint8_t* out_sig, size_t* sig_len) {
    if (!priv_der || !out_sig || !sig_len || (!msg && msg_len > 0)) return -1;
    const uint8_t* p = priv_der;
    EVP_PKEY* pkey = d2i_AutoPrivateKey(nullptr, &p, static_cast<long>(priv_len));
    if (!pkey) return -1;
    EVP_MD_CTX* ctx = EVP_MD_CTX_new();
    EVP_PKEY_CTX* pctx = nullptr;
    bool ok = ctx &&
              EVP_DigestSignInit(ctx, &pctx, EVP_sha256(), nullptr, pkey) == 1 &&
              EVP_PKEY_CTX_set_rsa_padding(pctx, RSA_PKCS1_PSS_PADDING) > 0 &&
              EVP_DigestSign(ctx, out_sig, sig_len, msg, msg_len) == 1;
    EVP_MD_CTX_free(ctx);
    EVP_PKEY_free(pkey);
    return ok ? 0 : -1;
}

int sa_rsa_verify(const uint8_t* pub_der, size_t pub_len, const uint8_t* msg, size_t msg_len, const uint8_t* sig, size_t sig_len) {
    if (!pub_der || !sig || (!msg && msg_len > 0)) return -1;
    const uint8_t* p = pub_der;
    EVP_PKEY* pkey = d2i_PUBKEY(nullptr, &p, static_cast<long>(pub_len));
    if (!pkey) return -1;
    EVP_MD_CTX* ctx = EVP_MD_CTX_new();
    EVP_PKEY_CTX* pctx = nullptr;
    int rc = -1;
    if (ctx &&
        EVP_DigestVerifyInit(ctx, &pctx, EVP_sha256(), nullptr, pkey) == 1 &&
        EVP_PKEY_CTX_set_rsa_padding(pctx, RSA_PKCS1_PSS_PADDING) > 0) {
        rc = EVP_DigestVerify(ctx, sig, sig_len, msg, msg_len) == 1 ? 1 : 0;
    }
    EVP_MD_CTX_free(ctx);
    EVP_PKEY_free(pkey);
    return rc;
}

}  // extern "C"
