// chacha20_poly1305.cpp
// Daniel James Reid — Standalone ChaCha20-Poly1305 Harness
// Standard: RFC 8439 | Family: Symmetric AEAD | Category: Grover-resistant 256-bit
// Policy: ZeroShmPureUserspace (no shared-memory mappings, no OS wait-queue syscalls, no Makefile wrapper)

#include <algorithm>
#include <array>
#include <chrono>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <numeric>
#include <string>
#include <string_view>
#include <vector>

#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/kdf.h>
#include <openssl/rand.h>

#ifdef SOVEREIGN_USE_LIBOQS
#include <oqs/oqs.h>
#endif

[[maybe_unused]] static std::string to_hex(const uint8_t* buf, std::size_t len) {
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out; out.reserve(len * 2);
    for (std::size_t i = 0; i < len; ++i) {
        out.push_back(kHex[(buf[i] >> 4) & 0xF]);
        out.push_back(kHex[buf[i] & 0xF]);
    }
    return out;
}

template <std::size_t N>
struct alignas(64) ScrubbedBytes {
    std::array<uint8_t, N> data{};
    ~ScrubbedBytes() noexcept { scrub(); }
    void scrub() noexcept {
        volatile uint8_t* p = data.data();
        for (std::size_t i = 0; i < N; ++i) p[i] = 0;
        OPENSSL_cleanse(data.data(), N);
    }
    uint8_t* raw() noexcept { return data.data(); }
    const uint8_t* raw() const noexcept { return data.data(); }
    static constexpr std::size_t size() noexcept { return N; }
    bool all_zero() const noexcept {
        volatile const uint8_t* p = data.data();
        uint8_t acc = 0;
        for (std::size_t i = 0; i < N; ++i) acc |= p[i];
        return acc == 0;
    }
};

static void write_stats(std::ofstream& csv, const char* name, std::size_t sz,
                        std::vector<double>& samp) {
    std::sort(samp.begin(), samp.end());
    auto pct = [&](double q) {
        double idx = q * static_cast<double>(samp.size() - 1);
        std::size_t lo = static_cast<std::size_t>(std::floor(idx));
        std::size_t hi = std::min(lo + 1, samp.size() - 1);
        return samp[lo] * (1.0 - (idx - lo)) + samp[hi] * (idx - lo);
    };
    double p50 = pct(0.50), p95 = pct(0.95), p99 = pct(0.99), mx = samp.back();
    double mean = std::accumulate(samp.begin(), samp.end(), 0.0) / static_cast<double>(samp.size());
    double ops = (mean > 0.0) ? 1e9 / mean : 0.0;
    double mib = (static_cast<double>(sz) * ops) / (1024.0 * 1024.0);
    csv << name << "," << sz << "," << samp.size() << "," << std::fixed << std::setprecision(1)
        << p50 << "," << p95 << "," << p99 << "," << mx << "," << mean << ","
        << ops << "," << std::setprecision(2) << mib << "\n";
    std::cout << "[BENCH] " << name << " size=" << sz << "B p50=" << std::setprecision(0) << p50
              << "ns p95=" << p95 << "ns p99=" << p99 << "ns ops/s=" << ops
              << " MiB/s=" << std::setprecision(1) << mib << "\n";
}

static bool aead_enc(const uint8_t key[32], const uint8_t iv[12],
                     const uint8_t* aad, std::size_t aad_len,
                     const uint8_t* pt, std::size_t pt_len,
                     uint8_t* ct, uint8_t tag[16]) {
    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    if (!ctx) return false;
    int len = 0, outl = 0;
    bool ok = (EVP_EncryptInit_ex(ctx, EVP_chacha20_poly1305(), nullptr, nullptr, nullptr) == 1) &&
              (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_IVLEN, 12, nullptr) == 1) &&
              (EVP_EncryptInit_ex(ctx, nullptr, nullptr, key, iv) == 1) &&
              (EVP_EncryptUpdate(ctx, nullptr, &len, aad, static_cast<int>(aad_len)) == 1) &&
              (EVP_EncryptUpdate(ctx, ct, &len, pt, static_cast<int>(pt_len)) == 1);
    outl = len;
    if (ok) { ok = (EVP_EncryptFinal_ex(ctx, ct + outl, &len) == 1); outl += len; }
    if (ok) ok = (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG, 16, tag) == 1);
    EVP_CIPHER_CTX_free(ctx);
    return ok && static_cast<std::size_t>(outl) == pt_len;
}

static bool aead_dec(const uint8_t key[32], const uint8_t iv[12],
                     const uint8_t* aad, std::size_t aad_len,
                     const uint8_t* ct, std::size_t ct_len,
                     const uint8_t tag[16], uint8_t* pt) {
    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    if (!ctx) return false;
    int len = 0, outl = 0;
    bool ok = (EVP_DecryptInit_ex(ctx, EVP_chacha20_poly1305(), nullptr, nullptr, nullptr) == 1) &&
              (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_IVLEN, 12, nullptr) == 1) &&
              (EVP_DecryptInit_ex(ctx, nullptr, nullptr, key, iv) == 1) &&
              (EVP_DecryptUpdate(ctx, nullptr, &len, aad, static_cast<int>(aad_len)) == 1) &&
              (EVP_DecryptUpdate(ctx, pt, &len, ct, static_cast<int>(ct_len)) == 1);
    outl = len;
    if (ok) ok = (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG, 16, const_cast<uint8_t*>(tag)) == 1);
    if (ok) { ok = (EVP_DecryptFinal_ex(ctx, pt + outl, &len) == 1); outl += len; }
    EVP_CIPHER_CTX_free(ctx);
    return ok && static_cast<std::size_t>(outl) == ct_len;
}

int main(int argc, char** argv) {
    bool bench = true;
    std::string csv_path = "logs/bench_results.csv";
    for (int i = 1; i < argc; ++i) {
        std::string_view a = argv[i];
        if (a == "--no-bench") bench = false;
        else if (a.rfind("--csv=", 0) == 0) csv_path = std::string(a.substr(6));
    }
    std::cout << "=== Daniel James Reid — Standalone ChaCha20-Poly1305 ===\n";
    std::cout << "[MODE] LIVE OpenSSL 3.x measurement\n";
    int fails = 0;
    auto check = [&](const char* lbl, bool ok) { std::cout << (ok ? "[PASS] " : "[FAIL] ") << lbl << "\n"; if (!ok) ++fails; };
    uint8_t key[32]{}, iv[12]{}, tag[16]{};
    RAND_bytes(key, 32); RAND_bytes(iv, 12);
    const std::string msg = "Standalone AEAD verification — Daniel James Reid";
    const std::string aad = "LOTUS_PQC_V2_MLKEM1024_HQC256_MLDSA87";
    std::vector<uint8_t> ct(msg.size()), pt(msg.size());
    check("Encrypt/decrypt round-trip",
          aead_enc(key, iv, reinterpret_cast<const uint8_t*>(aad.data()), aad.size(),
                   reinterpret_cast<const uint8_t*>(msg.data()), msg.size(), ct.data(), tag) &&
          aead_dec(key, iv, reinterpret_cast<const uint8_t*>(aad.data()), aad.size(),
                   ct.data(), ct.size(), tag, pt.data()) &&
          std::memcmp(pt.data(), msg.data(), msg.size()) == 0);
    ct[0] ^= 0x01;
    check("Ciphertext 1-bit flip rejected", !aead_dec(key, iv, reinterpret_cast<const uint8_t*>(aad.data()), aad.size(), ct.data(), ct.size(), tag, pt.data()));
    ct[0] ^= 0x01;
    tag[15] ^= 0x80;
    check("Tag 1-bit flip rejected", !aead_dec(key, iv, reinterpret_cast<const uint8_t*>(aad.data()), aad.size(), ct.data(), ct.size(), tag, pt.data()));
    tag[15] ^= 0x80;
    std::string bad_aad = aad; bad_aad[0] ^= 0x01;
    check("AAD 1-bit flip rejected", !aead_dec(key, iv, reinterpret_cast<const uint8_t*>(bad_aad.data()), bad_aad.size(), ct.data(), ct.size(), tag, pt.data()));
    if (bench) {
        std::ofstream csv(csv_path);
        csv << "primitive,payload_bytes,iterations,p50_ns,p95_ns,p99_ns,max_ns,mean_ns,ops_per_sec,mib_per_sec\n";
        uint8_t sink = 0;
        for (std::size_t sz : {64UL, 1024UL, 65536UL}) {
            std::vector<uint8_t> in(sz), c(sz), o(sz); RAND_bytes(in.data(), static_cast<int>(sz));
            std::size_t iters = (sz == 65536) ? 1000 : 5000;
            std::vector<double> enc_s, dec_s; enc_s.reserve(iters); dec_s.reserve(iters);
            for (int w = 0; w < 50; ++w) aead_enc(key, iv, reinterpret_cast<const uint8_t*>(aad.data()), aad.size(), in.data(), sz, c.data(), tag);
            for (std::size_t i = 0; i < iters; ++i) {
                auto t0 = std::chrono::steady_clock::now();
                aead_enc(key, iv, reinterpret_cast<const uint8_t*>(aad.data()), aad.size(), in.data(), sz, c.data(), tag);
                auto t1 = std::chrono::steady_clock::now();
                aead_dec(key, iv, reinterpret_cast<const uint8_t*>(aad.data()), aad.size(), c.data(), sz, tag, o.data());
                auto t2 = std::chrono::steady_clock::now();
                sink ^= c[0] ^ o[0];
                enc_s.push_back(static_cast<double>(std::chrono::duration_cast<std::chrono::nanoseconds>(t1 - t0).count()));
                dec_s.push_back(static_cast<double>(std::chrono::duration_cast<std::chrono::nanoseconds>(t2 - t1).count()));
            }
            write_stats(csv, "chacha20_poly1305_enc", sz, enc_s);
            write_stats(csv, "chacha20_poly1305_dec", sz, dec_s);
        }
        volatile uint8_t keep = sink; (void)keep;
    }
    return fails ? 1 : 0;
}
