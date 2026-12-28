// hybrid_dual_sig_mldsa87_slhdsa.cpp
// Daniel James Reid — Standalone Hybrid Dual-SIG ML-DSA-87 + SLH-DSA-SHAKE-256f Harness
// Standard: FIPS 204 + FIPS 205 | Family: Lattice + Hash-Based | Category: Cat 5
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

inline constexpr std::string_view PQC_DOMAIN_V2 = "LOTUS_PQC_V2_MLKEM1024_HQC256_MLDSA87";

static bool build_transcript(const std::string& hdr, uint64_t nonce,
                             const uint8_t lane_d[64], const uint8_t ct_d[64],
                             uint8_t out[64]) {
    std::vector<uint8_t> buf;
    buf.insert(buf.end(), PQC_DOMAIN_V2.begin(), PQC_DOMAIN_V2.end());
    buf.insert(buf.end(), hdr.begin(), hdr.end());
    for (int i = 7; i >= 0; --i) buf.push_back(static_cast<uint8_t>((nonce >> (i * 8)) & 0xFF));
    buf.insert(buf.end(), lane_d, lane_d + 64);
    buf.insert(buf.end(), ct_d, ct_d + 64);
    EVP_MD_CTX* ctx = EVP_MD_CTX_new();
    unsigned int ol = 0;
    bool ok = ctx && EVP_DigestInit_ex(ctx, EVP_sha512(), nullptr) == 1 &&
              EVP_DigestUpdate(ctx, buf.data(), buf.size()) == 1 &&
              EVP_DigestFinal_ex(ctx, out, &ol) == 1 && ol == 64;
    if (ctx) EVP_MD_CTX_free(ctx);
    return ok;
}

int main(int argc, char** argv) {
    bool bench = true;
    std::string csv_path = "logs/bench_results.csv";
    for (int i = 1; i < argc; ++i) {
        std::string_view a = argv[i];
        if (a == "--no-bench") bench = false;
        else if (a.rfind("--csv=", 0) == 0) csv_path = std::string(a.substr(6));
    }
    std::cout << "=== Daniel James Reid — Standalone Hybrid Dual-SIG (ML-DSA-87 + SLH-DSA-SHAKE-256f) ===\n";
    std::cout << "[MODE] Canonical transcript MEASURED LIVE via OpenSSL 3.x SHA-512; signatures [CONTRACT-TEST] pending liboqs 0.17.0\n";
    int fails = 0;
    auto check = [&](const char* lbl, bool ok) { std::cout << (ok ? "[PASS] " : "[FAIL] ") << lbl << "\n"; if (!ok) ++fails; };
    uint8_t lane_d[64]{}, ct_d[64]{}, t0_d[64]{}, t1_d[64]{};
    RAND_bytes(lane_d, 64); RAND_bytes(ct_d, 64);
    check("Canonical transcript generated", build_transcript("LOTUS_HDR_V2", 1, lane_d, ct_d, t0_d));
    build_transcript("LOTUS_HDR_V3", 1, lane_d, ct_d, t1_d);
    check("Header tamper changes transcript", std::memcmp(t0_d, t1_d, 64) != 0);
    build_transcript("LOTUS_HDR_V2", 2, lane_d, ct_d, t1_d);
    check("Nonce tamper changes transcript", std::memcmp(t0_d, t1_d, 64) != 0);
    lane_d[0] ^= 0x01;
    build_transcript("LOTUS_HDR_V2", 1, lane_d, ct_d, t1_d);
    lane_d[0] ^= 0x01;
    check("lane_key_digest 1-bit flip changes transcript", std::memcmp(t0_d, t1_d, 64) != 0);
    ct_d[63] ^= 0x80;
    build_transcript("LOTUS_HDR_V2", 1, lane_d, ct_d, t1_d);
    ct_d[63] ^= 0x80;
    check("ciphertext_digest 1-bit flip changes transcript", std::memcmp(t0_d, t1_d, 64) != 0);
    if (bench) {
        std::ofstream csv(csv_path);
        csv << "primitive,payload_bytes,iterations,p50_ns,p95_ns,p99_ns,max_ns,mean_ns,ops_per_sec,mib_per_sec\n";
        std::vector<double> samp; samp.reserve(5000);
        uint8_t sink = 0;
        for (int i = 0; i < 5000; ++i) {
            auto st = std::chrono::steady_clock::now();
            build_transcript("LOTUS_HDR_V2", static_cast<uint64_t>(i + 1), lane_d, ct_d, t0_d);
            auto en = std::chrono::steady_clock::now();
            sink ^= t0_d[0];
            samp.push_back(static_cast<double>(std::chrono::duration_cast<std::chrono::nanoseconds>(en - st).count()));
        }
        write_stats(csv, "hybrid_dual_sig_transcript_sha512", PQC_DOMAIN_V2.size() + 12 + 8 + 128, samp);
        volatile uint8_t keep = sink; (void)keep;
    }
    return fails ? 1 : 0;
}
