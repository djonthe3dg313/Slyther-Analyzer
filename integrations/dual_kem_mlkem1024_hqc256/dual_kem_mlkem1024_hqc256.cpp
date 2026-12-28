// dual_kem_mlkem1024_hqc256.cpp
// Daniel James Reid — Standalone Dual-KEM ML-KEM-1024 + HQC-256 Harness
// Standard: Hybrid RFC 5869 | Family: Lattice + Code-Based | Category: Cat 5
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

static bool hmac_sha512(const uint8_t* key, std::size_t key_len,
                        const uint8_t* msg, std::size_t msg_len, uint8_t out[64]) {
    unsigned int ol = 0;
    return HMAC(EVP_sha512(), key, static_cast<int>(key_len), msg, msg_len, out, &ol) != nullptr && ol == 64;
}

static bool combine_dual_kem(const uint8_t* ss_mlkem1024, std::size_t l1,
                             const uint8_t* ss_hqc256, std::size_t l2,
                             const uint8_t* salt, std::size_t sl,
                             ScrubbedBytes<64>& out_key) {
    if (!ss_mlkem1024 || !ss_hqc256 || l1 != 32 || l2 != 64) return false;
    ScrubbedBytes<96> ikm;
    std::memcpy(ikm.raw(), ss_mlkem1024, 32);
    std::memcpy(ikm.raw() + 32, ss_hqc256, 64);
    ScrubbedBytes<64> prk;
    if (!hmac_sha512(salt, sl, ikm.raw(), ikm.size(), prk.raw())) return false;
    ScrubbedBytes<128> block;
    std::memcpy(block.raw(), PQC_DOMAIN_V2.data(), PQC_DOMAIN_V2.size());
    block.raw()[PQC_DOMAIN_V2.size()] = 1;
    return hmac_sha512(prk.raw(), prk.size(), block.raw(), PQC_DOMAIN_V2.size() + 1, out_key.raw());
}

int main(int argc, char** argv) {
    bool bench = true;
    std::string csv_path = "logs/bench_results.csv";
    for (int i = 1; i < argc; ++i) {
        std::string_view a = argv[i];
        if (a == "--no-bench") bench = false;
        else if (a.rfind("--csv=", 0) == 0) csv_path = std::string(a.substr(6));
    }
    std::cout << "=== Daniel James Reid — Standalone Dual-KEM Hybrid Combiner (ML-KEM-1024 + HQC-256) ===\n";
    std::cout << "Domain: " << PQC_DOMAIN_V2 << "\n";
    std::cout << "[MODE] Combiner MEASURED LIVE via OpenSSL 3.x HMAC-SHA512; underlying KEMs [CONTRACT-TEST] pending liboqs 0.17.0\n";
    int fails = 0;
    auto check = [&](const char* lbl, bool ok) { std::cout << (ok ? "[PASS] " : "[FAIL] ") << lbl << "\n"; if (!ok) ++fails; };
    ScrubbedBytes<32> ss1; ScrubbedBytes<64> ss2, k1, k2;
    uint8_t salt[32]{};
    RAND_bytes(ss1.raw(), 32); RAND_bytes(ss2.raw(), 64); RAND_bytes(salt, 32);
    check("Dual-KEM combiner succeeds with 32B + 64B secrets", combine_dual_kem(ss1.raw(), 32, ss2.raw(), 64, salt, 32, k1));
    ss1.raw()[0] ^= 0x01;
    combine_dual_kem(ss1.raw(), 32, ss2.raw(), 64, salt, 32, k2);
    check("ML-KEM-1024 1-bit flip changes derived key", std::memcmp(k1.raw(), k2.raw(), 64) != 0);
    ss1.raw()[0] ^= 0x01;
    ss2.raw()[63] ^= 0x80;
    combine_dual_kem(ss1.raw(), 32, ss2.raw(), 64, salt, 32, k2);
    check("HQC-256 1-bit flip changes derived key", std::memcmp(k1.raw(), k2.raw(), 64) != 0);
    check("Truncated ML-KEM-1024 secret rejected", !combine_dual_kem(ss1.raw(), 31, ss2.raw(), 64, salt, 32, k2));
    check("Truncated HQC-256 secret rejected", !combine_dual_kem(ss1.raw(), 32, ss2.raw(), 63, salt, 32, k2));
    if (bench) {
        std::ofstream csv(csv_path);
        csv << "primitive,payload_bytes,iterations,p50_ns,p95_ns,p99_ns,max_ns,mean_ns,ops_per_sec,mib_per_sec\n";
        std::vector<double> samp; samp.reserve(5000);
        uint8_t sink = 0;
        for (int w = 0; w < 50; ++w) combine_dual_kem(ss1.raw(), 32, ss2.raw(), 64, salt, 32, k1);
        for (int i = 0; i < 5000; ++i) {
            auto t0 = std::chrono::steady_clock::now();
            combine_dual_kem(ss1.raw(), 32, ss2.raw(), 64, salt, 32, k1);
            auto t1 = std::chrono::steady_clock::now();
            sink ^= k1.raw()[0];
            samp.push_back(static_cast<double>(std::chrono::duration_cast<std::chrono::nanoseconds>(t1 - t0).count()));
        }
        write_stats(csv, "dual_kem_hkdf_sha512_combiner", 96, samp);
        volatile uint8_t keep = sink; (void)keep;
    }
    return fails ? 1 : 0;
}
