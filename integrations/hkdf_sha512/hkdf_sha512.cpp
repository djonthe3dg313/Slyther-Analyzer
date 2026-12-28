// hkdf_sha512.cpp
// Daniel James Reid — Standalone HKDF-SHA512 Harness
// Standard: RFC 5869 | Family: KDF (Fixed-Capacity) | Category: 512-bit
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

static bool hmac_sha512(const uint8_t* k, std::size_t kl, const uint8_t* msg, std::size_t ml, uint8_t out[64]) {
    unsigned int ol = 0;
    return HMAC(EVP_sha512(), k, static_cast<int>(kl), msg, ml, out, &ol) != nullptr && ol == 64;
}

static bool hkdf_sha512_64(const uint8_t* salt, std::size_t sl,
                           const uint8_t* ikm, std::size_t il,
                           const uint8_t* info, std::size_t infol,
                           ScrubbedBytes<64>& okm) {
    ScrubbedBytes<64> prk;
    if (!hmac_sha512(salt, sl, ikm, il, prk.raw())) return false;
    ScrubbedBytes<256> blk;
    if (infol + 1 > 256) return false;
    std::memcpy(blk.raw(), info, infol);
    blk.raw()[infol] = 1;
    return hmac_sha512(prk.raw(), prk.size(), blk.raw(), infol + 1, okm.raw());
}

int main(int argc, char** argv) {
    bool bench = true;
    std::string csv_path = "logs/bench_results.csv";
    for (int i = 1; i < argc; ++i) {
        std::string_view a = argv[i];
        if (a == "--no-bench") bench = false;
        else if (a.rfind("--csv=", 0) == 0) csv_path = std::string(a.substr(6));
    }
    std::cout << "=== Daniel James Reid — Standalone HKDF-SHA512 (RFC 5869, Fixed-Capacity ScrubbedBytes) ===\n";
    std::cout << "[MODE] LIVE OpenSSL 3.x measurement\n";
    const uint8_t salt[32]{1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16};
    const uint8_t ikm[96]{0x42};
    const std::string_view dom = "LOTUS_PQC_V2_MLKEM1024_HQC256_MLDSA87";
    const std::string_view oth = "OTHER_DOMAIN";
    ScrubbedBytes<64> a, b, c;
    bool ok = hkdf_sha512_64(salt, 32, ikm, 96, reinterpret_cast<const uint8_t*>(dom.data()), dom.size(), a) &&
              hkdf_sha512_64(salt, 32, ikm, 96, reinterpret_cast<const uint8_t*>(dom.data()), dom.size(), b) &&
              std::memcmp(a.raw(), b.raw(), 64) == 0;
    hkdf_sha512_64(salt, 32, ikm, 96, reinterpret_cast<const uint8_t*>(oth.data()), oth.size(), c);
    bool sep = (std::memcmp(a.raw(), c.raw(), 64) != 0);
    std::cout << (ok && sep ? "[PASS] " : "[FAIL] ") << "HKDF-SHA512 determinism & domain separation\n";
    if (!(ok && sep)) return 1;
    if (bench) {
        std::ofstream csv(csv_path);
        csv << "primitive,payload_bytes,iterations,p50_ns,p95_ns,p99_ns,max_ns,mean_ns,ops_per_sec,mib_per_sec\n";
        std::vector<double> samp; samp.reserve(5000);
        uint8_t sink = 0;
        for (int w = 0; w < 50; ++w) hkdf_sha512_64(salt, 32, ikm, 96, reinterpret_cast<const uint8_t*>(dom.data()), dom.size(), a);
        for (int i = 0; i < 5000; ++i) {
            auto t0 = std::chrono::steady_clock::now();
            hkdf_sha512_64(salt, 32, ikm, 96, reinterpret_cast<const uint8_t*>(dom.data()), dom.size(), a);
            auto t1 = std::chrono::steady_clock::now();
            sink ^= a.raw()[0];
            samp.push_back(static_cast<double>(std::chrono::duration_cast<std::chrono::nanoseconds>(t1 - t0).count()));
        }
        write_stats(csv, "hkdf_sha512_fixed64", 96, samp);
        volatile uint8_t keep = sink; (void)keep;
    }
    return 0;
}
