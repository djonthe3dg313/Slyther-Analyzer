// hmac_sha512.cpp
// Daniel James Reid — Standalone HMAC-SHA512 Harness
// Standard: RFC 2104 | Family: MAC | Category: 512-bit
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

static bool do_hmac(const uint8_t* key, std::size_t kl, const uint8_t* msg, std::size_t ml, uint8_t out[64]) {
    unsigned int ol = 0;
    return HMAC(EVP_sha512(), key, static_cast<int>(kl), msg, ml, out, &ol) != nullptr && ol == 64;
}

int main(int argc, char** argv) {
    bool bench = true;
    std::string csv_path = "logs/bench_results.csv";
    for (int i = 1; i < argc; ++i) {
        std::string_view a = argv[i];
        if (a == "--no-bench") bench = false;
        else if (a.rfind("--csv=", 0) == 0) csv_path = std::string(a.substr(6));
    }
    std::cout << "=== Daniel James Reid — Standalone HMAC-SHA512 (RFC 2104) ===\n";
    std::cout << "[MODE] LIVE OpenSSL 3.x measurement\n";
    uint8_t key[64]{}, out1[64]{}, out2[64]{};
    RAND_bytes(key, 64);
    const uint8_t msg[] = "HMAC-SHA512 standalone verification";
    bool ok = do_hmac(key, 64, msg, sizeof(msg) - 1, out1);
    key[0] ^= 0x01;
    do_hmac(key, 64, msg, sizeof(msg) - 1, out2);
    key[0] ^= 0x01;
    bool sens = (std::memcmp(out1, out2, 64) != 0);
    std::cout << (ok && sens ? "[PASS] " : "[FAIL] ") << "HMAC-SHA512 generation & 1-bit key tamper sensitivity\n";
    if (!(ok && sens)) return 1;
    if (bench) {
        std::ofstream csv(csv_path);
        csv << "primitive,payload_bytes,iterations,p50_ns,p95_ns,p99_ns,max_ns,mean_ns,ops_per_sec,mib_per_sec\n";
        uint8_t sink = 0;
        for (std::size_t sz : {64UL, 1024UL, 65536UL}) {
            std::vector<uint8_t> in(sz); RAND_bytes(in.data(), static_cast<int>(sz));
            std::size_t iters = (sz == 65536) ? 1000 : 5000;
            std::vector<double> samp; samp.reserve(iters);
            for (int w = 0; w < 50; ++w) do_hmac(key, 64, in.data(), sz, out1);
            for (std::size_t i = 0; i < iters; ++i) {
                auto t0 = std::chrono::steady_clock::now();
                do_hmac(key, 64, in.data(), sz, out1);
                auto t1 = std::chrono::steady_clock::now();
                sink ^= out1[0];
                samp.push_back(static_cast<double>(std::chrono::duration_cast<std::chrono::nanoseconds>(t1 - t0).count()));
            }
            write_stats(csv, "hmac_sha512", sz, samp);
        }
        volatile uint8_t keep = sink; (void)keep;
    }
    return 0;
}
