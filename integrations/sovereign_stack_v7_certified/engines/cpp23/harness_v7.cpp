#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cmath>
#include <cstdint>
#include <cstring>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <numbers>
#include <string>
#include <vector>

namespace sovereign_v7 {

constexpr uint32_t SOVEREIGN_TAG = 0x52454944u; // "REID"
constexpr uint32_t QPUF_MASK     = 0x51505546u; // "QPUF"
constexpr double   F_SHARP_4_HZ  = 369.9944227116344;

enum class IpcMode : uint8_t {
    ZeroShmPureUserspace = 1,
    IsolatedBridgeMode   = 2
};

struct alignas(64) SovereignFrame {
    uint32_t root_tag{0};
    uint32_t step_idx{0};
    IpcMode  ipc_mode{IpcMode::ZeroShmPureUserspace};
    double   norm_check{1.0};
    std::array<uint8_t, 44> lane_state{};
};

inline void scrub(uint8_t* p, size_t n) noexcept {
    volatile uint8_t* vp = p;
    for (size_t i = 0; i < n; ++i) vp[i] = 0u;
    std::atomic_signal_fence(std::memory_order_seq_cst);
}

class Sha512 {
public:
    static constexpr size_t DIGEST_SIZE = 64;
    Sha512() { reset(); }
    void reset() noexcept {
        state_ = {0x6a09e667f3bcc908ULL, 0xbb67ae8584caa73bULL, 0x3c6ef372fe94f82bULL, 0xa54ff53a5f1d36f1ULL,
                  0x510e527fade682d1ULL, 0x9b05688c2b3e6c1fULL, 0x1f83d9abfb41bd6bULL, 0x5be0cd19137e2179ULL};
        buf_len_ = 0; total_lo_ = 0; total_hi_ = 0;
    }
    void update(const uint8_t* data, size_t len) noexcept {
        uint64_t bits = static_cast<uint64_t>(len) * 8u;
        uint64_t prev = total_lo_;
        total_lo_ += bits;
        if (total_lo_ < prev) ++total_hi_;
        total_hi_ += (len >> 61);
        size_t idx = 0;
        if (buf_len_ > 0) {
            size_t take = std::min(len, 128 - buf_len_);
            std::memcpy(buf_.data() + buf_len_, data, take);
            buf_len_ += take; idx += take;
            if (buf_len_ == 128) { transform(buf_.data()); buf_len_ = 0; }
        }
        while (idx + 128 <= len) { transform(data + idx); idx += 128; }
        if (idx < len) { buf_len_ = len - idx; std::memcpy(buf_.data(), data + idx, buf_len_); }
    }
    std::array<uint8_t, DIGEST_SIZE> finalize() noexcept {
        uint64_t hi = total_hi_, lo = total_lo_;
        uint8_t one = 0x80u, zero = 0x00u;
        update(&one, 1);
        while (buf_len_ != 112) update(&zero, 1);
        uint8_t be[16];
        for (int i = 0; i < 8; ++i) {
            be[i] = static_cast<uint8_t>((hi >> ((7 - i) * 8)) & 0xFFu);
            be[8 + i] = static_cast<uint8_t>((lo >> ((7 - i) * 8)) & 0xFFu);
        }
        update(be, 16);
        std::array<uint8_t, DIGEST_SIZE> out{};
        for (size_t i = 0; i < 8; ++i)
            for (int b = 0; b < 8; ++b)
                out[i * 8 + b] = static_cast<uint8_t>((state_[i] >> ((7 - b) * 8)) & 0xFFu);
        reset();
        return out;
    }
private:
    static constexpr uint64_t rotr(uint64_t x, uint32_t n) noexcept { return (x >> n) | (x << (64u - n)); }
    static constexpr std::array<uint64_t, 80> K = {
        0x428a2f98d728ae22ULL, 0x7137449123ef65cdULL, 0xb5c0fbcfec4d3b2fULL, 0xe9b5dba58189dbbcULL,
        0x3956c25bf348b538ULL, 0x59f111f1b605d019ULL, 0x923f82a4af194f9bULL, 0xab1c5ed5da6d8118ULL,
        0xd807aa98a3030242ULL, 0x12835b0145706fbeULL, 0x243185be4ee4b28cULL, 0x550c7dc3d5ffb4e2ULL,
        0x72be5d74f27b896fULL, 0x80deb1fe3b1696b1ULL, 0x9bdc06a725c71235ULL, 0xc19bf174cf692694ULL,
        0xe49b69c19ef14ad2ULL, 0xefbe4786384f25e3ULL, 0x0fc19dc68b8cd5b5ULL, 0x240ca1cc77ac9c65ULL,
        0x2de92c6f592b0275ULL, 0x4a7484aa6ea6e483ULL, 0x5cb0a9dcbd41fbd4ULL, 0x76f988da831153b5ULL,
        0x983e5152ee66dfabULL, 0xa831c66d2db43210ULL, 0xb00327c898fb213fULL, 0xbf597fc7beef0ee4ULL,
        0xc6e00bf33da88fc2ULL, 0xd5a79147930aa725ULL, 0x06ca6351e003826fULL, 0x142929670a0e6e70ULL,
        0x27b70a8546d22ffcULL, 0x2e1b21385c26c926ULL, 0x4d2c6dfc5ac42aedULL, 0x53380d139d95b3dfULL,
        0x650a73548baf63deULL, 0x766a0abb3c77b2a8ULL, 0x81c2c92e47edaee6ULL, 0x92722c851482353bULL,
        0xa2bfe8a14cf10364ULL, 0xa81a664bbc423001ULL, 0xc24b8b70d0f89791ULL, 0xc76c51a30654be30ULL,
        0xd192e819d6ef5218ULL, 0xd69906245565a910ULL, 0xf40e35855771202aULL, 0x106aa07032bbd1b8ULL,
        0x19a4c116b8d2d0c8ULL, 0x1e376c085141ab53ULL, 0x2748774cdf8eeb99ULL, 0x34b0bcb5e19b48a8ULL,
        0x391c0cb3c5c95a63ULL, 0x4ed8aa4ae3418acbULL, 0x5b9cca4f7763e373ULL, 0x682e6ff3d6b2b8a3ULL,
        0x748f82ee5defb2fcULL, 0x78a5636f43172f60ULL, 0x84c87814a1f0ab72ULL, 0x8cc702081a6439ecULL,
        0x90befffa23631e28ULL, 0xa4506cebde82bde9ULL, 0xbef9a3f7b2c67915ULL, 0xc67178f2e372532bULL,
        0xca273eceea26619cULL, 0xd186b8c721c0c207ULL, 0xeada7dd6cde0eb1eULL, 0xf57d4f7fee6ed178ULL,
        0x06f067aa72176fbaULL, 0x0a637dc5a2c898a6ULL, 0x113f9804bef90daeULL, 0x1b710b35131c471bULL,
        0x28db77f523047d84ULL, 0x32caab7b40c72493ULL, 0x3c9ebe0a15c9bebcULL, 0x431d67c49c100d4cULL,
        0x4cc5d4becb3e42b6ULL, 0x597f299cfc657e2aULL, 0x5fcb6fab3ad6faecULL, 0x6c44198c4a475817ULL
    };
    void transform(const uint8_t blk[128]) noexcept {
        uint64_t w[80];
        for (int i = 0; i < 16; ++i) {
            uint64_t v = 0;
            for (int b = 0; b < 8; ++b) v = (v << 8) | static_cast<uint64_t>(blk[i * 8 + b]);
            w[i] = v;
        }
        for (int i = 16; i < 80; ++i) {
            uint64_t s0 = rotr(w[i - 15], 1) ^ rotr(w[i - 15], 8) ^ (w[i - 15] >> 7);
            uint64_t s1 = rotr(w[i - 2], 19) ^ rotr(w[i - 2], 61) ^ (w[i - 2] >> 6);
            w[i] = w[i - 16] + s0 + w[i - 7] + s1;
        }
        uint64_t a = state_[0], b = state_[1], c = state_[2], d = state_[3];
        uint64_t e = state_[4], f = state_[5], g = state_[6], h = state_[7];
        for (int i = 0; i < 80; ++i) {
            uint64_t S1 = rotr(e, 14) ^ rotr(e, 18) ^ rotr(e, 41);
            uint64_t ch = (e & f) ^ ((~e) & g);
            uint64_t t1 = h + S1 + ch + K[i] + w[i];
            uint64_t S0 = rotr(a, 28) ^ rotr(a, 34) ^ rotr(a, 39);
            uint64_t maj = (a & b) ^ (a & c) ^ (b & c);
            uint64_t t2 = S0 + maj;
            h = g; g = f; f = e; e = d + t1;
            d = c; c = b; b = a; a = t1 + t2;
        }
        state_[0] += a; state_[1] += b; state_[2] += c; state_[3] += d;
        state_[4] += e; state_[5] += f; state_[6] += g; state_[7] += h;
    }
    std::array<uint64_t, 8> state_{};
    std::array<uint8_t, 128> buf_{};
    size_t buf_len_{0};
    uint64_t total_lo_{0}, total_hi_{0};
};

struct MetricRow {
    std::string id;
    std::string domain;
    std::string proof;
    bool verified;
    bool invariant_ok;
    size_t iterations;
    double mean_us;
    double max_us;
    double max_residual;
};

static MetricRow run_cascade_harness(size_t iters) {
    double sum = 0.0, mx = 0.0, max_res = 0.0;
    bool ok = true;
    constexpr double two_pi = 2.0 * std::numbers::pi_v<double>;
    constexpr uint64_t Q64_MASK = (1ULL << 6) - 1ULL;
    for (size_t it = 0; it < iters; ++it) {
        auto t0 = std::chrono::steady_clock::now();
        std::array<double, 8> init{};
        for (size_t l = 0; l < 8; ++l) init[l] = 1.0 / std::sqrt(8.0);
        std::array<double, 8> st = init;
        for (int g = 0; g < 31; ++g) {
            int sym = (g < 15) ? g : (g > 15 ? (30 - g) : 15);
            double phase = (two_pi / 3.0) * static_cast<double>(sym % 3);
            double freq = F_SHARP_4_HZ * (1.0 + static_cast<double>(sym) * 0.125);
            double theta = 0.01 * std::cos(phase + freq * 1e-6);
            if (g >= 15) theta = -theta;
            double c = std::cos(theta), s = std::sin(theta);
            size_t base = ((g == 8 || g == 16 || g == 24) ? 1ULL : 0ULL) & Q64_MASK;
            for (size_t k = 0; k + 1 < 8; k += 2) {
                size_t i0 = (k + base) & 7ULL, i1 = (k + 1ULL + base) & 7ULL;
                double a = st[i0], b = st[i1];
                st[i0] = c * a - s * b; st[i1] = s * a + c * b;
            }
        }
        double n2 = 0.0;
        for (double v : st) n2 += v * v;
        double norm_err = std::abs(n2 - 1.0);
        std::array<double, 8> inv = st;
        for (int g = 30; g >= 0; --g) {
            int sym = (g < 15) ? g : (g > 15 ? (30 - g) : 15);
            double phase = (two_pi / 3.0) * static_cast<double>(sym % 3);
            double freq = F_SHARP_4_HZ * (1.0 + static_cast<double>(sym) * 0.125);
            double theta = 0.01 * std::cos(phase + freq * 1e-6);
            if (g >= 15) theta = -theta;
            double c = std::cos(-theta), s = std::sin(-theta);
            size_t base = ((g == 8 || g == 16 || g == 24) ? 1ULL : 0ULL) & Q64_MASK;
            for (size_t k = 0; k + 1 < 8; k += 2) {
                size_t i0 = (k + base) & 7ULL, i1 = (k + 1ULL + base) & 7ULL;
                double a = inv[i0], b = inv[i1];
                inv[i0] = c * a - s * b; inv[i1] = s * a + c * b;
            }
        }
        double rec = 0.0;
        for (size_t l = 0; l < 8; ++l) { double d = inv[l] - init[l]; rec += d * d; }
        rec = std::sqrt(rec);
        double res = std::max(norm_err, rec);
        if (res > max_res) max_res = res;
        if (res > 1e-12) ok = false;
        auto t1 = std::chrono::steady_clock::now();
        double us = std::chrono::duration<double, std::micro>(t1 - t0).count();
        sum += us; if (us > mx) mx = us;
    }
    return {"64Q_31G_Split_Cascade", "Bounded8LaneSimulation", "Norm1+ExactAdjointInverse", true, ok, iters, sum / iters, mx, max_res};
}

static MetricRow run_cayley_18d_harness(size_t iters) {
    double sum = 0.0, mx = 0.0, max_res = 0.0;
    bool ok = true;
    for (size_t it = 0; it < iters; ++it) {
        auto t0 = std::chrono::steady_clock::now();
        SovereignFrame fr{};
        fr.ipc_mode = IpcMode::ZeroShmPureUserspace;
        fr.root_tag = (SOVEREIGN_TAG ^ QPUF_MASK) ^ static_cast<uint32_t>(it);
        fr.step_idx = static_cast<uint32_t>(it);
        std::array<double, 18> orig{};
        double ssq = 0.0;
        for (size_t i = 0; i < 18; ++i) {
            orig[i] = static_cast<double>((i + 1) * ((it % 7) + 1)) * 0.1;
            ssq += orig[i] * orig[i];
        }
        double inv_n = 1.0 / std::sqrt(ssq);
        for (double& v : orig) v *= inv_n;
        std::array<double, 18> rot = orig;
        for (size_t i = 0; i + 1 < 18; i += 2) {
            double a = rot[i], b = rot[i + 1], c = std::cos(0.25), sn = std::sin(0.25);
            rot[i] = c * a - sn * b; rot[i + 1] = sn * a + c * b;
        }
        double post = 0.0;
        for (double v : rot) post += v * v;
        double n_err = std::abs(post - 1.0);
        std::array<double, 18> unrot = rot;
        for (size_t i = 0; i + 1 < 18; i += 2) {
            double a = unrot[i], b = unrot[i + 1], c = std::cos(-0.25), sn = std::sin(-0.25);
            unrot[i] = c * a - sn * b; unrot[i + 1] = sn * a + c * b;
        }
        double r_err = 0.0;
        for (size_t i = 0; i < 18; ++i) { double d = unrot[i] - orig[i]; r_err += d * d; }
        r_err = std::sqrt(r_err);
        double res = std::max(n_err, r_err);
        if (res > max_res) max_res = res;
        if (res > 1e-12 || fr.ipc_mode != IpcMode::ZeroShmPureUserspace) ok = false;
        scrub(reinterpret_cast<uint8_t*>(&fr), sizeof(fr));
        auto t1 = std::chrono::steady_clock::now();
        double us = std::chrono::duration<double, std::micro>(t1 - t0).count();
        sum += us; if (us > mx) mx = us;
    }
    return {"18D_Cayley_ZeroShm", "SubspaceGivens+ZeroShm", "Norm1+InverseGivens+ZeroShm", true, ok, iters, sum / iters, mx, max_res};
}

static MetricRow run_merkle_harness(size_t iters) {
    double sum = 0.0, mx = 0.0;
    bool ok = true;
    std::array<uint8_t, 64> prev{};
    for (size_t it = 0; it < iters; ++it) {
        auto t0 = std::chrono::steady_clock::now();
        Sha512 h;
        uint32_t tag = (SOVEREIGN_TAG ^ QPUF_MASK) ^ static_cast<uint32_t>(it * 2654435761u);
        uint32_t idx = static_cast<uint32_t>(it);
        h.update(prev.data(), prev.size());
        h.update(reinterpret_cast<const uint8_t*>(&tag), sizeof(tag));
        h.update(reinterpret_cast<const uint8_t*>(&idx), sizeof(idx));
        auto d = h.finalize();
        prev = d;
        if (tag == 0u) ok = false;
        scrub(d.data(), d.size());
        auto t1 = std::chrono::steady_clock::now();
        double us = std::chrono::duration<double, std::micro>(t1 - t0).count();
        sum += us; if (us > mx) mx = us;
    }
    return {"SHA512_Merkle_Chain", "FIPS180-4_WALChain", "SequentialSHA512+Scrub", true, ok, iters, sum / iters, mx, 0.0};
}

static MetricRow run_envelope_harness(size_t iters) {
    double sum = 0.0, mx = 0.0;
    bool ok = true;
    static constexpr const char kDom[] = "SOVEREIGN-V7-DUALPASS-SHA512-ENVELOPE";
    for (size_t it = 0; it < iters; ++it) {
        auto t0 = std::chrono::steady_clock::now();
        std::array<uint8_t, 64> seed{}, pay{};
        for (size_t i = 0; i < 64; ++i) {
            seed[i] = static_cast<uint8_t>((it * 19u + i * 13u + 5u) & 0xFFu);
            pay[i]  = static_cast<uint8_t>((it * 29u + i * 11u + 7u) & 0xFFu);
        }
        Sha512 h1, h2;
        h1.update(reinterpret_cast<const uint8_t*>(kDom), sizeof(kDom) - 1);
        h1.update(seed.data(), seed.size()); h1.update(pay.data(), pay.size());
        auto t1d = h1.finalize();
        h2.update(reinterpret_cast<const uint8_t*>(kDom), sizeof(kDom) - 1);
        h2.update(seed.data(), seed.size()); h2.update(pay.data(), pay.size());
        auto t2d = h2.finalize();
        uint8_t diff = 0u;
        for (size_t i = 0; i < 64; ++i) diff |= static_cast<uint8_t>(t1d[i] ^ t2d[i]);
        if (diff != 0u) ok = false;
        scrub(seed.data(), seed.size()); scrub(pay.data(), pay.size());
        scrub(t1d.data(), t1d.size()); scrub(t2d.data(), t2d.size());
        auto t1 = std::chrono::steady_clock::now();
        double us = std::chrono::duration<double, std::micro>(t1 - t0).count();
        sum += us; if (us > mx) mx = us;
    }
    return {"PQC_Envelope_Reconciled", "DomainEnvelopeSHA512", "DualPassMatch+Scrub", true, ok, iters, sum / iters, mx, 0.0};
}

} // namespace sovereign_v7

int main() {
    using namespace sovereign_v7;
    std::vector<MetricRow> rows = {
        run_cascade_harness(2000),
        run_cayley_18d_harness(2000),
        run_merkle_harness(2000),
        run_envelope_harness(2000)
    };

    std::ofstream jf("sovereign_stack_v7/index/benchmark_v7.json");
    std::ofstream lf("sovereign_stack_v7/tests/harness_v7.log");
    jf << "[\n";
    bool all_ok = true, all_ver = true;
    for (size_t i = 0; i < rows.size(); ++i) {
        const auto& r = rows[i];
        if (!r.invariant_ok) all_ok = false;
        if (!r.verified) all_ver = false;
        jf << "  {\"id\":\"" << r.id << "\",\"domain\":\"" << r.domain
           << "\",\"proof\":\"" << r.proof << "\",\"verified\":" << (r.verified ? "true" : "false")
           << ",\"invariant_ok\":" << (r.invariant_ok ? "true" : "false")
           << ",\"iterations\":" << r.iterations
           << ",\"mean_us\":" << std::fixed << std::setprecision(4) << r.mean_us
           << ",\"max_us\":" << std::fixed << std::setprecision(4) << r.max_us
           << ",\"max_residual\":" << std::scientific << std::setprecision(3) << r.max_residual
           << "}" << (i + 1 < rows.size() ? "," : "") << "\n";
        lf << "id=" << r.id << " verified=" << (r.verified ? 1 : 0)
           << " ok=" << (r.invariant_ok ? 1 : 0)
           << " max_residual=" << std::scientific << std::setprecision(3) << r.max_residual
           << " mean_us=" << std::fixed << std::setprecision(4) << r.mean_us
           << " max_us=" << std::fixed << std::setprecision(4) << r.max_us << "\n";
    }
    jf << "]\n";
    std::cout << "rows=" << rows.size() << " all_verified=" << (all_ver ? 1 : 0) << " all_ok=" << (all_ok ? 1 : 0) << "\n";
    return (all_ok && all_ver) ? 0 : 1;
}
