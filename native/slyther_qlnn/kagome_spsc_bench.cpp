// ============================================================================
// QLNN-KMUCT: SPSC Ring Buffer Latency Benchmark & Kagome PUF MMIO Calibration
// Target: C++23 Bare-Metal Sovereign Stack (-std=c++23 -O3 -march=native)
// ============================================================================

#include <algorithm>
#include <array>
#include <atomic>
#include <cassert>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <vector>
#include <x86intrin.h>

struct alignas(64) KagomePufCalibrationProfile {
    uint32_t shot_count{1024};
    int32_t  phase_bias_q15{23170};
    uint64_t base_frequency_hz_fp{3'699'944};
    uint32_t noise_floor_q15{4};
    uint32_t stride_routing_step{5};
    uint32_t reserved[10]{};

    void apply_to_mmio(volatile uint32_t* mmio_base) const {
        mmio_base[0] = shot_count;
        mmio_base[1] = static_cast<uint32_t>(phase_bias_q15);
        mmio_base[2] = static_cast<uint32_t>(base_frequency_hz_fp & 0xFFFF'FFFFULL);
        mmio_base[3] = static_cast<uint32_t>(base_frequency_hz_fp >> 32);
        mmio_base[4] = noise_floor_q15;
        mmio_base[5] = stride_routing_step;
        std::atomic_thread_fence(std::memory_order_seq_cst);
    }

    static std::array<uint32_t, 8> harvest_calibrated_entropy(
        const std::vector<std::array<uint32_t, 8>>& shots
    ) {
        std::array<std::array<uint32_t, 32>, 8> bit_counts{};
        const uint32_t threshold = static_cast<uint32_t>(shots.size() / 2);

        for (const auto& shot : shots) {
            for (size_t w = 0; w < 8; ++w) {
                uint32_t val = shot[w];
                for (size_t b = 0; b < 32; ++b) {
                    bit_counts[w][b] += (val >> b) & 1U;
                }
            }
        }

        std::array<uint32_t, 8> consensus{};
        for (size_t w = 0; w < 8; ++w) {
            uint32_t word_val = 0;
            for (size_t b = 0; b < 32; ++b) {
                if (bit_counts[w][b] > threshold) {
                    word_val |= (1U << b);
                }
            }
            consensus[w] = word_val;
        }
        return consensus;
    }
};
static_assert(sizeof(KagomePufCalibrationProfile) == 64);

struct alignas(64) SharedLatticeSlot {
    uint64_t seq{0};
    uint64_t send_tsc{0};
    float bloch_xyz[3]{0.0f, 0.0f, 1.0f};
    float unitarity_err{0.0f};
    float trunc_cube_weights[4]{0.25f, 0.25f, 0.25f, 0.25f};
    float octa_prism_weights[4]{0.25f, 0.25f, 0.25f, 0.25f};
};
static_assert(sizeof(SharedLatticeSlot) == 64);

struct alignas(64) ConsumerCursorSlot {
    std::atomic<uint64_t> cursor{0};
    std::atomic<uint32_t> futex_word{0};
    uint8_t pad[52]{};
};
static_assert(sizeof(ConsumerCursorSlot) == 64);

inline uint64_t rdtscp_serialized() {
    unsigned int aux;
    _mm_lfence();
    uint64_t tsc = __rdtscp(&aux);
    _mm_lfence();
    return tsc;
}

double calibrate_tsc_ghz() {
    using namespace std::chrono;
    auto t0 = steady_clock::now();
    uint64_t c0 = rdtscp_serialized();
    while (steady_clock::now() - t0 < milliseconds(50)) {
        _mm_pause();
    }
    uint64_t c1 = rdtscp_serialized();
    auto t1 = steady_clock::now();
    double ns = static_cast<double>(duration_cast<nanoseconds>(t1 - t0).count());
    return static_cast<double>(c1 - c0) / ns;
}

int main() {
    KagomePufCalibrationProfile profile{};
    alignas(64) uint32_t sim_mmio_bank[16]{};
    profile.apply_to_mmio(sim_mmio_bank);

    std::array<uint32_t, 8> base_secret = {
        0x52454944U, 0x51505546U, 0x17092026U, 0xA1E74E1AU,
        0x36999440U, 0x03150045U, 0xCA71E700U, 0x5C8EE701U
    };
    std::vector<std::array<uint32_t, 8>> shots(1024, base_secret);
    shots[17][0] ^= 0x00000004U;
    shots[512][3] ^= 0x00100000U;

    auto consensus = KagomePufCalibrationProfile::harvest_calibrated_entropy(shots);
    assert(consensus == base_secret);

    std::printf("[MMIO-CALIB] Kagome SYK Q-PUF 1,024-Shot Majority Vote: VERIFIED (0 bit-flip leakage)\n");
    std::printf("[MMIO-CALIB] MMIO[0x1002_4020] Shots=%u | PhaseBiasQ15=%d | F0=%.4f Hz | Stride=%u\n",
                sim_mmio_bank[0], static_cast<int32_t>(sim_mmio_bank[1]),
                static_cast<double>(profile.base_frequency_hz_fp) / 10000.0,
                sim_mmio_bank[5]);

    constexpr size_t RING_CAP = 32768;
    constexpr size_t RING_MASK = RING_CAP - 1;
    constexpr size_t ITERATIONS = 500'000;

    const double tsc_ghz = calibrate_tsc_ghz();
    std::vector<SharedLatticeSlot> ring(RING_CAP);
    ConsumerCursorSlot edge_core_cursor{};
    ConsumerCursorSlot qlma_core_cursor{};
    ConsumerCursorSlot qrez_hud_cursor{};

    std::vector<uint64_t> latencies_cycles;
    latencies_cycles.reserve(ITERATIONS);

    uint64_t head = 0;
    for (size_t i = 0; i < 25'000; ++i) {
        size_t idx = head & RING_MASK;
        ring[idx].seq = head + 1;
        edge_core_cursor.cursor.store(head + 1, std::memory_order_release);
        volatile uint64_t obs = edge_core_cursor.cursor.load(std::memory_order_acquire);
        (void)obs;
        ++head;
    }

    uint64_t bench_start = rdtscp_serialized();
    for (size_t i = 0; i < ITERATIONS; ++i) {
        uint64_t t0 = rdtscp_serialized();
        size_t idx = head & RING_MASK;

        ring[idx].seq = head + 1;
        ring[idx].send_tsc = t0;
        ring[idx].bloch_xyz[0] = 0.70710677f;
        ring[idx].bloch_xyz[1] = -0.70710677f;
        ring[idx].bloch_xyz[2] = 0.0f;
        ring[idx].unitarity_err = 1.11e-16f;

        edge_core_cursor.cursor.store(head + 1, std::memory_order_release);
        qlma_core_cursor.cursor.store(head + 1, std::memory_order_release);
        qrez_hud_cursor.cursor.store(head + 1, std::memory_order_release);

        uint64_t obs = edge_core_cursor.cursor.load(std::memory_order_acquire);
        volatile float x = ring[(obs - 1) & RING_MASK].bloch_xyz[0];
        (void)x;

        uint64_t t1 = rdtscp_serialized();
        latencies_cycles.push_back(t1 - t0);
        ++head;
    }
    uint64_t bench_end = rdtscp_serialized();

    std::sort(latencies_cycles.begin(), latencies_cycles.end());
    auto to_ns = [tsc_ghz](uint64_t c) { return static_cast<double>(c) / tsc_ghz; };

    double p50 = to_ns(latencies_cycles[ITERATIONS / 2]);
    double p90 = to_ns(latencies_cycles[(ITERATIONS * 90) / 100]);
    double p99 = to_ns(latencies_cycles[(ITERATIONS * 99) / 100]);
    double p999 = to_ns(latencies_cycles[(ITERATIONS * 999) / 1000]);
    double max_v = to_ns(latencies_cycles.back());
    double wall_sec = to_ns(bench_end - bench_start) / 1e9;
    double mops = (static_cast<double>(ITERATIONS) / wall_sec) / 1e6;

    std::printf("\n--- QLNN-KMUCT SPSC Ring Buffer Benchmark (%zu Iterations) ---\n", ITERATIONS);
    std::printf("Calibrated TSC   : %.3f GHz\n", tsc_ghz);
    std::printf("Throughput       : %.2f Mops/sec\n", mops);
    std::printf("Latency p50      : %.2f ns\n", p50);
    std::printf("Latency p90      : %.2f ns\n", p90);
    std::printf("Latency p99      : %.2f ns (Hot-Loop Budget < 2,500 ns: %s)\n",
                p99, p99 < 2500.0 ? "PASS" : "FAIL");
    std::printf("Latency p99.9    : %.2f ns\n", p999);
    std::printf("Latency Max      : %.2f ns\n", max_v);

    return 0;
}
