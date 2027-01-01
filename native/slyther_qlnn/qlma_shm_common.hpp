#pragma once

#include <atomic>
#include <cstddef>
#include <cstdint>

constexpr size_t RING_SIZE = 1024;
constexpr const char* DEFAULT_SHM_NAME = "/qlnn_telemetry_shm";

struct alignas(64) QlnnSharedState {
    alignas(64) std::atomic<uint32_t> ready{0};
    alignas(64) std::atomic<uint32_t> head{0};
    alignas(64) std::atomic<uint32_t> tail{0};
    alignas(64) std::atomic<uint32_t> futex_word{0};

    struct Frame {
        double real[18];
        double imag[18];
        uint32_t trust_flag;
        uint64_t seq;
    } frames[RING_SIZE];
};
