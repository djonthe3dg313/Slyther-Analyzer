// ============================================================================
// QLMA-Core: C++23 Zero-Copy SPSC Ring Buffer Producer (for live /dev/shm soak)
// ============================================================================

#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <iostream>
#include <linux/futex.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <thread>
#include <unistd.h>

#include "qlma_shm_common.hpp"

static void futex_wake_cross_process(std::atomic<uint32_t>* futex_word) {
    syscall(SYS_futex, futex_word, FUTEX_WAKE, 1, nullptr, nullptr, 0);
}

int main(int argc, char** argv) {
    uint64_t total_frames = 100'000;
    const char* shm_name = DEFAULT_SHM_NAME;

    for (int i = 1; i < argc; ++i) {
        if (std::strcmp(argv[i], "--frames") == 0 && i + 1 < argc) {
            total_frames = std::strtoull(argv[++i], nullptr, 10);
        } else if (std::strcmp(argv[i], "--shm-name") == 0 && i + 1 < argc) {
            shm_name = argv[++i];
        }
    }

    int fd = shm_open(shm_name, O_CREAT | O_RDWR, 0660);
    if (fd == -1) {
        perror("shm_open");
        return 1;
    }
    if (ftruncate(fd, sizeof(QlnnSharedState)) != 0) {
        perror("ftruncate");
        close(fd);
        return 1;
    }

    void* ptr = mmap(nullptr, sizeof(QlnnSharedState), PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (ptr == MAP_FAILED) {
        perror("mmap");
        close(fd);
        return 1;
    }

    auto* shm = new (ptr) QlnnSharedState();
    shm->ready.store(1, std::memory_order_release);
    std::atomic_thread_fence(std::memory_order_seq_cst);

    auto t0 = std::chrono::steady_clock::now();
    uint32_t local_head = 0;

    for (uint64_t seq = 1; seq <= total_frames; ++seq) {
        uint32_t next_head = (local_head + 1) % RING_SIZE;
        while (next_head == shm->tail.load(std::memory_order_acquire)) {
            std::this_thread::yield();
        }

        auto& f = shm->frames[local_head];
        for (int d = 0; d < 18; ++d) {
            f.real[d] = 0.23570226039551584; // 1 / sqrt(18)
            f.imag[d] = 0.0;
        }
        f.trust_flag = static_cast<uint32_t>(seq & 1ULL);
        f.seq = seq;

        local_head = next_head;
        shm->head.store(local_head, std::memory_order_seq_cst);

        if (shm->futex_word.exchange(0, std::memory_order_seq_cst) == 1) {
            futex_wake_cross_process(&shm->futex_word);
        }
    }

    while (shm->tail.load(std::memory_order_acquire) != local_head) {
        if (shm->futex_word.exchange(0, std::memory_order_seq_cst) == 1) {
            futex_wake_cross_process(&shm->futex_word);
        }
        std::this_thread::yield();
    }

    auto t1 = std::chrono::steady_clock::now();
    double sec = std::chrono::duration<double>(t1 - t0).count();
    double mops = (static_cast<double>(total_frames) / sec) / 1e6;

    std::cout << "[QLMA-PRODUCER] Streamed " << total_frames << " 18D frames in "
              << sec << " s (" << mops << " Mframes/sec)\n";

    munmap(ptr, sizeof(QlnnSharedState));
    close(fd);
    return 0;
}
