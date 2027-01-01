// ============================================================================
// QLMA-Core: C++23 Zero-Copy SPSC Ring Buffer Consumer (Fixed: no placement-new wipe)
// ============================================================================

#include <atomic>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <iostream>
#include <linux/futex.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

#include "qlma_shm_common.hpp"

void futex_wait_cross_process(std::atomic<uint32_t>* futex_word, uint32_t expected_val) {
    syscall(SYS_futex, futex_word, FUTEX_WAIT, expected_val, nullptr, nullptr, 0);
}

int main(int argc, char** argv) {
    uint64_t max_frames = 0; // 0 = run indefinitely
    const char* shm_name = DEFAULT_SHM_NAME;

    for (int i = 1; i < argc; ++i) {
        if (std::strcmp(argv[i], "--max-frames") == 0 && i + 1 < argc) {
            max_frames = std::strtoull(argv[++i], nullptr, 10);
        } else if (std::strcmp(argv[i], "--shm-name") == 0 && i + 1 < argc) {
            shm_name = argv[++i];
        }
    }

    int fd = -1;
    for (int attempt = 0; attempt < 100; ++attempt) {
        fd = shm_open(shm_name, O_RDWR, 0660);
        if (fd != -1) break;
        usleep(10'000);
    }
    if (fd == -1) {
        std::cerr << "[FATAL] shm_open failed. Is the producer running?\n";
        return 1;
    }

    void* ptr = mmap(nullptr, sizeof(QlnnSharedState), PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (ptr == MAP_FAILED) {
        perror("mmap failed");
        close(fd);
        return 1;
    }

    // Cast existing shared memory instead of placement-new so producer state is preserved
    auto* shm = reinterpret_cast<QlnnSharedState*>(ptr);
    while (shm->ready.load(std::memory_order_acquire) != 1) {
        usleep(100);
    }
    uint32_t local_tail = shm->tail.load(std::memory_order_relaxed);
    uint64_t consumed = 0;
    uint64_t trusted_count = 0;
    uint64_t untrusted_count = 0;
    uint64_t seq_errors = 0;

    std::cout << "[QLMA-CONSUMER] Zero-copy worker initialized. Awaiting SPSC frames...\n";

    while (max_frames == 0 || consumed < max_frames) {
        uint32_t current_head = shm->head.load(std::memory_order_acquire);

        if (local_tail == current_head) {
            shm->futex_word.store(1, std::memory_order_seq_cst);
            current_head = shm->head.load(std::memory_order_seq_cst);
            if (local_tail == current_head) {
                futex_wait_cross_process(&shm->futex_word, 1);
            }
            continue;
        }

        while (local_tail != current_head) {
            const auto& frame = shm->frames[local_tail];
            ++consumed;
            if (frame.seq != 0 && frame.seq != consumed) {
                ++seq_errors;
            }
            if (frame.trust_flag == 1) {
                ++trusted_count;
            } else {
                ++untrusted_count;
            }
            local_tail = (local_tail + 1) % RING_SIZE;
            if (max_frames > 0 && consumed >= max_frames) {
                break;
            }
        }

        shm->tail.store(local_tail, std::memory_order_release);
    }

    std::cout << "[QLMA-CONSUMER] Drained " << consumed << " frames (trusted="
              << trusted_count << ", untrusted=" << untrusted_count
              << ", seq_errors=" << seq_errors << ")\n";

    munmap(ptr, sizeof(QlnnSharedState));
    close(fd);
    return seq_errors == 0 ? 0 : 2;
}
