// ============================================================================
// QLMA-Core: C++23 Zero-Copy SPSC Ring Buffer Consumer (Fixed: no placement-new wipe)
// ============================================================================

#include <atomic>
#include <cstdint>
#include <iostream>
#include <sys/mman.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>
#include <linux/futex.h>
#include <sys/syscall.h>

constexpr size_t RING_SIZE = 1024;
constexpr const char* SHM_NAME = "/qlnn_telemetry_shm";

struct alignas(64) QlnnSharedState {
    alignas(64) std::atomic<uint32_t> head;
    alignas(64) std::atomic<uint32_t> tail;
    alignas(64) std::atomic<uint32_t> futex_word;

    struct Frame {
        double real[18];
        double imag[18];
        uint32_t trust_flag;
    } frames[RING_SIZE];
};

void futex_wait_cross_process(std::atomic<uint32_t>* futex_word, uint32_t expected_val) {
    syscall(SYS_futex, futex_word, FUTEX_WAIT, expected_val, nullptr, nullptr, 0);
}

int main() {
    int fd = shm_open(SHM_NAME, O_RDWR, 0660);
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
    uint32_t local_tail = shm->tail.load(std::memory_order_relaxed);

    std::cout << "[QLMA-CONSUMER] Zero-copy worker initialized. Awaiting SPSC frames...\n";

    while (true) {
        uint32_t current_head = shm->head.load(std::memory_order_acquire);

        if (local_tail == current_head) {
            shm->futex_word.store(1, std::memory_order_release);
            current_head = shm->head.load(std::memory_order_acquire);
            if (local_tail == current_head) {
                futex_wait_cross_process(&shm->futex_word, 1);
            }
            continue;
        }

        while (local_tail != current_head) {
            const auto& frame = shm->frames[local_tail];
            (void)frame.trust_flag;
            local_tail = (local_tail + 1) % RING_SIZE;
        }

        shm->tail.store(local_tail, std::memory_order_release);
    }

    return 0;
}
