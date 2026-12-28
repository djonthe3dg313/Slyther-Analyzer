#include "puf_qpuf_complete_d4_360.hpp"
#include <cassert>
#include <cstdio>

int main() {
    using namespace core_puf_v7;

    std::array<std::array<std::array<std::uint8_t, 3>, 16>, 16> obv{};
    std::array<std::array<std::array<std::uint8_t, 3>, 16>, 16> rev{};
    for (std::size_t y = 0; y < 16; ++y) {
        for (std::size_t x = 0; x < 16; ++x) {
            obv[y][x] = {24, 24, 24};
            rev[y][x] = {24, 24, 24};
        }
    }
    for (std::size_t k = 2; k < 14; ++k) {
        obv[k][k][0] = 235;
        rev[k][15 - k][1] = 220;
        rev[k][7][2] = 205;
    }

    const auto rep = run_complete_d4_360<16>(obv, rev, 25.0f);
    assert(rep.scan_flags == SCAN_COMPLETE_FLAG);
    assert(rep.d4_symmetries_swept == 8U);
    assert(rep.total_states_evaluated == 1814400U);

    std::printf(
        "[PASS] C++23 v7 Complete D4+360 Exhaustive Engine verified: %u states | d4=%u | az=%u deg | peak=%.2f\n",
        rep.total_states_evaluated, rep.best_d4_idx, rep.best_azimuth_deg, rep.best_peak_response
    );
    return 0;
}
