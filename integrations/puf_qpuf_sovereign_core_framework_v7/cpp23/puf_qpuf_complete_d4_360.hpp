#pragma once
// ============================================================================
// Core Framework v7 C++23: Complete Exhaustive Transformation Space
// 2 Faces x 8 Full D4 Symmetries x 3 Polarities x 3 Directions
// x 5 Handheld Eye-View Lighting Circumstances x 7 Spectrum Bands x 360 Deg
// = 1,814,400 States / Artifact (Zero /dev/shm | Zero Futex | alignas(64))
// ============================================================================

#include <algorithm>
#include <array>
#include <cmath>
#include <cstdint>
#include <numbers>

namespace core_puf_v7 {

inline constexpr std::uint32_t SCAN_COMPLETE_FLAG = 0x0000'0001U;

struct LightingCircumstance {
    float cos_elev;
    float sin_elev;
    float f0;
    float pol_gain;
    float hz;
    float hxy;
};

struct alignas(64) CompleteD4Report {
    std::uint32_t scan_flags{SCAN_COMPLETE_FLAG};
    std::uint32_t d4_symmetries_swept{8};
    std::uint32_t azimuth_degrees_swept{360};
    std::uint32_t total_states_evaluated{0};
    std::uint32_t best_azimuth_deg{1};
    std::uint32_t best_d4_idx{0};
    std::uint32_t obverse_trace_pixels{0};
    std::uint32_t reverse_trace_pixels{0};
    float best_peak_response{0.0f};
    float best_mean_response{0.0f};
    float eye_distance_cm{25.0f};
    std::uint32_t reserved{0};
};
static_assert(alignof(CompleteD4Report) == 64, "64-byte alignment required");

inline std::array<LightingCircumstance, 5> make_lighting_table() noexcept {
    constexpr std::array<float, 5> elevs = {85.0f, 15.0f, 55.0f, 45.0f, 8.0f};
    constexpr std::array<float, 5> f0s   = {0.08f, 0.22f, 0.05f, 0.02f, 0.35f};
    constexpr std::array<float, 5> gains = {1.00f, 1.15f, 0.90f, 1.25f, 1.10f};
    std::array<LightingCircumstance, 5> tbl{};
    for (std::size_t i = 0; i < 5; ++i) {
        const float r = elevs[i] * static_cast<float>(std::numbers::pi / 180.0);
        const float ce = std::cos(r);
        const float se = std::sin(r);
        const float hlen = std::sqrt(ce * ce + (se + 1.0f) * (se + 1.0f));
        tbl[i] = LightingCircumstance{ce, se, f0s[i], gains[i], (se + 1.0f) / hlen, ce / hlen};
    }
    return tbl;
}

// Square N x N complete D4 group indexing (covers all 8 rigid 2D symmetries)
template <std::size_t N>
[[nodiscard]] inline CompleteD4Report run_complete_d4_360(
    const std::array<std::array<std::array<std::uint8_t, 3>, N>, N>& obverse,
    const std::array<std::array<std::array<std::uint8_t, 3>, N>, N>& reverse,
    float eye_distance_cm = 25.0f) noexcept {

    const float dist = std::clamp(eye_distance_cm, 10.0f, 60.0f);
    const float dist_atten = (25.0f / dist) * (25.0f / dist);
    const auto lights = make_lighting_table();

    std::array<float, 360> cos_lut{};
    std::array<float, 360> sin_lut{};
    for (std::size_t d = 0; d < 360; ++d) {
        const double rad = static_cast<double>(d + 1) * (std::numbers::pi / 180.0);
        cos_lut[d] = static_cast<float>(std::cos(rad));
        sin_lut[d] = static_cast<float>(std::sin(rad));
    }

    CompleteD4Report out{};
    out.eye_distance_cm = dist;

    std::array<std::array<float, N>, N> plane{};
    std::array<std::array<float, N>, N> gx{};
    std::array<std::array<float, N>, N> gy{};
    std::array<std::array<float, N>, N> nx{};
    std::array<std::array<float, N>, N> ny{};
    std::array<std::array<float, N>, N> nz{};

    for (std::uint32_t face = 0; face < 2; ++face) {
        const auto& img = (face == 0U) ? obverse : reverse;
        for (std::uint32_t band = 0; band < 7; ++band) {
            for (std::uint32_t d4 = 0; d4 < 8; ++d4) {
                for (std::uint32_t pol = 0; pol < 3; ++pol) {
                    for (std::size_t y = 0; y < N; ++y) {
                        for (std::size_t x = 0; x < N; ++x) {
                            std::size_t sy = y, sx = x;
                            switch (d4) {
                                case 0: sy = y;         sx = x;         break; // IDENTITY
                                case 1: sy = N - 1 - x; sx = y;         break; // ROT90
                                case 2: sy = N - 1 - y; sx = N - 1 - x; break; // ROT180 / FLIP+MIRROR
                                case 3: sy = x;         sx = N - 1 - y; break; // ROT270
                                case 4: sy = y;         sx = N - 1 - x; break; // MIRROR_H
                                case 5: sy = N - 1 - y; sx = x;         break; // FLIP_V
                                case 6: sy = x;         sx = y;         break; // TRANSPOSE_MAIN
                                default: sy = N - 1 - x; sx = N - 1 - y; break; // TRANSPOSE_ANTI
                            }
                            const float r = static_cast<float>(img[sy][sx][0]);
                            const float g = static_cast<float>(img[sy][sx][1]);
                            const float b = static_cast<float>(img[sy][sx][2]);
                            float v = 0.0f;
                            switch (band) {
                                case 0: v = std::clamp(1.15f * b - 0.15f * r, 0.0f, 255.0f); break;
                                case 1: v = b; break;
                                case 2: v = g; break;
                                case 3: v = r; break;
                                case 4: v = 0.299f * r + 0.587f * g + 0.114f * b; break;
                                case 5: v = std::clamp(0.80f * r + 0.20f * g, 0.0f, 255.0f); break;
                                default: {
                                    const float uv = std::clamp(1.15f * b - 0.15f * r, 0.0f, 255.0f);
                                    const float nir = std::clamp(0.80f * r + 0.20f * g, 0.0f, 255.0f);
                                    v = std::clamp(std::abs(nir - uv) + 0.35f * std::abs(r - g), 0.0f, 255.0f);
                                    break;
                                }
                            }
                            if (pol == 1U) v = 255.0f - v;
                            else if (pol == 2U) v = std::clamp(std::abs(v - 127.5f) * 2.0f, 0.0f, 255.0f);
                            plane[y][x] = v;
                        }
                    }

                    std::uint32_t traces = 0U;
                    for (std::size_t y = 0; y < N; ++y) {
                        const std::size_t ym = (y > 0) ? (y - 1) : 0;
                        const std::size_t yp = (y + 1 < N) ? (y + 1) : (N - 1);
                        for (std::size_t x = 0; x < N; ++x) {
                            const std::size_t xm = (x > 0) ? (x - 1) : 0;
                            const std::size_t xp = (x + 1 < N) ? (x + 1) : (N - 1);
                            const float dx = 0.5f * (plane[y][xp] - plane[y][xm]);
                            const float dy = 0.5f * (plane[yp][x] - plane[ym][x]);
                            gx[y][x] = dx;
                            gy[y][x] = dy;
                            const float inv_n = 1.0f / std::sqrt(dx * dx + dy * dy + 1.0f);
                            nx[y][x] = -dx * inv_n;
                            ny[y][x] = -dy * inv_n;
                            nz[y][x] = inv_n;
                            if (band == 4U && d4 == 0U && pol == 0U && std::hypot(dx, dy) >= 25.0f) {
                                ++traces;
                            }
                        }
                    }
                    if (band == 4U && d4 == 0U && pol == 0U) {
                        if (face == 0U) out.obverse_trace_pixels = traces;
                        else out.reverse_trace_pixels = traces;
                    }

                    for (std::size_t l = 0; l < 5; ++l) {
                        const auto& lc = lights[l];
                        const float fresnel = lc.f0 + (1.0f - lc.f0) * std::pow(1.0f - lc.sin_elev, 5.0f);
                        const float scale = dist_atten * lc.pol_gain;
                        for (std::uint32_t dir = 0; dir < 3; ++dir) {
                            for (std::size_t d = 0; d < 360; ++d) {
                                const float c = cos_lut[d];
                                const float s = sin_lut[d];
                                float sum = 0.0f;
                                float peak = 0.0f;
                                for (std::size_t y = 0; y < N; ++y) {
                                    for (std::size_t x = 0; x < N; ++x) {
                                        float dot_xy = nx[y][x] * c + ny[y][x] * s;
                                        float gr = gx[y][x] * c + gy[y][x] * s;
                                        if (dir == 1U) { dot_xy = -dot_xy; gr = -gr; }
                                        else if (dir == 2U) { dot_xy = std::abs(dot_xy); gr = std::abs(gr); }
                                        const float ndotl = std::max(0.0f, dot_xy * lc.cos_elev + nz[y][x] * lc.sin_elev);
                                        const float ndoth = std::max(0.0f, dot_xy * lc.hxy + nz[y][x] * lc.hz);
                                        const float ndoth2 = ndoth * ndoth;
                                        const float spec = fresnel * (ndoth2 * ndoth2);
                                        const float raking = std::max(0.0f, gr) * lc.cos_elev;
                                        const float resp = scale * (raking + 35.0f * spec + 12.0f * ndotl);
                                        sum += resp;
                                        if (resp > peak) peak = resp;
                                    }
                                }
                                out.total_states_evaluated += 1U;
                                if (peak > out.best_peak_response) {
                                    out.best_peak_response = peak;
                                    out.best_mean_response = sum / static_cast<float>(N * N);
                                    out.best_azimuth_deg = static_cast<std::uint32_t>(d + 1);
                                    out.best_d4_idx = d4;
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    return out;
}

} // namespace core_puf_v7
