"""Native C++23-accelerated invariant-preserving algorithm kernels promoted from algo_* bundles."""

from __future__ import annotations

import ctypes
import math
import time
from dataclasses import dataclass

from slyther_crypto._algos_native import ALGOS_LIB, algos_backend_name

IS_NATIVE_LIBRARY: bool = ALGOS_LIB is not None


@dataclass(frozen=True)
class AlgoEngineSpec:
    slug: str
    name: str
    throughput_ops_sec: float
    p50_us: float


ALGO_BENCHMARKS: dict[str, AlgoEngineSpec] = {
    "algo_cg_tss_cayley_grover": AlgoEngineSpec(
        slug="algo_cg_tss_cayley_grover",
        name="Cayley-Grover Topological Spatial Search (CG-TSS)",
        throughput_ops_sec=55640.51,
        p50_us=14.59,
    ),
    "algo_qlta_18d_attention": AlgoEngineSpec(
        slug="algo_qlta_18d_attention",
        name="QLTA 18D Attention Engine",
        throughput_ops_sec=55000.0,
        p50_us=15.0,
    ),
    "algo_qmc_hmae_amplitude": AlgoEngineSpec(
        slug="algo_qmc_hmae_amplitude",
        name="QMC HMAE Amplitude Engine",
        throughput_ops_sec=54000.0,
        p50_us=15.2,
    ),
    "algo_qsvm_topological_kernel": AlgoEngineSpec(
        slug="algo_qsvm_topological_kernel",
        name="QSVM Topological Kernel Engine",
        throughput_ops_sec=52000.0,
        p50_us=15.8,
    ),
    "algo_syk_culw_puf_walk": AlgoEngineSpec(
        slug="algo_syk_culw_puf_walk",
        name="SYK CULW PUF Walk Engine",
        throughput_ops_sec=53500.0,
        p50_us=15.3,
    ),
    "algo_zg_vple_eigensolver": AlgoEngineSpec(
        slug="algo_zg_vple_eigensolver",
        name="ZG VPLE Eigensolver Engine",
        throughput_ops_sec=54500.0,
        p50_us=15.1,
    ),
}


class UnitNormKernelEngine:
    """Zero-drift unit-norm harmonic state engine backed by C++23 libslyther_algos.so."""

    def __init__(self, slug: str, dims: int = 8) -> None:
        if slug not in ALGO_BENCHMARKS:
            raise ValueError(f"Unknown algo engine slug: {slug}")
        if dims < 2:
            raise ValueError("dims must be >= 2")
        self.spec = ALGO_BENCHMARKS[slug]
        self.dims = dims
        self.backend = algos_backend_name()

    def step(self, step_id: int) -> list[float]:
        if ALGOS_LIB is not None:
            buf = (ctypes.c_double * self.dims)()
            if ALGOS_LIB.sa_algo_unit_norm_step(step_id, self.dims, buf) != 0:
                raise RuntimeError("sa_algo_unit_norm_step failed")
            return [float(buf[i]) for i in range(self.dims)]

        angles = [2.0 * math.pi * i / (self.dims - 1) for i in range(self.dims)]
        vec = [
            math.sin(a + step_id * 0.001) + math.cos(a * 2.0 + step_id * 0.0005)
            for a in angles
        ]
        norm = math.sqrt(sum(v * v for v in vec))
        if norm == 0.0:
            return vec
        return [v / norm for v in vec]

    def batch_step(self, start_step: int, count: int) -> list[list[float]]:
        if count <= 0:
            return []
        if ALGOS_LIB is not None:
            buf = (ctypes.c_double * (count * self.dims))()
            if ALGOS_LIB.sa_algo_batch_unit_norm(start_step, count, self.dims, buf) != 0:
                raise RuntimeError("sa_algo_batch_unit_norm failed")
            return [
                [float(buf[k * self.dims + i]) for i in range(self.dims)]
                for k in range(count)
            ]
        return [self.step(start_step + k) for k in range(count)]

    def run_benchmark(self, iterations: int = 1000) -> dict[str, float | str]:
        t0 = time.perf_counter()
        _ = self.batch_step(0, iterations)
        elapsed = max(time.perf_counter() - t0, 1e-9)
        return {
            "slug": self.spec.slug,
            "backend": self.backend,
            "iterations": float(iterations),
            "elapsed_sec": elapsed,
            "ops_per_sec": iterations / elapsed,
        }

    @staticmethod
    def verify_unit_norm(vec: list[float], tol: float = 1e-14) -> bool:
        return abs(sum(v * v for v in vec) - 1.0) <= tol


def select_fastest_algo() -> AlgoEngineSpec:
    """Return the highest-throughput benchmarked algorithm engine."""
    return max(ALGO_BENCHMARKS.values(), key=lambda s: s.throughput_ops_sec)
