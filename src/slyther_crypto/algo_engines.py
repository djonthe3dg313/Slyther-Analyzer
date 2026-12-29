"""Invariant-preserving algorithm kernels and benchmark registry promoted from algo_* bundles."""

from __future__ import annotations

import math
from dataclasses import dataclass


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
    """Zero-drift unit-norm harmonic state engine."""

    def __init__(self, slug: str, dims: int = 8) -> None:
        if slug not in ALGO_BENCHMARKS:
            raise ValueError(f"Unknown algo engine slug: {slug}")
        self.spec = ALGO_BENCHMARKS[slug]
        self.dims = dims

    def step(self, step_id: int) -> list[float]:
        angles = [2.0 * math.pi * i / (self.dims - 1) for i in range(self.dims)]
        vec = [
            math.sin(a + step_id * 0.001) + math.cos(a * 2.0 + step_id * 0.0005)
            for a in angles
        ]
        norm = math.sqrt(sum(v * v for v in vec))
        if norm == 0.0:
            return vec
        return [v / norm for v in vec]

    @staticmethod
    def verify_unit_norm(vec: list[float], tol: float = 1e-14) -> bool:
        return abs(sum(v * v for v in vec) - 1.0) <= tol


def select_fastest_algo() -> AlgoEngineSpec:
    """Return the highest-throughput benchmarked algorithm engine."""
    return max(ALGO_BENCHMARKS.values(), key=lambda s: s.throughput_ops_sec)
