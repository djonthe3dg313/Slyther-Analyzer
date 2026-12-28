#!/usr/bin/env python3
"""
Core Framework v7:
Complete Exhaustive Transformation Engine (1,814,400 States / Artifact):
  - Faces (2): OBVERSE, REVERSE
  - Full Dihedral Group D4 (8 exact 2D rigid symmetries covering every
    named & unnamed combination of flip, mirror, rotate, and transpose):
      D4_IDENTITY, D4_ROT90, D4_ROT180_FLIP_MIRROR, D4_ROT270,
      D4_MIRROR_H, D4_FLIP_V, D4_TRANSPOSE_MAIN, D4_TRANSPOSE_ANTI
  - Photometric Polarities (3):
      NORMAL, INVERTED, MIDTONE_FOLDED (reveals subtle mid-gray annealing/die edges)
  - Sweep Directions (3):
      FORWARD, REVERSE, BIDIRECTIONAL_FOLD
  - Handheld Eye-View Lighting Circumstances (5):
      COAXIAL_DIRECT, RAKING_OBLIQUE, RING_DIFFUSE, CROSS_POLARIZED, AMBIENT_GRAZING
  - Lighting Spectrum Bands (7):
      UV_365NM, BLUE_450NM, GREEN_532NM, RED_635NM, VIS_BROAD_400_700NM,
      NIR_850NM, DIFF_SPECTRUM_UV_NIR_OXIDE
  - Continuous 1°–360° Azimuthal & Rotational Sweep (360)

Explicitly includes:
  - Reverse Mirror Inverted (REVERSE + D4_MIRROR_H + INVERTED + REVERSE)
  - Flipped Mirror Reversed (D4_ROT180_FLIP_MIRROR + REVERSE)
  - Every other named and unnamed D4 x Polarity x Direction x Lighting x Spectrum x 360° combination.

Zero /dev/shm | Zero Sockets | Zero Cloud/DNS | Zero BLAKE3 | Zero 0xDEADBEEF
"""

from __future__ import annotations

import hashlib
import json
import math
import sqlite3
import sys
import time
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import numpy as np

# Enforce air-gapped zero-socket runtime
sys.modules["socket"] = None  # type: ignore[assignment]

BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
BASE58_MAP = {ch: idx for idx, ch in enumerate(BASE58_ALPHABET)}

FACES = ("OBVERSE", "REVERSE")
D4_SYMMETRIES = (
    "D4_IDENTITY",
    "D4_ROT90",
    "D4_ROT180_FLIP_MIRROR",
    "D4_ROT270",
    "D4_MIRROR_H",
    "D4_FLIP_V",
    "D4_TRANSPOSE_MAIN",
    "D4_TRANSPOSE_ANTI",
)
POLARITIES = ("NORMAL", "INVERTED", "MIDTONE_FOLDED")
DIRECTIONS = ("FORWARD", "REVERSE", "BIDIRECTIONAL_FOLD")

LIGHTING_CIRCUMSTANCES: Dict[str, Tuple[float, float, float, float]] = {
    "COAXIAL_DIRECT":  (85.0, 0.08, 32.0, 1.00),
    "RAKING_OBLIQUE":  (15.0, 0.22, 16.0, 1.15),
    "RING_DIFFUSE":    (55.0, 0.05,  8.0, 0.90),
    "CROSS_POLARIZED": (45.0, 0.02,  4.0, 1.25),
    "AMBIENT_GRAZING": ( 8.0, 0.35, 24.0, 1.10),
}

SPECTRUM_BANDS = (
    "UV_365NM",
    "BLUE_450NM",
    "GREEN_532NM",
    "RED_635NM",
    "VIS_BROAD_400_700NM",
    "NIR_850NM",
    "DIFF_SPECTRUM_UV_NIR_OXIDE",
)


class CryptoClassification(str, Enum):
    CRYPTO_KEY_AND_QPUF_VERIFIED = "CRYPTO_KEY_AND_QPUF_VERIFIED"
    PHYSICAL_PCB_GEOMETRY_SCANNED = "PHYSICAL_PCB_GEOMETRY_SCANNED"
    ANNEAL_REKEY_STATE_SCANNED = "ANNEAL_REKEY_STATE_SCANNED"
    SEAL_BREACH_FORENSIC_SCANNED = "SEAL_BREACH_FORENSIC_SCANNED"
    PUF_DRIFT_SCANNED = "PUF_DRIFT_SCANNED"


@dataclass(frozen=True)
class ArtifactObservation:
    artifact_id: str
    ocr_text: str
    pcb_geometry_present: bool
    eye_distance_cm: float = 25.0
    die_variations: List[str] = field(default_factory=list)
    dye_variations: List[str] = field(default_factory=list)
    laser_etched_base58_candidates: List[str] = field(default_factory=list)
    verified_2d_code_payload: Optional[str] = None
    verified_2d_code_type: Optional[str] = None


def sha512_hex(data: bytes) -> str:
    return hashlib.sha512(data).hexdigest()


def double_sha256(data: bytes) -> bytes:
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()


def verify_base58check(candidate: str) -> bool:
    if not candidate or not (25 <= len(candidate) <= 52):
        return False
    num = 0
    for ch in candidate:
        if ch not in BASE58_MAP:
            return False
        num = num * 58 + BASE58_MAP[ch]
    raw = num.to_bytes((num.bit_length() + 7) // 8, "big") if num > 0 else b""
    leading_zeros = len(candidate) - len(candidate.lstrip("1"))
    decoded = (b"\x00" * leading_zeros) + raw
    if len(decoded) < 5:
        return False
    return double_sha256(decoded[:-4])[:4] == decoded[-4:]


def encode_base58check(version_byte: bytes, payload: bytes) -> str:
    data = version_byte + payload
    full = data + double_sha256(data)[:4]
    num = int.from_bytes(full, "big")
    chars: List[str] = []
    while num > 0:
        num, rem = divmod(num, 58)
        chars.append(BASE58_ALPHABET[rem])
    leading_zeros = len(full) - len(full.lstrip(b"\x00"))
    return ("1" * leading_zeros) + "".join(reversed(chars))


class PcbGeometryAndTraceExtractor:
    @staticmethod
    def extract_features(obverse_rgb: np.ndarray, reverse_rgb: np.ndarray) -> Dict[str, Any]:
        features: Dict[str, Any] = {}
        combined_hasher = hashlib.sha512()

        for side_name, rgb in (("obverse", obverse_rgb), ("reverse", reverse_rgb)):
            luma = (
                0.299 * rgb[:, :, 0].astype(np.float32)
                + 0.587 * rgb[:, :, 1].astype(np.float32)
                + 0.114 * rgb[:, :, 2].astype(np.float32)
            )
            gy, gx = np.gradient(luma)
            grad_mag = np.hypot(gx, gy)
            thresh = float(np.mean(grad_mag) + np.std(grad_mag))
            trace_mask = grad_mag >= thresh

            trace_pixel_count = int(np.sum(trace_mask))
            trace_density = round(trace_pixel_count / float(max(1, trace_mask.size)), 4)
            row_transitions = int(np.sum(np.abs(np.diff(trace_mask.astype(np.int8), axis=1))))
            col_transitions = int(np.sum(np.abs(np.diff(trace_mask.astype(np.int8), axis=0))))

            jxx = float(np.sum(gx * gx))
            jyy = float(np.sum(gy * gy))
            jxy = float(np.sum(gx * gy))
            dominant_angle_deg = round(
                (0.5 * np.degrees(np.arctan2(2.0 * jxy, jxx - jyy))) % 180.0, 2
            )

            side_digest = sha512_hex(
                trace_mask.astype(np.uint8).tobytes() + grad_mag.astype(np.float32).tobytes()
            )
            combined_hasher.update(side_digest.encode("utf-8"))

            features[side_name] = {
                "trace_pixel_count": trace_pixel_count,
                "trace_density": trace_density,
                "row_transitions": row_transitions,
                "col_transitions": col_transitions,
                "dominant_trace_angle_deg": dominant_angle_deg,
                "surface_geometry_digest_prefix": side_digest[:32],
            }

        features["optical_puf_fingerprint_sha512"] = combined_hasher.hexdigest()
        return features


class ExhaustiveD4Handheld360Engine:
    """
    Mathematically complete 2D symmetry (D4) + Photometric Polarity (3) +
    Sweep Direction (3) + Handheld Eye-View Lighting (5) + Spectrum Bands (7) +
    Continuous 1°–360° Azimuth/Rotation Sweep = 1,814,400 states per artifact.
    """

    ANGLES_DEG = np.arange(1, 361, dtype=np.float32)
    COS_360 = np.cos(np.deg2rad(ANGLES_DEG), dtype=np.float32)
    SIN_360 = np.sin(np.deg2rad(ANGLES_DEG), dtype=np.float32)

    @staticmethod
    def extract_all_spectrums(rgb: np.ndarray) -> Dict[str, np.ndarray]:
        r = rgb[:, :, 0].astype(np.float32)
        g = rgb[:, :, 1].astype(np.float32)
        b = rgb[:, :, 2].astype(np.float32)
        vis = 0.299 * r + 0.587 * g + 0.114 * b
        uv_proxy = np.clip(1.15 * b - 0.15 * r, 0.0, 255.0)
        nir_proxy = np.clip(0.80 * r + 0.20 * g, 0.0, 255.0)
        diff_uv_nir = np.clip(np.abs(nir_proxy - uv_proxy) + 0.35 * np.abs(r - g), 0.0, 255.0)
        return {
            "UV_365NM": uv_proxy,
            "BLUE_450NM": b,
            "GREEN_532NM": g,
            "RED_635NM": r,
            "VIS_BROAD_400_700NM": vis,
            "NIR_850NM": nir_proxy,
            "DIFF_SPECTRUM_UV_NIR_OXIDE": diff_uv_nir,
        }

    @staticmethod
    def apply_d4(plane: np.ndarray, d4_mode: str) -> np.ndarray:
        if d4_mode == "D4_IDENTITY":
            return plane
        if d4_mode == "D4_ROT90":
            return np.rot90(plane, k=1)
        if d4_mode == "D4_ROT180_FLIP_MIRROR":
            return np.rot90(plane, k=2)
        if d4_mode == "D4_ROT270":
            return np.rot90(plane, k=3)
        if d4_mode == "D4_MIRROR_H":
            return np.fliplr(plane)
        if d4_mode == "D4_FLIP_V":
            return np.flipud(plane)
        if d4_mode == "D4_TRANSPOSE_MAIN":
            return plane.T
        return np.rot90(plane.T, k=2)  # D4_TRANSPOSE_ANTI

    @staticmethod
    def apply_polarity(plane: np.ndarray, pol_mode: str) -> np.ndarray:
        if pol_mode == "NORMAL":
            return plane
        if pol_mode == "INVERTED":
            return 255.0 - plane
        return np.clip(np.abs(plane - 127.5) * 2.0, 0.0, 255.0)  # MIDTONE_FOLDED

    @classmethod
    def run_complete_1814400_analysis(
        cls,
        obverse_rgb: np.ndarray,
        reverse_rgb: np.ndarray,
        eye_distance_cm: float = 25.0,
    ) -> Dict[str, Any]:
        t0 = time.perf_counter()
        dist_clamped = max(10.0, min(60.0, float(eye_distance_cm)))
        dist_attenuation = (25.0 / dist_clamped) ** 2

        face_map = {"OBVERSE": obverse_rgb, "REVERSE": reverse_rgb}
        best_score = -1.0
        best_state: Dict[str, Any] = {}
        spectrum_peaks: Dict[str, float] = {b: 0.0 for b in SPECTRUM_BANDS}
        lighting_peaks: Dict[str, float] = {k: 0.0 for k in LIGHTING_CIRCUMSTANCES}
        total_states = 0
        hasher = hashlib.sha512()

        for face_name, rgb in face_map.items():
            bands = cls.extract_all_spectrums(rgb)
            for band_name in SPECTRUM_BANDS:
                base_plane = bands[band_name]
                for d4_mode in D4_SYMMETRIES:
                    sym_plane = cls.apply_d4(base_plane, d4_mode)
                    for pol_mode in POLARITIES:
                        plane = cls.apply_polarity(sym_plane, pol_mode)
                        gy, gx = np.gradient(plane)

                        norm_len = np.sqrt(gx * gx + gy * gy + 1.0)
                        nx = -gx / norm_len
                        ny = -gy / norm_len
                        nz = 1.0 / norm_len

                        # Vectorized 360° projection: shape (360, H, W)
                        dot_xy = (
                            nx[None, :, :] * cls.COS_360[:, None, None]
                            + ny[None, :, :] * cls.SIN_360[:, None, None]
                        )
                        grad_xy = (
                            gx[None, :, :] * cls.COS_360[:, None, None]
                            + gy[None, :, :] * cls.SIN_360[:, None, None]
                        )

                        for light_name, (elev_deg, f0, spec_exp, pol_gain) in LIGHTING_CIRCUMSTANCES.items():
                            elev_rad = math.radians(elev_deg)
                            cos_e = math.cos(elev_rad)
                            sin_e = math.sin(elev_rad)
                            fresnel = f0 + (1.0 - f0) * ((1.0 - sin_e) ** 5)
                            hlen = math.sqrt(cos_e * cos_e + (sin_e + 1.0) ** 2)
                            hz = (sin_e + 1.0) / hlen
                            hxy = cos_e / hlen
                            scale = dist_attenuation * pol_gain

                            for direction in DIRECTIONS:
                                if direction == "FORWARD":
                                    d_xy = dot_xy
                                    raking = np.maximum(0.0, grad_xy) * cos_e
                                elif direction == "REVERSE":
                                    d_xy = -dot_xy
                                    raking = np.maximum(0.0, -grad_xy) * cos_e
                                else:  # BIDIRECTIONAL_FOLD
                                    d_xy = np.abs(dot_xy)
                                    raking = np.abs(grad_xy) * cos_e

                                ndotl = np.maximum(0.0, d_xy * cos_e + nz[None, :, :] * sin_e)
                                ndoth = np.maximum(0.0, d_xy * hxy + nz[None, :, :] * hz)
                                ndoth2 = ndoth * ndoth
                                specular = fresnel * (ndoth2 * ndoth2)

                                response = scale * (raking + 35.0 * specular + 12.0 * ndotl)
                                mean_360 = np.mean(response, axis=(1, 2))
                                peak_360 = np.max(response, axis=(1, 2))
                                total_states += 360

                                max_idx = int(np.argmax(peak_360))
                                local_peak = float(peak_360[max_idx])
                                local_mean = float(mean_360[max_idx])

                                if local_peak > spectrum_peaks[band_name]:
                                    spectrum_peaks[band_name] = round(local_peak, 4)
                                if local_peak > lighting_peaks[light_name]:
                                    lighting_peaks[light_name] = round(local_peak, 4)

                                score = local_peak + 0.25 * local_mean
                                if score > best_score:
                                    best_score = score
                                    rot_deg = int(((max_idx + 1) + (180 if direction == "REVERSE" else 0)) % 360) or 360
                                    best_state = {
                                        "mode_tag": f"{face_name}_{d4_mode}_{pol_mode}_{direction}",
                                        "face": face_name,
                                        "d4_symmetry": d4_mode,
                                        "polarity": pol_mode,
                                        "direction": direction,
                                        "lighting_circumstance": light_name,
                                        "spectrum_band": band_name,
                                        "azimuth_angle_deg": int(cls.ANGLES_DEG[max_idx]),
                                        "rotational_angle_deg": rot_deg,
                                        "eye_distance_cm": dist_clamped,
                                        "peak_response": round(local_peak, 4),
                                        "mean_response": round(local_mean, 4),
                                        "composite_score": round(score, 4),
                                    }

                                hasher.update(
                                    f"{face_name}|{band_name}|{d4_mode}|{pol_mode}|{light_name}|{direction}|".encode("utf-8")
                                )
                                hasher.update(mean_360[::30].astype(np.float32).tobytes())

        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        vis_ref = max(1e-6, spectrum_peaks["VIS_BROAD_400_700NM"])
        spectrum_diff = {
            "channel_peaks": spectrum_peaks,
            "uv_to_vis_ratio": round(spectrum_peaks["UV_365NM"] / vis_ref, 4),
            "nir_to_vis_ratio": round(spectrum_peaks["NIR_850NM"] / vis_ref, 4),
            "diff_uv_nir_to_vis_ratio": round(spectrum_peaks["DIFF_SPECTRUM_UV_NIR_OXIDE"] / vis_ref, 4),
            "sweep_digest_sha512_prefix": hasher.hexdigest()[:32],
            "elapsed_ms": round(elapsed_ms, 2),
        }

        return {
            "d4_symmetries_swept": len(D4_SYMMETRIES),
            "azimuth_degrees_swept": 360,
            "rotation_degrees_swept": 360,
            "total_states_evaluated": total_states,
            "best_state": best_state,
            "reflection_lighting_matrix": lighting_peaks,
            "spectrum_differential": spectrum_diff,
        }


class SovereignCoreDatabaseV7:
    def __init__(self, db_path: str, schema_path: str) -> None:
        self.conn = sqlite3.connect(db_path)
        self.conn.executescript(Path(schema_path).read_text(encoding="utf-8"))
        self._seed()

    def _seed(self) -> None:
        d4_rows = [
            ("D4_IDENTITY", "e", "Normal, Obverse-Direct, Unflipped", "(x, y)"),
            ("D4_ROT90", "r", "90-Deg CW, Quarter-Turn", "(-y, x)"),
            ("D4_ROT180_FLIP_MIRROR", "r^2", "180-Deg, Flipped-Mirror, Mirrored-Flipped, Flipped-Mirror-Reversed", "(-x, -y)"),
            ("D4_ROT270", "r^3", "270-Deg CW, 90-Deg CCW", "(y, -x)"),
            ("D4_MIRROR_H", "s", "Horizontal Mirror, Reverse-Mirror, Reverse-Mirror-Inverted", "(-x, y)"),
            ("D4_FLIP_V", "r^2 s", "Vertical Flip, Inverted-Axis Flip", "(x, -y)"),
            ("D4_TRANSPOSE_MAIN", "r s", "Main-Diagonal Transpose, Mirror+Rot90", "(y, x)"),
            ("D4_TRANSPOSE_ANTI", "r^3 s", "Anti-Diagonal Transpose, Flip+Rot90", "(-y, -x)"),
        ]
        self.conn.executemany("INSERT OR IGNORE INTO dihedral_d4_symmetry_catalog VALUES (?, ?, ?, ?);", d4_rows)
        self.conn.commit()

    def _last_hash(self) -> str:
        row = self.conn.execute(
            "SELECT entry_hash_sha512 FROM scan_ledger_v7 ORDER BY id DESC LIMIT 1;"
        ).fetchone()
        return row[0] if row else ("0" * 128)

    def commit_scan(
        self,
        artifact_id: str,
        crypto_classification: CryptoClassification,
        eye_distance_cm: float,
        sealing_profile: str,
        annealing_profile: str,
        die_variations: List[str],
        dye_variations: List[str],
        pcb_features: Dict[str, Any],
        analysis: Dict[str, Any],
        puf_match_ratio: float,
    ) -> str:
        ts_ns = time.time_ns()
        prev_h = self._last_hash()
        die_j = json.dumps(die_variations)
        dye_j = json.dumps(dye_variations)
        pcb_j = json.dumps(pcb_features, sort_keys=True)
        bs_j = json.dumps(analysis["best_state"], sort_keys=True)
        rl_j = json.dumps(analysis["reflection_lighting_matrix"], sort_keys=True)
        sd_j = json.dumps(analysis["spectrum_differential"], sort_keys=True)
        opt_puf = pcb_features["optical_puf_fingerprint_sha512"]
        d4_cnt = int(analysis["d4_symmetries_swept"])
        az_deg = int(analysis["azimuth_degrees_swept"])
        rot_deg = int(analysis["rotation_degrees_swept"])
        tot = int(analysis["total_states_evaluated"])

        payload = (
            f"{ts_ns}|{artifact_id}|SCAN_COMPLETE|{crypto_classification.value}|{eye_distance_cm:.2f}|"
            f"{sealing_profile}|{annealing_profile}|{die_j}|{dye_j}|{pcb_j}|{d4_cnt}|{az_deg}|{rot_deg}|{tot}|"
            f"{bs_j}|{rl_j}|{sd_j}|{opt_puf}|{puf_match_ratio:.6f}|{prev_h}"
        ).encode("utf-8")
        entry_h = sha512_hex(payload)

        with self.conn:
            self.conn.execute("""
                INSERT INTO scan_ledger_v7 (
                    timestamp_ns, artifact_id, scan_status, crypto_classification,
                    eye_distance_cm, sealing_profile, annealing_profile,
                    die_variations_json, dye_variations_json, pcb_geometry_features_json,
                    d4_symmetries_swept, azimuth_degrees_swept, rotation_degrees_swept,
                    total_states_evaluated, best_state_json, reflection_lighting_matrix_json,
                    spectrum_differential_json, optical_puf_fingerprint_sha512,
                    puf_match_ratio, prev_hash_sha512, entry_hash_sha512
                ) VALUES (?, ?, 'SCAN_COMPLETE', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
            """, (
                ts_ns, artifact_id, crypto_classification.value, eye_distance_cm,
                sealing_profile, annealing_profile, die_j, dye_j, pcb_j,
                d4_cnt, az_deg, rot_deg, tot, bs_j, rl_j, sd_j, opt_puf,
                puf_match_ratio, prev_h, entry_h,
            ))
        return entry_h

    def verify_chain(self) -> Tuple[bool, int]:
        rows = self.conn.execute("""
            SELECT timestamp_ns, artifact_id, scan_status, crypto_classification,
                   eye_distance_cm, sealing_profile, annealing_profile,
                   die_variations_json, dye_variations_json, pcb_geometry_features_json,
                   d4_symmetries_swept, azimuth_degrees_swept, rotation_degrees_swept,
                   total_states_evaluated, best_state_json, reflection_lighting_matrix_json,
                   spectrum_differential_json, optical_puf_fingerprint_sha512,
                   puf_match_ratio, prev_hash_sha512, entry_hash_sha512
            FROM scan_ledger_v7 ORDER BY id ASC;
        """).fetchall()
        expected = "0" * 128
        for r in rows:
            (ts, aid, st, cls_v, dist, seal, ann, die_j, dye_j, pcb_j,
             d4_cnt, az_deg, rot_deg, tot, bs_j, rl_j, sd_j, opt_puf, ratio, prev_h, entry_h) = r
            if prev_h != expected or st != "SCAN_COMPLETE":
                return False, len(rows)
            payload = (
                f"{ts}|{aid}|{st}|{cls_v}|{dist:.2f}|{seal}|{ann}|{die_j}|{dye_j}|{pcb_j}|"
                f"{d4_cnt}|{az_deg}|{rot_deg}|{tot}|{bs_j}|{rl_j}|{sd_j}|{opt_puf}|{ratio:.6f}|{prev_h}"
            ).encode("utf-8")
            if sha512_hex(payload) != entry_h:
                return False, len(rows)
            expected = entry_h
        return True, len(rows)

    def close(self) -> None:
        self.conn.close()


def run_self_test(base_dir: Path) -> Dict[str, Any]:
    db_path = base_dir / "db" / "core_puf_qpuf_v7_registry.db"
    schema_path = base_dir / "sql" / "core_puf_qpuf_v7_schema.sql"
    if db_path.exists():
        db_path.unlink()

    db = SovereignCoreDatabaseV7(str(db_path), str(schema_path))

    rng = np.random.default_rng(77)
    obv = rng.integers(20, 35, size=(16, 16, 3), dtype=np.uint8)
    rev = rng.integers(20, 35, size=(16, 16, 3), dtype=np.uint8)
    for k in range(2, 14):
        obv[k, k, 0] = 235
        rev[k, 15 - k, 1] = 220
        rev[k, 7, 2] = 205

    analysis = ExhaustiveD4Handheld360Engine.run_complete_1814400_analysis(obv, rev, eye_distance_cm=25.0)
    pcb = PcbGeometryAndTraceExtractor.extract_features(obv, rev)

    h1 = db.commit_scan(
        "COIN-MJB-2013-COMPLETE-D4-360",
        CryptoClassification.PHYSICAL_PCB_GEOMETRY_SCANNED,
        25.0, "UNSEALED_NOVELTY", "IMPROPER_PLANCHET_ANNEAL_ERROR",
        ["DIE_CLASH", "DIE_ROTATION_OFFSET"], ["DYE_IMPROPER_ANNEAL_OXIDE"],
        pcb, analysis, 1.0,
    )

    chain_ok, count = db.verify_chain()
    assert chain_ok and count == 1
    assert analysis["total_states_evaluated"] == 1814400

    out = {
        "scan_policy": "COMPLETE_D4_ALL_NAMED_AND_UNNAMED_COMBINATIONS",
        "d4_symmetries": analysis["d4_symmetries_swept"],
        "polarities": len(POLARITIES),
        "directions": len(DIRECTIONS),
        "lighting_circumstances": len(LIGHTING_CIRCUMSTANCES),
        "spectrum_bands": len(SPECTRUM_BANDS),
        "degrees_swept": 360,
        "total_states_per_artifact": analysis["total_states_evaluated"],
        "elapsed_ms": analysis["spectrum_differential"]["elapsed_ms"],
        "best_state": analysis["best_state"],
        "merkle_chain_sha512_ok": chain_ok,
        "merkle_hash_prefix": h1[:24],
    }
    db.close()
    return out


if __name__ == "__main__":
    print(json.dumps(run_self_test(Path(__file__).resolve().parent.parent), indent=2))
