-- ============================================================================
-- Core Framework v7 Database Sets:
-- Complete Exhaustive Transformation Space (1,814,400 States / Artifact):
--   2 Faces (Obverse / Reverse)
--   x 8 Full Dihedral D4 Symmetries (Identity, Rot90, Rot180/Flip+Mirror,
--     Rot270, MirrorH, FlipV, TransposeMain, TransposeAnti)
--   x 3 Photometric Polarities (Normal, Inverted, MidToneFolded)
--   x 3 Sweep Directions (Forward, Reverse, BidirectionalFold)
--   x 5 Handheld Eye-View Lighting Circumstances
--   x 7 Lighting Spectrum Bands (UV 365nm .. VIS .. NIR 850nm .. Diff)
--   x 360 Degrees (1..360 deg Azimuthal & Rotational)
-- Non-Blocking PCB/Die/Dye/PUF/Q-PUF Extraction + Immutable SHA-512 WAL
-- ============================================================================
PRAGMA journal_mode = WAL;
PRAGMA synchronous = FULL;
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS puf_qpuf_modalities (
    modality_id TEXT PRIMARY KEY,
    puf_class TEXT NOT NULL,
    entropy_source TEXT NOT NULL,
    annealing_mechanism TEXT NOT NULL,
    sealing_mechanism TEXT NOT NULL,
    ideal_inter_hamming REAL NOT NULL,
    quantum_no_cloning INTEGER NOT NULL CHECK (quantum_no_cloning IN (0, 1))
);

CREATE TABLE IF NOT EXISTS stamping_die_variations (
    variation_code TEXT PRIMARY KEY,
    category TEXT NOT NULL,
    stamping_mechanism TEXT NOT NULL,
    physical_signature TEXT NOT NULL,
    entropy_scope TEXT NOT NULL,
    recommended_transforms TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS stamping_dye_chemical_variations (
    variation_code TEXT PRIMARY KEY,
    category TEXT NOT NULL,
    chemical_or_thermal_mechanism TEXT NOT NULL,
    optical_spectral_signature TEXT NOT NULL,
    entropy_scope TEXT NOT NULL,
    recommended_filters TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS dihedral_d4_symmetry_catalog (
    d4_code TEXT PRIMARY KEY,
    group_element TEXT NOT NULL,
    composite_aliases TEXT NOT NULL,
    matrix_action TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS handheld_lighting_circumstances (
    lighting_code TEXT PRIMARY KEY,
    elevation_deg REAL NOT NULL,
    eye_distance_cm REAL NOT NULL,
    fresnel_f0 REAL NOT NULL,
    specular_exponent REAL NOT NULL,
    polarization_mode TEXT NOT NULL,
    description TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS lighting_spectrum_bands (
    band_code TEXT PRIMARY KEY,
    wavelength_nm TEXT NOT NULL,
    primary_target TEXT NOT NULL,
    channel_weights_rgb TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS scan_ledger_v7 (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp_ns INTEGER NOT NULL,
    artifact_id TEXT NOT NULL,
    scan_status TEXT NOT NULL CHECK (scan_status = 'SCAN_COMPLETE'),
    crypto_classification TEXT NOT NULL,
    eye_distance_cm REAL NOT NULL,
    sealing_profile TEXT NOT NULL,
    annealing_profile TEXT NOT NULL,
    die_variations_json TEXT NOT NULL,
    dye_variations_json TEXT NOT NULL,
    pcb_geometry_features_json TEXT NOT NULL,
    d4_symmetries_swept INTEGER NOT NULL,
    azimuth_degrees_swept INTEGER NOT NULL,
    rotation_degrees_swept INTEGER NOT NULL,
    total_states_evaluated INTEGER NOT NULL,
    best_state_json TEXT NOT NULL,
    reflection_lighting_matrix_json TEXT NOT NULL,
    spectrum_differential_json TEXT NOT NULL,
    optical_puf_fingerprint_sha512 TEXT NOT NULL,
    puf_match_ratio REAL NOT NULL,
    prev_hash_sha512 TEXT NOT NULL,
    entry_hash_sha512 TEXT NOT NULL
);

CREATE TRIGGER IF NOT EXISTS enforce_immutable_scan_ledger_v7_update
BEFORE UPDATE ON scan_ledger_v7
BEGIN
    SELECT RAISE(ABORT, 'IMMUTABLE_WAL_LEDGER: UPDATE prohibited');
END;

CREATE TRIGGER IF NOT EXISTS enforce_immutable_scan_ledger_v7_delete
BEFORE DELETE ON scan_ledger_v7
BEGIN
    SELECT RAISE(ABORT, 'IMMUTABLE_WAL_LEDGER: DELETE prohibited');
END;
