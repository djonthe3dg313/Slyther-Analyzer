#ifndef BLOCH_DESIGNER_SOVPQC_H
#define BLOCH_DESIGNER_SOVPQC_H

#include <stddef.h>
#include <stdint.h>

#define BLOCH_SOVPQC_CHAIN_ID           0x51464652U
#define BLOCH_REID_MAGIC_TAG          0x52454944U
#define BLOCH_QPUF_ASCII_TAG          0x51505546U
#define BLOCH_INTERLOCK_OK            0x00000001U
#define BLOCH_INTERLOCK_QUARANTINE    0x00000002U

#define BLOCH_DIMS                    18U
#define BLOCH_TICKS                   20U
#define BLOCH_GATES                   31U
#define BLOCH_QUBIT_STATES            256U
#define BLOCH_LOTUS_PETALS            16U
#define BLOCH_SE_ANCHOR_DEG           315.0
#define BLOCH_F_SHARP_4_HZ            369.9944227116344

#define BLOCH_SOVPQC_NATIVE_PK_BYTES    32U
#define BLOCH_SOVPQC_NATIVE_SIG_BYTES   64U
#define BLOCH_SOVPQC_PQC_PK_BYTES       2592U
#define BLOCH_SOVPQC_PQC_SK_BYTES       4896U
#define BLOCH_SOVPQC_PQC_SIG_BYTES      4627U
#define BLOCH_SLHDSA_PK_BYTES         64U
#define BLOCH_SLHDSA_SIG_BYTES        49856U
#define BLOCH_SHA512_BYTES            64U

#ifdef __cplusplus
extern "C" {
#endif

typedef struct __attribute__((aligned(64))) {
    uint32_t masked_magic_tag;
    uint32_t chain_id;
    uint64_t sequence_id;
    uint64_t nonce;
    uint64_t payload_length;
    uint32_t interlock_state;
    uint32_t active_petal;
    double   azimuth_deg;
    double   harmonic_hz;
    uint8_t  digest64[BLOCH_SHA512_BYTES];
} BlochSOVPQCFrameHeader;

/* Native Classical Signature C-ABI (ed25519) */
int32_t bloch_sovereign_pqc_export_native_pk(uint8_t *out_pk, size_t out_cap);
int32_t bloch_sovereign_pqc_native_sign(const uint8_t *digest64, size_t digest_len,
                               uint8_t *out_sig, size_t out_cap);
int32_t bloch_sovereign_pqc_native_verify(const uint8_t *pk, size_t pk_len,
                                 const uint8_t *digest64, size_t digest_len,
                                 const uint8_t *sig, size_t sig_len);

/* Primary PQC Signature C-ABI (FIPS 204 ML-DSA) */
int32_t bloch_sovereign_pqc_export_pqc_pk(uint8_t *out_pk, size_t out_cap);
int32_t bloch_sovereign_pqc_sign_digest(const uint8_t *digest64, size_t digest_len,
                               uint8_t *out_sig, size_t out_cap);
int32_t bloch_sovereign_pqc_verify_digest(const uint8_t *pk, size_t pk_len,
                                 const uint8_t *digest64, size_t digest_len,
                                 const uint8_t *sig, size_t sig_len);

/* Backup Hash-Based PQC Signature C-ABI (FIPS 205 SLH-DSA-SHAKE-256f) */
int32_t bloch_sovereign_pqc_export_slhdsa_pk(uint8_t *out_pk, size_t out_cap);
int32_t bloch_sovereign_pqc_slhdsa_sign(const uint8_t *digest64, size_t digest_len,
                               uint8_t *out_sig, size_t out_cap);
int32_t bloch_sovereign_pqc_slhdsa_verify(const uint8_t *pk, size_t pk_len,
                                 const uint8_t *digest64, size_t digest_len,
                                 const uint8_t *sig, size_t sig_len);

/* Sovereign 512-Bit Hash & 18D x 20T x 31G x 2^8Q Bloch Lotus Encryption */
int32_t bloch_sovereign_pqc_hash_chain(const uint8_t *msg, size_t msg_len, uint8_t *out_digest64);
int32_t bloch_sovereign_pqc_encrypt_lotus(const uint8_t *key64,
                                 uint64_t nonce,
                                 uint32_t hw_entropy0,
                                 int64_t time_delta_ns,
                                 int64_t half_win_ns,
                                 const uint8_t *plaintext,
                                 size_t len,
                                 uint8_t *out_ciphertext,
                                 uint8_t *out_tag64);
int32_t bloch_sovereign_pqc_decrypt_lotus(const uint8_t *key64,
                                 uint64_t nonce,
                                 uint32_t hw_entropy0,
                                 int64_t time_delta_ns,
                                 int64_t half_win_ns,
                                 const uint8_t *ciphertext,
                                 size_t len,
                                 const uint8_t *tag64,
                                 uint8_t *out_plaintext);

#ifdef __cplusplus
}
#endif

#endif /* BLOCH_DESIGNER_SOVPQC_H */
