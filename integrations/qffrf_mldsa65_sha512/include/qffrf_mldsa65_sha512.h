#ifndef QFFRF_MLDSA65_SHA512_H
#define QFFRF_MLDSA65_SHA512_H

#include <stddef.h>
#include <stdint.h>

#define QFFRF_REID_MAGIC_TAG       0x52454944U
#define QFFRF_QPUF_ASCII_TAG       0x51505546U
#define QFFRF_INTERLOCK_OK         0x00000001U
#define QFFRF_INTERLOCK_QUARANTINE 0x00000002U

#define QFFRF_MLDSA65_PK_BYTES     1952U
#define QFFRF_MLDSA65_SK_BYTES     4032U
#define QFFRF_MLDSA65_SIG_BYTES    3309U
#define QFFRF_SHA512_DIGEST_BYTES  64U

#ifdef __cplusplus
extern "C" {
#endif

typedef struct __attribute__((aligned(64))) {
    uint32_t masked_magic_tag;
    uint32_t directive_code;
    uint64_t payload_length;
    uint8_t  sha512_digest[QFFRF_SHA512_DIGEST_BYTES];
    uint64_t sequence_id;
    uint64_t interlock_state;
    uint8_t  reserved[32];
} QffrfSha512Header;

int32_t qffrf_mldsa65_export_pk(uint8_t *out_pk, size_t out_cap);
int32_t qffrf_mldsa65_sha512_hash(const uint8_t *msg, size_t msg_len, uint8_t *out_digest64);
int32_t qffrf_mldsa65_sign_digest(const uint8_t *digest64, size_t digest_len,
                                  uint8_t *out_sig, size_t out_cap);
int32_t qffrf_mldsa65_verify_digest(const uint8_t *pk, size_t pk_len,
                                    const uint8_t *digest64, size_t digest_len,
                                    const uint8_t *sig, size_t sig_len);

#ifdef __cplusplus
}
#endif

#endif
