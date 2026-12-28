#ifndef QFFRF_SLHDSA_SHA3_512_H
#define QFFRF_SLHDSA_SHA3_512_H

#include <stddef.h>
#include <stdint.h>

#define QFFRF_REID_MAGIC_TAG       0x52454944U
#define QFFRF_QPUF_ASCII_TAG       0x51505546U
#define QFFRF_SHA3_512_BYTES       64U
#define QFFRF_SLHDSA_256F_PK_BYTES 64U
#define QFFRF_SLHDSA_256F_SIG_BYTES 49856U

#ifdef __cplusplus
extern "C" {
#endif

int32_t qffrf_sha3_512_hash(const uint8_t *msg, size_t msg_len, uint8_t *out_digest64);

#ifdef __cplusplus
}
#endif

#endif
