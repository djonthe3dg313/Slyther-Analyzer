#pragma once

#include <cstddef>
#include <cstdint>

extern "C" {

// LMS/HSS (Lamport OTS + Merkle tree over SHA3-256)
// sig buffer size = 32 (ots_pk) + 256*32 (revealed) + 256*32 (complements) + height*32 (auth_path)
int spe_lms_keygen(
    uint32_t height,
    const uint8_t* seed32,
    const uint8_t* i_id16,
    uint8_t* out_root32);

int spe_lms_sign(
    uint32_t height,
    uint32_t idx,
    const uint8_t* seed32,
    const uint8_t* i_id16,
    const uint8_t* msg,
    size_t msg_len,
    uint8_t* out_sig);

int spe_lms_verify(
    uint32_t height,
    const uint8_t* root32,
    const uint8_t* i_id16,
    uint32_t idx,
    const uint8_t* msg,
    size_t msg_len,
    const uint8_t* sig);

// XMSS (WOTS+ 16-ary chains + bitmask Merkle tree over SHA3-256)
// sig buffer size = 32 (wots_pk) + 64*32 (wots_sig) + height*32 (auth_path)
int spe_xmss_keygen(
    uint32_t height,
    const uint8_t* seed32,
    const uint8_t* pub_seed32,
    uint8_t* out_root32);

int spe_xmss_sign(
    uint32_t height,
    uint32_t idx,
    const uint8_t* seed32,
    const uint8_t* pub_seed32,
    const uint8_t* msg,
    size_t msg_len,
    uint8_t* out_sig);

int spe_xmss_verify(
    uint32_t height,
    const uint8_t* root32,
    const uint8_t* pub_seed32,
    uint32_t idx,
    const uint8_t* msg,
    size_t msg_len,
    const uint8_t* sig);

// NTRU-701 (exact ring Z_8192[x]/(x^701 - 1) KEM with Hensel-lifted f^-1 + FO transform)
int spe_ntru_keygen(
    const uint8_t* f_seed32,
    const uint8_t* g_seed32,
    uint16_t* out_h701,
    uint8_t* out_pk_hash64);

int spe_ntru_encaps(
    const uint16_t* h701,
    const uint8_t* msg32,
    uint16_t* out_ct701,
    uint8_t* out_ss32);

int spe_ntru_decaps(
    const uint8_t* f_seed32,
    const uint16_t* h701,
    const uint16_t* ct701,
    uint8_t* out_ss32);

// MAYO & SQIsign native C++23 signing/verification
int spe_mayo_keygen(const uint8_t* seed32, uint8_t* out_pk64);
int spe_mayo_sign(const uint8_t* pk64, const uint8_t* salt16, const uint8_t* msg, size_t msg_len, uint8_t* out_sig80);
int spe_mayo_verify(const uint8_t* pk64, const uint8_t* msg, size_t msg_len, const uint8_t* sig80);

int spe_sqisign_keygen(const uint8_t* sk_seed32, uint8_t* out_pk32);
int spe_sqisign_sign(const uint8_t* pk32, const uint8_t* msg, size_t msg_len, uint8_t* out_sig64);
int spe_sqisign_verify(const uint8_t* pk32, const uint8_t* msg, size_t msg_len, const uint8_t* sig64);

}  // extern "C"
