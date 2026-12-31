#pragma once

#include <cstddef>
#include <cstdint>

extern "C" {

int sa_ascon_hash(
    const uint8_t* msg,
    size_t msg_len,
    uint8_t* out,
    size_t out_len);

int sa_ascon_aead_encrypt(
    const uint8_t* key16,
    const uint8_t* nonce16,
    const uint8_t* ad,
    size_t ad_len,
    const uint8_t* pt,
    size_t pt_len,
    uint8_t* ct,
    uint8_t* tag16);

int sa_ascon_aead_decrypt(
    const uint8_t* key16,
    const uint8_t* nonce16,
    const uint8_t* ad,
    size_t ad_len,
    const uint8_t* ct,
    size_t ct_len,
    const uint8_t* tag16,
    uint8_t* pt);

int sa_k12_hash(
    const uint8_t* data,
    size_t data_len,
    const uint8_t* custom,
    size_t custom_len,
    uint8_t* out,
    size_t out_len);

int sa_rescue_prime_perm(
    uint64_t* state,
    size_t m,
    size_t rounds);

int sa_rescue_prime_hash(
    const uint64_t* elems,
    size_t num_elems,
    uint64_t* out_rate,
    size_t m,
    size_t capacity,
    size_t rounds);

int sa_algo_unit_norm_step(
    uint64_t step_id,
    size_t dims,
    double* out_vec);

int sa_algo_batch_unit_norm(
    uint64_t start_step,
    size_t count,
    size_t dims,
    double* out_matrix);

}  // extern "C"
