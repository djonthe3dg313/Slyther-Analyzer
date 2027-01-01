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

int sa_blake2b(const uint8_t* data, size_t len, uint8_t* out64);
int sa_blake2s(const uint8_t* data, size_t len, uint8_t* out32);
int sa_legacy_md5(const uint8_t* data, size_t len, uint8_t* out16);
int sa_legacy_sha1(const uint8_t* data, size_t len, uint8_t* out20);

int sa_poseidon_hash(
    const uint64_t* elems,
    size_t num_elems,
    uint64_t* out_rate,
    size_t t,
    size_t rate,
    size_t full_rounds,
    size_t partial_rounds);

int sa_sm3(const uint8_t* data, size_t len, uint8_t* out32);
int sa_sha256(const uint8_t* data, size_t len, uint8_t* out32);
int sa_sha512(const uint8_t* data, size_t len, uint8_t* out64);
int sa_sha3_256(const uint8_t* data, size_t len, uint8_t* out32);
int sa_sha3_512(const uint8_t* data, size_t len, uint8_t* out64);
int sa_ripemd160(const uint8_t* data, size_t len, uint8_t* out20);

int sa_rsa_keygen_der(uint32_t bits, uint8_t* out_priv_der, size_t* priv_len, uint8_t* out_pub_der, size_t* pub_len);
int sa_rsa_sign(const uint8_t* priv_der, size_t priv_len, const uint8_t* msg, size_t msg_len, uint8_t* out_sig, size_t* sig_len);
int sa_rsa_verify(const uint8_t* pub_der, size_t pub_len, const uint8_t* msg, size_t msg_len, const uint8_t* sig, size_t sig_len);

}  // extern "C"
