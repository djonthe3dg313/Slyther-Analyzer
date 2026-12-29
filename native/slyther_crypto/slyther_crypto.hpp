#pragma once
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

// AEAD: AES-256-GCM (primary: ~3000 MiB/s @ 64KiB)
// key: 32 bytes, nonce: 12 bytes, tag: 16 bytes
int sc_aes256_gcm_encrypt(
    const uint8_t* key32,
    const uint8_t* nonce12,
    const uint8_t* aad, size_t aad_len,
    const uint8_t* plaintext, size_t pt_len,
    uint8_t* ciphertext,
    uint8_t* tag16);

int sc_aes256_gcm_decrypt(
    const uint8_t* key32,
    const uint8_t* nonce12,
    const uint8_t* aad, size_t aad_len,
    const uint8_t* ciphertext, size_t ct_len,
    const uint8_t* tag16,
    uint8_t* plaintext);

// AEAD: ChaCha20-Poly1305 (constant-time software fallback: ~1000 MiB/s @ 64KiB)
int sc_chacha20_poly1305_encrypt(
    const uint8_t* key32,
    const uint8_t* nonce12,
    const uint8_t* aad, size_t aad_len,
    const uint8_t* plaintext, size_t pt_len,
    uint8_t* ciphertext,
    uint8_t* tag16);

int sc_chacha20_poly1305_decrypt(
    const uint8_t* key32,
    const uint8_t* nonce12,
    const uint8_t* aad, size_t aad_len,
    const uint8_t* ciphertext, size_t ct_len,
    const uint8_t* tag16,
    uint8_t* plaintext);

// KDF & MAC (OpenSSL 3.x EVP / HKDF)
int sc_hkdf_sha512(
    const uint8_t* ikm, size_t ikm_len,
    const uint8_t* salt, size_t salt_len,
    const uint8_t* info, size_t info_len,
    uint8_t* out, size_t out_len);

int sc_hkdf_sha256(
    const uint8_t* ikm, size_t ikm_len,
    const uint8_t* salt, size_t salt_len,
    const uint8_t* info, size_t info_len,
    uint8_t* out, size_t out_len);

int sc_hmac_sha512(
    const uint8_t* key, size_t key_len,
    const uint8_t* msg, size_t msg_len,
    uint8_t* out64);

// PQC Dual-KEM combiner (ML-KEM-1024 32B + HQC-256 64B -> 64B derived key)
int sc_dual_kem_combine(
    const uint8_t* mlkem1024_ss32,
    const uint8_t* hqc256_ss64,
    const uint8_t* salt, size_t salt_len,
    const uint8_t* context, size_t context_len,
    uint8_t* out64);

#ifdef __cplusplus
}
#endif
