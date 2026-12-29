#include "slyther_crypto.hpp"

#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/kdf.h>

#include <algorithm>
#include <array>
#include <cstring>
#include <vector>

namespace {

int aead_encrypt(
    const EVP_CIPHER* cipher,
    const uint8_t* key32,
    const uint8_t* nonce12,
    const uint8_t* aad, size_t aad_len,
    const uint8_t* plaintext, size_t pt_len,
    uint8_t* ciphertext,
    uint8_t* tag16) {
    if (!cipher || !key32 || !nonce12 || !tag16) return -1;
    if (pt_len > 0 && (!plaintext || !ciphertext)) return -1;
    if (aad_len > 0 && !aad) return -1;

    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    if (!ctx) return -1;

    int rc = -1;
    int len = 0;
    if (EVP_EncryptInit_ex(ctx, cipher, nullptr, nullptr, nullptr) == 1 &&
        EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_IVLEN, 12, nullptr) == 1 &&
        EVP_EncryptInit_ex(ctx, nullptr, nullptr, key32, nonce12) == 1) {
        bool ok = true;
        if (aad_len > 0) {
            ok = (EVP_EncryptUpdate(ctx, nullptr, &len, aad, static_cast<int>(aad_len)) == 1);
        }
        if (ok && pt_len > 0) {
            ok = (EVP_EncryptUpdate(ctx, ciphertext, &len, plaintext, static_cast<int>(pt_len)) == 1);
        }
        if (ok && EVP_EncryptFinal_ex(ctx, ciphertext + (pt_len > 0 ? len : 0), &len) == 1 &&
            EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG, 16, tag16) == 1) {
            rc = 0;
        }
    }
    EVP_CIPHER_CTX_free(ctx);
    return rc;
}

int aead_decrypt(
    const EVP_CIPHER* cipher,
    const uint8_t* key32,
    const uint8_t* nonce12,
    const uint8_t* aad, size_t aad_len,
    const uint8_t* ciphertext, size_t ct_len,
    const uint8_t* tag16,
    uint8_t* plaintext) {
    if (!cipher || !key32 || !nonce12 || !tag16) return -1;
    if (ct_len > 0 && (!ciphertext || !plaintext)) return -1;
    if (aad_len > 0 && !aad) return -1;

    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    if (!ctx) return -1;

    int rc = -1;
    int len = 0;
    if (EVP_DecryptInit_ex(ctx, cipher, nullptr, nullptr, nullptr) == 1 &&
        EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_IVLEN, 12, nullptr) == 1 &&
        EVP_DecryptInit_ex(ctx, nullptr, nullptr, key32, nonce12) == 1) {
        bool ok = true;
        if (aad_len > 0) {
            ok = (EVP_DecryptUpdate(ctx, nullptr, &len, aad, static_cast<int>(aad_len)) == 1);
        }
        if (ok && ct_len > 0) {
            ok = (EVP_DecryptUpdate(ctx, plaintext, &len, ciphertext, static_cast<int>(ct_len)) == 1);
        }
        if (ok &&
            EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG, 16, const_cast<uint8_t*>(tag16)) == 1 &&
            EVP_DecryptFinal_ex(ctx, plaintext + (ct_len > 0 ? len : 0), &len) == 1) {
            rc = 0;
        }
    }
    if (rc != 0 && ct_len > 0 && plaintext) {
        OPENSSL_cleanse(plaintext, ct_len);
    }
    EVP_CIPHER_CTX_free(ctx);
    return rc;
}

int hkdf_derive(
    const char* digest_name,
    const uint8_t* ikm, size_t ikm_len,
    const uint8_t* salt, size_t salt_len,
    const uint8_t* info, size_t info_len,
    uint8_t* out, size_t out_len) {
    if (!ikm || ikm_len == 0 || !out || out_len == 0) return -1;

    EVP_KDF* kdf = EVP_KDF_fetch(nullptr, "HKDF", nullptr);
    if (!kdf) return -1;
    EVP_KDF_CTX* kctx = EVP_KDF_CTX_new(kdf);
    EVP_KDF_free(kdf);
    if (!kctx) return -1;

    OSSL_PARAM params[5];
    size_t idx = 0;
    params[idx++] = OSSL_PARAM_construct_utf8_string(
        OSSL_KDF_PARAM_DIGEST, const_cast<char*>(digest_name), 0);
    params[idx++] = OSSL_PARAM_construct_octet_string(
        OSSL_KDF_PARAM_KEY, const_cast<uint8_t*>(ikm), ikm_len);
    if (salt && salt_len > 0) {
        params[idx++] = OSSL_PARAM_construct_octet_string(
            OSSL_KDF_PARAM_SALT, const_cast<uint8_t*>(salt), salt_len);
    }
    if (info && info_len > 0) {
        params[idx++] = OSSL_PARAM_construct_octet_string(
            OSSL_KDF_PARAM_INFO, const_cast<uint8_t*>(info), info_len);
    }
    params[idx] = OSSL_PARAM_construct_end();

    int ok = EVP_KDF_derive(kctx, out, out_len, params);
    EVP_KDF_CTX_free(kctx);
    return ok == 1 ? 0 : -1;
}

}  // namespace

extern "C" {

int sc_aes256_gcm_encrypt(
    const uint8_t* key32, const uint8_t* nonce12,
    const uint8_t* aad, size_t aad_len,
    const uint8_t* plaintext, size_t pt_len,
    uint8_t* ciphertext, uint8_t* tag16) {
    return aead_encrypt(EVP_aes_256_gcm(), key32, nonce12, aad, aad_len, plaintext, pt_len, ciphertext, tag16);
}

int sc_aes256_gcm_decrypt(
    const uint8_t* key32, const uint8_t* nonce12,
    const uint8_t* aad, size_t aad_len,
    const uint8_t* ciphertext, size_t ct_len,
    const uint8_t* tag16, uint8_t* plaintext) {
    return aead_decrypt(EVP_aes_256_gcm(), key32, nonce12, aad, aad_len, ciphertext, ct_len, tag16, plaintext);
}

int sc_chacha20_poly1305_encrypt(
    const uint8_t* key32, const uint8_t* nonce12,
    const uint8_t* aad, size_t aad_len,
    const uint8_t* plaintext, size_t pt_len,
    uint8_t* ciphertext, uint8_t* tag16) {
    return aead_encrypt(EVP_chacha20_poly1305(), key32, nonce12, aad, aad_len, plaintext, pt_len, ciphertext, tag16);
}

int sc_chacha20_poly1305_decrypt(
    const uint8_t* key32, const uint8_t* nonce12,
    const uint8_t* aad, size_t aad_len,
    const uint8_t* ciphertext, size_t ct_len,
    const uint8_t* tag16, uint8_t* plaintext) {
    return aead_decrypt(EVP_chacha20_poly1305(), key32, nonce12, aad, aad_len, ciphertext, ct_len, tag16, plaintext);
}

int sc_hkdf_sha512(
    const uint8_t* ikm, size_t ikm_len,
    const uint8_t* salt, size_t salt_len,
    const uint8_t* info, size_t info_len,
    uint8_t* out, size_t out_len) {
    return hkdf_derive("SHA512", ikm, ikm_len, salt, salt_len, info, info_len, out, out_len);
}

int sc_hkdf_sha256(
    const uint8_t* ikm, size_t ikm_len,
    const uint8_t* salt, size_t salt_len,
    const uint8_t* info, size_t info_len,
    uint8_t* out, size_t out_len) {
    return hkdf_derive("SHA256", ikm, ikm_len, salt, salt_len, info, info_len, out, out_len);
}

int sc_hmac_sha512(
    const uint8_t* key, size_t key_len,
    const uint8_t* msg, size_t msg_len,
    uint8_t* out64) {
    if (!key || key_len == 0 || !out64) return -1;
    unsigned int out_len = 0;
    uint8_t* res = HMAC(EVP_sha512(), key, static_cast<int>(key_len), msg, msg_len, out64, &out_len);
    return (res != nullptr && out_len == 64) ? 0 : -1;
}

int sc_dual_kem_combine(
    const uint8_t* mlkem1024_ss32,
    const uint8_t* hqc256_ss64,
    const uint8_t* salt, size_t salt_len,
    const uint8_t* context, size_t context_len,
    uint8_t* out64) {
    if (!mlkem1024_ss32 || !hqc256_ss64 || !out64) return -1;
    std::array<uint8_t, 96> ikm{};
    std::copy_n(mlkem1024_ss32, 32, ikm.begin());
    std::copy_n(hqc256_ss64, 64, ikm.begin() + 32);

    static constexpr char kDomain[] = "SLYTHER_PQC_DUAL_KEM_MLKEM1024_HQC256_V1";
    std::vector<uint8_t> info(sizeof(kDomain) - 1 + context_len);
    std::memcpy(info.data(), kDomain, sizeof(kDomain) - 1);
    if (context && context_len > 0) {
        std::memcpy(info.data() + sizeof(kDomain) - 1, context, context_len);
    }

    int rc = sc_hkdf_sha512(ikm.data(), ikm.size(), salt, salt_len, info.data(), info.size(), out64, 64);
    OPENSSL_cleanse(ikm.data(), ikm.size());
    return rc;
}

}  // extern "C"
