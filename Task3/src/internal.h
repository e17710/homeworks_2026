#ifndef SYMCRYPTO_INTERNAL_H
#define SYMCRYPTO_INTERNAL_H

#include "symcrypto.h"
#include <string.h>

#define SC_CPU_SSSE3  SC_FEATURE_SSSE3
#define SC_CPU_AESNI  SC_FEATURE_AESNI
#define SC_CPU_AVX2   SC_FEATURE_AVX2
#define SC_CPU_PCLMUL SC_FEATURE_PCLMUL
#define SC_CPU_VAES   SC_FEATURE_VAES

static inline uint32_t sc_load32be(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static inline void sc_store32be(uint8_t *p, uint32_t x) {
    p[0] = (uint8_t)(x >> 24);
    p[1] = (uint8_t)(x >> 16);
    p[2] = (uint8_t)(x >> 8);
    p[3] = (uint8_t)x;
}

static inline uint64_t sc_load64be(const uint8_t *p) {
    return ((uint64_t)sc_load32be(p) << 32) | sc_load32be(p + 4);
}

static inline void sc_store64be(uint8_t *p, uint64_t x) {
    sc_store32be(p, (uint32_t)(x >> 32));
    sc_store32be(p + 4, (uint32_t)x);
}

static inline uint32_t sc_rotl32(uint32_t x, unsigned n) {
    return (x << n) | (x >> (32u - n));
}

void sc_secure_zero(void *p, size_t n);
int sc_buffers_valid(const uint8_t *in, uint8_t *out, size_t n);

sc_status sc_aes_init(sc_cipher_ctx *, const uint8_t *, size_t, sc_backend);
sc_status sc_sm4_init(sc_cipher_ctx *, const uint8_t *, size_t, sc_backend);
sc_status sc_gift128_init(sc_cipher_ctx *, const uint8_t *, size_t, sc_backend);
sc_status sc_twine_init(sc_cipher_ctx *, const uint8_t *, size_t, sc_backend);

void sc_aes_encrypt(const sc_cipher_ctx *, const uint8_t *, uint8_t *);
void sc_aes_decrypt(const sc_cipher_ctx *, const uint8_t *, uint8_t *);
void sc_sm4_encrypt(const sc_cipher_ctx *, const uint8_t *, uint8_t *);
void sc_sm4_decrypt(const sc_cipher_ctx *, const uint8_t *, uint8_t *);
void sc_gift128_encrypt(const sc_cipher_ctx *, const uint8_t *, uint8_t *);
void sc_gift128_decrypt(const sc_cipher_ctx *, const uint8_t *, uint8_t *);
void sc_twine_encrypt(const sc_cipher_ctx *, const uint8_t *, uint8_t *);
void sc_twine_decrypt(const sc_cipher_ctx *, const uint8_t *, uint8_t *);

void sc_aes_encrypt_many(const sc_cipher_ctx *, const uint8_t *, uint8_t *, size_t);
void sc_sm4_encrypt_many(const sc_cipher_ctx *, const uint8_t *, uint8_t *, size_t);
void sc_gift128_encrypt_many(const sc_cipher_ctx *, const uint8_t *, uint8_t *, size_t);
void sc_twine_encrypt_many(const sc_cipher_ctx *, const uint8_t *, uint8_t *, size_t);
void sc_aes_decrypt_many(const sc_cipher_ctx *, const uint8_t *, uint8_t *, size_t);
void sc_sm4_decrypt_many(const sc_cipher_ctx *, const uint8_t *, uint8_t *, size_t);
void sc_gift128_decrypt_many(const sc_cipher_ctx *, const uint8_t *, uint8_t *, size_t);
void sc_twine_decrypt_many(const sc_cipher_ctx *, const uint8_t *, uint8_t *, size_t);

#endif
