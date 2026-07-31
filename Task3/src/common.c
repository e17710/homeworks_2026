#include "internal.h"

#include <stdint.h>

void sc_secure_zero(void *p, size_t n) {
    volatile uint8_t *v = (volatile uint8_t *)p;
    while (n-- != 0u) {
        *v++ = 0;
    }
}

int sc_buffers_valid(const uint8_t *in, uint8_t *out, size_t n) {
    uintptr_t a;
    uintptr_t b;
    if (n == 0u) return 1;
    if (in == NULL || out == NULL) return 0;
    if (in == out) return 1;
    a = (uintptr_t)in;
    b = (uintptr_t)out;
    return a < b ? n <= b - a : n <= a - b;
}

uint32_t sc_cpu_features(void) {
    uint32_t f = 0;
#if (defined(__x86_64__) || defined(__i386__)) && (defined(__GNUC__) || defined(__clang__))
    __builtin_cpu_init();
    if (__builtin_cpu_supports("ssse3")) f |= SC_CPU_SSSE3;
    if (__builtin_cpu_supports("aes")) f |= SC_CPU_AESNI;
    if (__builtin_cpu_supports("avx2")) f |= SC_CPU_AVX2;
    if (__builtin_cpu_supports("pclmul")) f |= SC_CPU_PCLMUL;
    if (__builtin_cpu_supports("vaes")) f |= SC_CPU_VAES;
#endif
    return f;
}

const char *sc_status_string(sc_status s) {
    switch (s) {
        case SC_OK: return "success";
        case SC_ERR_ARGUMENT: return "invalid argument";
        case SC_ERR_KEY_SIZE: return "invalid key size";
        case SC_ERR_LENGTH: return "invalid length";
        case SC_ERR_UNSUPPORTED: return "unsupported combination";
        case SC_ERR_AUTH: return "authentication failed";
        case SC_ERR_COUNTER_WRAP: return "counter wrapped";
        case SC_ERR_BACKEND: return "backend unavailable";
        default: return "unknown error";
    }
}

const char *sc_algorithm_name(sc_algorithm a) {
    switch (a) {
        case SC_AES: return "AES";
        case SC_SM4: return "SM4";
        case SC_GIFT128: return "GIFT-128";
        case SC_TWINE: return "TWINE";
        default: return "unknown";
    }
}

const char *sc_backend_name(sc_backend b) {
    switch (b) {
        case SC_BACKEND_AUTO: return "auto";
        case SC_BACKEND_REFERENCE: return "reference";
        case SC_BACKEND_TTABLE: return "t-table";
        case SC_BACKEND_SIMD: return "SIMD-shuffle";
        case SC_BACKEND_HARDWARE: return "hardware";
        default: return "unknown";
    }
}

sc_status sc_cipher_init(sc_cipher_ctx *ctx, sc_algorithm a,
                         const uint8_t *key, size_t key_len, sc_backend b) {
    if (ctx == NULL || key == NULL) return SC_ERR_ARGUMENT;
    memset(ctx, 0, sizeof(*ctx));
    ctx->algorithm = a;
    switch (a) {
        case SC_AES: return sc_aes_init(ctx, key, key_len, b);
        case SC_SM4: return sc_sm4_init(ctx, key, key_len, b);
        case SC_GIFT128: return sc_gift128_init(ctx, key, key_len, b);
        case SC_TWINE: return sc_twine_init(ctx, key, key_len, b);
        default: return SC_ERR_ARGUMENT;
    }
}

void sc_cipher_clear(sc_cipher_ctx *ctx) {
    if (ctx != NULL) sc_secure_zero(ctx, sizeof(*ctx));
}

sc_status sc_encrypt_block(const sc_cipher_ctx *ctx,
                           const uint8_t *in, uint8_t *out) {
    if (ctx == NULL || !sc_buffers_valid(in, out, ctx->block_size))
        return SC_ERR_ARGUMENT;
    switch (ctx->algorithm) {
        case SC_AES: sc_aes_encrypt(ctx, in, out); break;
        case SC_SM4: sc_sm4_encrypt(ctx, in, out); break;
        case SC_GIFT128: sc_gift128_encrypt(ctx, in, out); break;
        case SC_TWINE: sc_twine_encrypt(ctx, in, out); break;
        default: return SC_ERR_ARGUMENT;
    }
    return SC_OK;
}

sc_status sc_decrypt_block(const sc_cipher_ctx *ctx,
                           const uint8_t *in, uint8_t *out) {
    if (ctx == NULL || !sc_buffers_valid(in, out, ctx->block_size))
        return SC_ERR_ARGUMENT;
    switch (ctx->algorithm) {
        case SC_AES: sc_aes_decrypt(ctx, in, out); break;
        case SC_SM4: sc_sm4_decrypt(ctx, in, out); break;
        case SC_GIFT128: sc_gift128_decrypt(ctx, in, out); break;
        case SC_TWINE: sc_twine_decrypt(ctx, in, out); break;
        default: return SC_ERR_ARGUMENT;
    }
    return SC_OK;
}

sc_status sc_encrypt_blocks(const sc_cipher_ctx *ctx,
                            const uint8_t *in, uint8_t *out, size_t n) {
    size_t bytes;
    if (ctx == NULL) return SC_ERR_ARGUMENT;
    if (n > SIZE_MAX / ctx->block_size) return SC_ERR_LENGTH;
    bytes = n * ctx->block_size;
    if (!sc_buffers_valid(in, out, bytes)) return SC_ERR_ARGUMENT;
    if (n == 0u) return SC_OK;
    switch (ctx->algorithm) {
        case SC_AES: sc_aes_encrypt_many(ctx, in, out, n); break;
        case SC_SM4: sc_sm4_encrypt_many(ctx, in, out, n); break;
        case SC_GIFT128: sc_gift128_encrypt_many(ctx, in, out, n); break;
        case SC_TWINE: sc_twine_encrypt_many(ctx, in, out, n); break;
        default: return SC_ERR_ARGUMENT;
    }
    return SC_OK;
}

sc_status sc_decrypt_blocks(const sc_cipher_ctx *ctx,
                            const uint8_t *in, uint8_t *out, size_t n) {
    if (ctx == NULL || n > SIZE_MAX / ctx->block_size) return SC_ERR_ARGUMENT;
    if (!sc_buffers_valid(in, out, n * ctx->block_size)) return SC_ERR_ARGUMENT;
    if (n == 0u) return SC_OK;
    switch (ctx->algorithm) {
        case SC_AES: sc_aes_decrypt_many(ctx,in,out,n); break;
        case SC_SM4: sc_sm4_decrypt_many(ctx,in,out,n); break;
        case SC_GIFT128: sc_gift128_decrypt_many(ctx,in,out,n); break;
        case SC_TWINE: sc_twine_decrypt_many(ctx,in,out,n); break;
        default: return SC_ERR_ARGUMENT;
    }
    return SC_OK;
}
