#ifndef SYMCRYPTO_H
#define SYMCRYPTO_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define SC_MAX_BLOCK_SIZE 16u
#define SC_MAX_ROUND_KEYS 512u
#define SC_FEATURE_SSSE3  (1u << 0)
#define SC_FEATURE_AESNI  (1u << 1)
#define SC_FEATURE_AVX2   (1u << 2)
#define SC_FEATURE_PCLMUL (1u << 3)
#define SC_FEATURE_VAES   (1u << 4)

typedef enum {
    SC_OK = 0,
    SC_ERR_ARGUMENT = -1,
    SC_ERR_KEY_SIZE = -2,
    SC_ERR_LENGTH = -3,
    SC_ERR_UNSUPPORTED = -4,
    SC_ERR_AUTH = -5,
    SC_ERR_COUNTER_WRAP = -6,
    SC_ERR_BACKEND = -7
} sc_status;

typedef enum {
    SC_AES = 1,
    SC_SM4 = 2,
    SC_GIFT128 = 3,
    SC_TWINE = 4
} sc_algorithm;

typedef enum {
    SC_BACKEND_AUTO = 0,
    SC_BACKEND_REFERENCE = 1,
    SC_BACKEND_TTABLE = 2,
    SC_BACKEND_SIMD = 3,
    SC_BACKEND_HARDWARE = 4
} sc_backend;

typedef struct {
    sc_algorithm algorithm;
    sc_backend backend;
    size_t block_size;
    size_t key_size;
    unsigned rounds;
    uint8_t round_keys[SC_MAX_ROUND_KEYS];
} sc_cipher_ctx;

typedef struct {
    sc_cipher_ctx data;
    sc_cipher_ctx tweak;
} sc_xts_ctx;

const char *sc_status_string(sc_status status);
const char *sc_algorithm_name(sc_algorithm algorithm);
const char *sc_backend_name(sc_backend backend);
uint32_t sc_cpu_features(void);

sc_status sc_cipher_init(sc_cipher_ctx *ctx, sc_algorithm algorithm,
                         const uint8_t *key, size_t key_len,
                         sc_backend requested_backend);
void sc_cipher_clear(sc_cipher_ctx *ctx);

sc_status sc_encrypt_block(const sc_cipher_ctx *ctx,
                           const uint8_t *input, uint8_t *output);
sc_status sc_decrypt_block(const sc_cipher_ctx *ctx,
                           const uint8_t *input, uint8_t *output);
sc_status sc_encrypt_blocks(const sc_cipher_ctx *ctx,
                            const uint8_t *input, uint8_t *output,
                            size_t block_count);
sc_status sc_decrypt_blocks(const sc_cipher_ctx *ctx,
                            const uint8_t *input, uint8_t *output,
                            size_t block_count);

sc_status sc_ctr_crypt(const sc_cipher_ctx *ctx, const uint8_t *counter,
                       size_t counter_len, const uint8_t *input,
                       uint8_t *output, size_t length);

sc_status sc_gcm_encrypt(const sc_cipher_ctx *ctx,
                         const uint8_t *nonce, size_t nonce_len,
                         const uint8_t *aad, size_t aad_len,
                         const uint8_t *plaintext, uint8_t *ciphertext,
                         size_t length, uint8_t *tag, size_t tag_len);
sc_status sc_gcm_decrypt(const sc_cipher_ctx *ctx,
                         const uint8_t *nonce, size_t nonce_len,
                         const uint8_t *aad, size_t aad_len,
                         const uint8_t *ciphertext, uint8_t *plaintext,
                         size_t length, const uint8_t *tag, size_t tag_len);

sc_status sc_xts_init(sc_xts_ctx *ctx, sc_algorithm algorithm,
                      const uint8_t *double_key, size_t key_len,
                      sc_backend requested_backend);
void sc_xts_clear(sc_xts_ctx *ctx);
sc_status sc_xts_encrypt(const sc_xts_ctx *ctx, const uint8_t tweak[16],
                         const uint8_t *plaintext, uint8_t *ciphertext,
                         size_t length);
sc_status sc_xts_decrypt(const sc_xts_ctx *ctx, const uint8_t tweak[16],
                         const uint8_t *ciphertext, uint8_t *plaintext,
                         size_t length);

#ifdef __cplusplus
}
#endif
#endif
