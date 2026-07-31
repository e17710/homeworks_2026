#ifndef SM3_H
#define SM3_H

#include <stddef.h>
#include <stdint.h>

#define SM3_DIGEST_SIZE 32
#define SM3_BLOCK_SIZE 64

void sm3_hash(const uint8_t *msg, size_t len, uint8_t out[SM3_DIGEST_SIZE]);
void sm3_print_hex(const uint8_t digest[SM3_DIGEST_SIZE]);

int sm3_hash4_avx2(const uint8_t *msg[4], const size_t len[4],
                   uint8_t out[4][SM3_DIGEST_SIZE]);
int sm3_hash16_avx512(const uint8_t *msg[16], const size_t len[16],
                      uint8_t out[16][SM3_DIGEST_SIZE]);
int sm3_hash4_neon(const uint8_t *msg[4], const size_t len[4],
                   uint8_t out[4][SM3_DIGEST_SIZE]);

#endif
