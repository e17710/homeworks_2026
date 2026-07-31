#include "sm3.h"

#include <stdio.h>
#include <string.h>

static const uint32_t sm3_iv[8] = {
    0x7380166fU, 0x4914b2b9U, 0x172442d7U, 0xda8a0600U,
    0xa96f30bcU, 0x163138aaU, 0xe38dee4dU, 0xb0fb0e4eU
};

static uint32_t load_be32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static void store_be32(uint8_t *p, uint32_t x)
{
    p[0] = (uint8_t)(x >> 24);
    p[1] = (uint8_t)(x >> 16);
    p[2] = (uint8_t)(x >> 8);
    p[3] = (uint8_t)x;
}

static uint32_t rotl32(uint32_t x, unsigned n)
{
    return (x << n) | (x >> (32U - n));
}

static uint32_t p0(uint32_t x)
{
    return x ^ rotl32(x, 9) ^ rotl32(x, 17);
}

static uint32_t p1(uint32_t x)
{
    return x ^ rotl32(x, 15) ^ rotl32(x, 23);
}

static void sm3_compress(uint32_t state[8], const uint8_t block[SM3_BLOCK_SIZE])
{
    uint32_t w[68], wp[64];
    uint32_t a, b, c, d, e, f, g, h;

    for (int j = 0; j < 16; j++)
        w[j] = load_be32(block + 4 * j);

    for (int j = 16; j < 68; j++) {
        uint32_t x = w[j - 16] ^ w[j - 9] ^ rotl32(w[j - 3], 15);
        w[j] = p1(x) ^ rotl32(w[j - 13], 7) ^ w[j - 6];
    }

    for (int j = 0; j < 64; j++)
        wp[j] = w[j] ^ w[j + 4];

    a = state[0];
    b = state[1];
    c = state[2];
    d = state[3];
    e = state[4];
    f = state[5];
    g = state[6];
    h = state[7];

    for (int j = 0; j < 64; j++) {
        uint32_t tj = (j < 16) ? 0x79cc4519U : 0x7a879d8aU;
        uint32_t ss1 = rotl32(rotl32(a, 12) + e + rotl32(tj, j & 31), 7);
        uint32_t ss2 = ss1 ^ rotl32(a, 12);
        uint32_t ff = (j < 16) ? (a ^ b ^ c) : ((a & b) | (a & c) | (b & c));
        uint32_t gg = (j < 16) ? (e ^ f ^ g) : ((e & f) | ((~e) & g));
        uint32_t tt1 = ff + d + ss2 + wp[j];
        uint32_t tt2 = gg + h + ss1 + w[j];

        d = c;
        c = rotl32(b, 9);
        b = a;
        a = tt1;
        h = g;
        g = rotl32(f, 19);
        f = e;
        e = p0(tt2);
    }

    state[0] ^= a;
    state[1] ^= b;
    state[2] ^= c;
    state[3] ^= d;
    state[4] ^= e;
    state[5] ^= f;
    state[6] ^= g;
    state[7] ^= h;
}

void sm3_hash(const uint8_t *msg, size_t len, uint8_t out[SM3_DIGEST_SIZE])
{
    uint32_t state[8];
    uint8_t block[SM3_BLOCK_SIZE];
    uint64_t bit_len = (uint64_t)len * 8U;

    memcpy(state, sm3_iv, sizeof(state));

    while (len >= SM3_BLOCK_SIZE) {
        sm3_compress(state, msg);
        msg += SM3_BLOCK_SIZE;
        len -= SM3_BLOCK_SIZE;
    }

    memset(block, 0, sizeof(block));
    memcpy(block, msg, len);
    block[len] = 0x80U;

    if (len >= 56) {
        sm3_compress(state, block);
        memset(block, 0, sizeof(block));
    }

    for (int i = 0; i < 8; i++)
        block[56 + i] = (uint8_t)(bit_len >> (56 - 8 * i));

    sm3_compress(state, block);

    for (int i = 0; i < 8; i++)
        store_be32(out + 4 * i, state[i]);
}

void sm3_print_hex(const uint8_t digest[SM3_DIGEST_SIZE])
{
    for (int i = 0; i < SM3_DIGEST_SIZE; i++)
        printf("%02x", digest[i]);
}
