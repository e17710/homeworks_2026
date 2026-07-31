#include "sm3.h"

#if defined(__aarch64__) && defined(__ARM_NEON)

#include <arm_neon.h>
#include <string.h>

static const uint32_t sm3_iv_neon[8] = {
    0x7380166fU, 0x4914b2b9U, 0x172442d7U, 0xda8a0600U,
    0xa96f30bcU, 0x163138aaU, 0xe38dee4dU, 0xb0fb0e4eU
};

static uint32_t load_be32_neon(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static void store_be32_neon(uint8_t *p, uint32_t x)
{
    p[0] = (uint8_t)(x >> 24);
    p[1] = (uint8_t)(x >> 16);
    p[2] = (uint8_t)(x >> 8);
    p[3] = (uint8_t)x;
}

static uint32x4_t rotl128(uint32x4_t x, int n)
{
    return vorrq_u32(vshlq_n_u32(x, n), vshrq_n_u32(x, 32 - n));
}

static uint32x4_t p0_128(uint32x4_t x)
{
    return veorq_u32(veorq_u32(x, rotl128(x, 9)), rotl128(x, 17));
}

static uint32x4_t p1_128(uint32x4_t x)
{
    return veorq_u32(veorq_u32(x, rotl128(x, 15)), rotl128(x, 23));
}

static int make_one_block_neon(const uint8_t *msg, size_t len, uint8_t block[64])
{
    if (len > 55)
        return -1;
    memset(block, 0, 64);
    memcpy(block, msg, len);
    block[len] = 0x80U;
    uint64_t bit_len = (uint64_t)len * 8U;
    for (int i = 0; i < 8; i++)
        block[56 + i] = (uint8_t)(bit_len >> (56 - 8 * i));
    return 0;
}

static uint32x4_t vload4_neon(const uint8_t b[4][64], int word)
{
    uint32_t lane[4] = {
        load_be32_neon(b[0] + 4 * word),
        load_be32_neon(b[1] + 4 * word),
        load_be32_neon(b[2] + 4 * word),
        load_be32_neon(b[3] + 4 * word)
    };
    return vld1q_u32(lane);
}

int sm3_hash4_neon(const uint8_t *msg[4], const size_t len[4],
                   uint8_t out[4][SM3_DIGEST_SIZE])
{
    uint8_t blocks[4][64];
    uint32x4_t w[68], wp[64];
    uint32x4_t a, b, c, d, e, f, g, h;

    for (int i = 0; i < 4; i++) {
        if (make_one_block_neon(msg[i], len[i], blocks[i]) != 0)
            return -1;
    }

    for (int j = 0; j < 16; j++)
        w[j] = vload4_neon(blocks, j);

    for (int j = 16; j < 68; j++) {
        uint32x4_t x = veorq_u32(veorq_u32(w[j - 16], w[j - 9]),
                                 rotl128(w[j - 3], 15));
        w[j] = veorq_u32(veorq_u32(p1_128(x), rotl128(w[j - 13], 7)), w[j - 6]);
    }

    for (int j = 0; j < 64; j++)
        wp[j] = veorq_u32(w[j], w[j + 4]);

    a = vdupq_n_u32(sm3_iv_neon[0]);
    b = vdupq_n_u32(sm3_iv_neon[1]);
    c = vdupq_n_u32(sm3_iv_neon[2]);
    d = vdupq_n_u32(sm3_iv_neon[3]);
    e = vdupq_n_u32(sm3_iv_neon[4]);
    f = vdupq_n_u32(sm3_iv_neon[5]);
    g = vdupq_n_u32(sm3_iv_neon[6]);
    h = vdupq_n_u32(sm3_iv_neon[7]);

    for (int j = 0; j < 64; j++) {
        uint32x4_t tj = vdupq_n_u32((j < 16) ? 0x79cc4519U : 0x7a879d8aU);
        uint32x4_t ss1 = rotl128(vaddq_u32(vaddq_u32(rotl128(a, 12), e),
                                           rotl128(tj, j & 31)), 7);
        uint32x4_t ss2 = veorq_u32(ss1, rotl128(a, 12));
        uint32x4_t ff, gg;
        if (j < 16) {
            ff = veorq_u32(veorq_u32(a, b), c);
            gg = veorq_u32(veorq_u32(e, f), g);
        } else {
            ff = vorrq_u32(vorrq_u32(vandq_u32(a, b), vandq_u32(a, c)), vandq_u32(b, c));
            gg = vorrq_u32(vandq_u32(e, f), vandq_u32(vmvnq_u32(e), g));
        }
        uint32x4_t tt1 = vaddq_u32(vaddq_u32(ff, d), vaddq_u32(ss2, wp[j]));
        uint32x4_t tt2 = vaddq_u32(vaddq_u32(gg, h), vaddq_u32(ss1, w[j]));
        d = c;
        c = rotl128(b, 9);
        b = a;
        a = tt1;
        h = g;
        g = rotl128(f, 19);
        f = e;
        e = p0_128(tt2);
    }

    uint32x4_t v[8] = {
        veorq_u32(a, vdupq_n_u32(sm3_iv_neon[0])),
        veorq_u32(b, vdupq_n_u32(sm3_iv_neon[1])),
        veorq_u32(c, vdupq_n_u32(sm3_iv_neon[2])),
        veorq_u32(d, vdupq_n_u32(sm3_iv_neon[3])),
        veorq_u32(e, vdupq_n_u32(sm3_iv_neon[4])),
        veorq_u32(f, vdupq_n_u32(sm3_iv_neon[5])),
        veorq_u32(g, vdupq_n_u32(sm3_iv_neon[6])),
        veorq_u32(h, vdupq_n_u32(sm3_iv_neon[7]))
    };

    for (int i = 0; i < 8; i++) {
        uint32_t lane[4];
        vst1q_u32(lane, v[i]);
        for (int k = 0; k < 4; k++)
            store_be32_neon(out[k] + 4 * i, lane[k]);
    }
    return 0;
}

#else
int sm3_hash4_neon(const uint8_t *msg[4], const size_t len[4],
                   uint8_t out[4][SM3_DIGEST_SIZE])
{
    (void)msg;
    (void)len;
    (void)out;
    return -1;
}
#endif
