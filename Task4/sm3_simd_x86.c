#include "sm3.h"

#if defined(__x86_64__) || defined(_M_X64) || defined(__i386) || defined(_M_IX86)

#include <immintrin.h>
#include <string.h>

#if defined(__AVX2__) || defined(__AVX512F__)
static const uint32_t sm3_iv_x86[8] = {
    0x7380166fU, 0x4914b2b9U, 0x172442d7U, 0xda8a0600U,
    0xa96f30bcU, 0x163138aaU, 0xe38dee4dU, 0xb0fb0e4eU
};

static uint32_t load_be32_x86(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static void store_be32_x86(uint8_t *p, uint32_t x)
{
    p[0] = (uint8_t)(x >> 24);
    p[1] = (uint8_t)(x >> 16);
    p[2] = (uint8_t)(x >> 8);
    p[3] = (uint8_t)x;
}

static int make_one_block(const uint8_t *msg, size_t len, uint8_t block[64])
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
#endif

#if defined(__AVX2__)
static __m256i rotl256(__m256i x, int n)
{
    return _mm256_or_si256(_mm256_slli_epi32(x, n),
                           _mm256_srli_epi32(x, 32 - n));
}

static __m256i p0_256(__m256i x)
{
    return _mm256_xor_si256(_mm256_xor_si256(x, rotl256(x, 9)), rotl256(x, 17));
}

static __m256i p1_256(__m256i x)
{
    return _mm256_xor_si256(_mm256_xor_si256(x, rotl256(x, 15)), rotl256(x, 23));
}

static __m256i vload4_dup(const uint8_t b[4][64], int word)
{
    return _mm256_setr_epi32(
        (int)load_be32_x86(b[0] + 4 * word), (int)load_be32_x86(b[1] + 4 * word),
        (int)load_be32_x86(b[2] + 4 * word), (int)load_be32_x86(b[3] + 4 * word),
        0, 0, 0, 0);
}

static void sm3_compress4_avx2(const uint8_t blocks[4][64],
                               uint32_t state[4][8])
{
    __m256i w[68], wp[64];
    __m256i a, b, c, d, e, f, g, h;
    const __m256i zero = _mm256_setzero_si256();

    for (int j = 0; j < 16; j++)
        w[j] = vload4_dup(blocks, j);

    for (int j = 16; j < 68; j++) {
        __m256i x = _mm256_xor_si256(_mm256_xor_si256(w[j - 16], w[j - 9]),
                                     rotl256(w[j - 3], 15));
        w[j] = _mm256_xor_si256(_mm256_xor_si256(p1_256(x), rotl256(w[j - 13], 7)),
                                w[j - 6]);
    }

    for (int j = 0; j < 64; j++)
        wp[j] = _mm256_xor_si256(w[j], w[j + 4]);

#define BROADCAST_IV(i) _mm256_set1_epi32((int)sm3_iv_x86[(i)])
    a = BROADCAST_IV(0);
    b = BROADCAST_IV(1);
    c = BROADCAST_IV(2);
    d = BROADCAST_IV(3);
    e = BROADCAST_IV(4);
    f = BROADCAST_IV(5);
    g = BROADCAST_IV(6);
    h = BROADCAST_IV(7);
#undef BROADCAST_IV

    for (int j = 0; j < 64; j++) {
        __m256i tj = _mm256_set1_epi32((int)((j < 16) ? 0x79cc4519U : 0x7a879d8aU));
        __m256i ss1 = rotl256(_mm256_add_epi32(_mm256_add_epi32(rotl256(a, 12), e),
                                               rotl256(tj, j & 31)), 7);
        __m256i ss2 = _mm256_xor_si256(ss1, rotl256(a, 12));
        __m256i ff, gg;
        if (j < 16) {
            ff = _mm256_xor_si256(_mm256_xor_si256(a, b), c);
            gg = _mm256_xor_si256(_mm256_xor_si256(e, f), g);
        } else {
            ff = _mm256_or_si256(_mm256_or_si256(_mm256_and_si256(a, b),
                                                 _mm256_and_si256(a, c)),
                                 _mm256_and_si256(b, c));
            gg = _mm256_or_si256(_mm256_and_si256(e, f),
                                 _mm256_and_si256(_mm256_xor_si256(e, _mm256_cmpeq_epi32(zero, zero)), g));
        }
        __m256i tt1 = _mm256_add_epi32(_mm256_add_epi32(ff, d),
                                       _mm256_add_epi32(ss2, wp[j]));
        __m256i tt2 = _mm256_add_epi32(_mm256_add_epi32(gg, h),
                                       _mm256_add_epi32(ss1, w[j]));
        d = c;
        c = rotl256(b, 9);
        b = a;
        a = tt1;
        h = g;
        g = rotl256(f, 19);
        f = e;
        e = p0_256(tt2);
    }

    __m256i v[8] = {
        _mm256_xor_si256(a, _mm256_set1_epi32((int)sm3_iv_x86[0])),
        _mm256_xor_si256(b, _mm256_set1_epi32((int)sm3_iv_x86[1])),
        _mm256_xor_si256(c, _mm256_set1_epi32((int)sm3_iv_x86[2])),
        _mm256_xor_si256(d, _mm256_set1_epi32((int)sm3_iv_x86[3])),
        _mm256_xor_si256(e, _mm256_set1_epi32((int)sm3_iv_x86[4])),
        _mm256_xor_si256(f, _mm256_set1_epi32((int)sm3_iv_x86[5])),
        _mm256_xor_si256(g, _mm256_set1_epi32((int)sm3_iv_x86[6])),
        _mm256_xor_si256(h, _mm256_set1_epi32((int)sm3_iv_x86[7]))
    };

    for (int i = 0; i < 8; i++) {
        uint32_t lane[8];
        _mm256_storeu_si256((__m256i *)lane, v[i]);
        for (int k = 0; k < 4; k++)
            state[k][i] = lane[k];
    }
}

int sm3_hash4_avx2(const uint8_t *msg[4], const size_t len[4],
                   uint8_t out[4][SM3_DIGEST_SIZE])
{
    uint8_t blocks[4][64];
    uint32_t state[4][8];

    for (int i = 0; i < 4; i++) {
        if (make_one_block(msg[i], len[i], blocks[i]) != 0)
            return -1;
    }

    sm3_compress4_avx2(blocks, state);
    for (int i = 0; i < 4; i++)
        for (int j = 0; j < 8; j++)
            store_be32_x86(out[i] + 4 * j, state[i][j]);
    return 0;
}
#else
int sm3_hash4_avx2(const uint8_t *msg[4], const size_t len[4],
                   uint8_t out[4][SM3_DIGEST_SIZE])
{
    (void)msg;
    (void)len;
    (void)out;
    return -1;
}
#endif

#if defined(__AVX512F__)
static __m512i rotl512(__m512i x, int n)
{
    return _mm512_or_si512(_mm512_slli_epi32(x, n),
                           _mm512_srli_epi32(x, 32 - n));
}

static __m512i p0_512(__m512i x)
{
    return _mm512_xor_si512(_mm512_xor_si512(x, rotl512(x, 9)), rotl512(x, 17));
}

static __m512i p1_512(__m512i x)
{
    return _mm512_xor_si512(_mm512_xor_si512(x, rotl512(x, 15)), rotl512(x, 23));
}

static __m512i vload16(const uint8_t b[16][64], int word)
{
    return _mm512_setr_epi32(
        (int)load_be32_x86(b[0] + 4 * word), (int)load_be32_x86(b[1] + 4 * word),
        (int)load_be32_x86(b[2] + 4 * word), (int)load_be32_x86(b[3] + 4 * word),
        (int)load_be32_x86(b[4] + 4 * word), (int)load_be32_x86(b[5] + 4 * word),
        (int)load_be32_x86(b[6] + 4 * word), (int)load_be32_x86(b[7] + 4 * word),
        (int)load_be32_x86(b[8] + 4 * word), (int)load_be32_x86(b[9] + 4 * word),
        (int)load_be32_x86(b[10] + 4 * word), (int)load_be32_x86(b[11] + 4 * word),
        (int)load_be32_x86(b[12] + 4 * word), (int)load_be32_x86(b[13] + 4 * word),
        (int)load_be32_x86(b[14] + 4 * word), (int)load_be32_x86(b[15] + 4 * word));
}

int sm3_hash16_avx512(const uint8_t *msg[16], const size_t len[16],
                      uint8_t out[16][SM3_DIGEST_SIZE])
{
    uint8_t blocks[16][64];
    __m512i w[68], wp[64];
    __m512i a, b, c, d, e, f, g, h;
    const __m512i all_one = _mm512_set1_epi32(-1);

    for (int i = 0; i < 16; i++) {
        if (make_one_block(msg[i], len[i], blocks[i]) != 0)
            return -1;
    }

    for (int j = 0; j < 16; j++)
        w[j] = vload16(blocks, j);

    for (int j = 16; j < 68; j++) {
        __m512i x = _mm512_xor_si512(_mm512_xor_si512(w[j - 16], w[j - 9]),
                                     rotl512(w[j - 3], 15));
        w[j] = _mm512_xor_si512(_mm512_xor_si512(p1_512(x), rotl512(w[j - 13], 7)),
                                w[j - 6]);
    }

    for (int j = 0; j < 64; j++)
        wp[j] = _mm512_xor_si512(w[j], w[j + 4]);

    a = _mm512_set1_epi32((int)sm3_iv_x86[0]);
    b = _mm512_set1_epi32((int)sm3_iv_x86[1]);
    c = _mm512_set1_epi32((int)sm3_iv_x86[2]);
    d = _mm512_set1_epi32((int)sm3_iv_x86[3]);
    e = _mm512_set1_epi32((int)sm3_iv_x86[4]);
    f = _mm512_set1_epi32((int)sm3_iv_x86[5]);
    g = _mm512_set1_epi32((int)sm3_iv_x86[6]);
    h = _mm512_set1_epi32((int)sm3_iv_x86[7]);

    for (int j = 0; j < 64; j++) {
        __m512i tj = _mm512_set1_epi32((int)((j < 16) ? 0x79cc4519U : 0x7a879d8aU));
        __m512i ss1 = rotl512(_mm512_add_epi32(_mm512_add_epi32(rotl512(a, 12), e),
                                               rotl512(tj, j & 31)), 7);
        __m512i ss2 = _mm512_xor_si512(ss1, rotl512(a, 12));
        __m512i ff, gg;
        if (j < 16) {
            ff = _mm512_xor_si512(_mm512_xor_si512(a, b), c);
            gg = _mm512_xor_si512(_mm512_xor_si512(e, f), g);
        } else {
            ff = _mm512_or_si512(_mm512_or_si512(_mm512_and_si512(a, b),
                                                 _mm512_and_si512(a, c)),
                                 _mm512_and_si512(b, c));
            gg = _mm512_or_si512(_mm512_and_si512(e, f),
                                 _mm512_and_si512(_mm512_xor_si512(e, all_one), g));
        }
        __m512i tt1 = _mm512_add_epi32(_mm512_add_epi32(ff, d),
                                       _mm512_add_epi32(ss2, wp[j]));
        __m512i tt2 = _mm512_add_epi32(_mm512_add_epi32(gg, h),
                                       _mm512_add_epi32(ss1, w[j]));
        d = c;
        c = rotl512(b, 9);
        b = a;
        a = tt1;
        h = g;
        g = rotl512(f, 19);
        f = e;
        e = p0_512(tt2);
    }

    __m512i v[8] = {
        _mm512_xor_si512(a, _mm512_set1_epi32((int)sm3_iv_x86[0])),
        _mm512_xor_si512(b, _mm512_set1_epi32((int)sm3_iv_x86[1])),
        _mm512_xor_si512(c, _mm512_set1_epi32((int)sm3_iv_x86[2])),
        _mm512_xor_si512(d, _mm512_set1_epi32((int)sm3_iv_x86[3])),
        _mm512_xor_si512(e, _mm512_set1_epi32((int)sm3_iv_x86[4])),
        _mm512_xor_si512(f, _mm512_set1_epi32((int)sm3_iv_x86[5])),
        _mm512_xor_si512(g, _mm512_set1_epi32((int)sm3_iv_x86[6])),
        _mm512_xor_si512(h, _mm512_set1_epi32((int)sm3_iv_x86[7]))
    };

    for (int i = 0; i < 8; i++) {
        uint32_t lane[16];
        _mm512_storeu_si512((void *)lane, v[i]);
        for (int k = 0; k < 16; k++)
            store_be32_x86(out[k] + 4 * i, lane[k]);
    }
    return 0;
}
#else
int sm3_hash16_avx512(const uint8_t *msg[16], const size_t len[16],
                      uint8_t out[16][SM3_DIGEST_SIZE])
{
    (void)msg;
    (void)len;
    (void)out;
    return -1;
}
#endif

#else
int sm3_hash4_avx2(const uint8_t *msg[4], const size_t len[4],
                   uint8_t out[4][SM3_DIGEST_SIZE])
{
    (void)msg;
    (void)len;
    (void)out;
    return -1;
}

int sm3_hash16_avx512(const uint8_t *msg[16], const size_t len[16],
                      uint8_t out[16][SM3_DIGEST_SIZE])
{
    (void)msg;
    (void)len;
    (void)out;
    return -1;
}
#endif
