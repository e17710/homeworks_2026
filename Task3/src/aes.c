#include "internal.h"

#include <stdatomic.h>

#if defined(__x86_64__) || defined(__i386__)
#include <immintrin.h>
#endif

static const uint8_t aes_sbox[256] = {
0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16
};

static uint8_t aes_isbox[256];
static uint32_t aes_te[4][256];
static atomic_int aes_tables_state = 0;

static uint8_t xtime(uint8_t x) {
    uint8_t shifted=(uint8_t)(x<<1);
    return (uint8_t)(shifted^(uint8_t)((unsigned)(x>>7)*0x1bu));
}

static uint8_t gmul(uint8_t a, uint8_t b) {
    uint8_t r = 0;
    while (b != 0u) {
        r ^= (uint8_t)(a & (uint8_t)-(int)(b & 1u));
        a = xtime(a);
        b >>= 1;
    }
    return r;
}

static void aes_tables_init(void) {
    int expected = 0;
    unsigned x;
    if (atomic_load_explicit(&aes_tables_state, memory_order_acquire) == 2) return;
    if (atomic_compare_exchange_strong(&aes_tables_state, &expected, 1)) {
        for (x = 0; x < 256u; ++x) {
            uint8_t s = aes_sbox[x];
            uint8_t s2 = xtime(s);
            uint8_t s3 = (uint8_t)(s2 ^ s);
            aes_isbox[s] = (uint8_t)x;
            aes_te[0][x] = ((uint32_t)s2 << 24) | ((uint32_t)s << 16) |
                           ((uint32_t)s << 8) | s3;
            aes_te[1][x] = ((uint32_t)s3 << 24) | ((uint32_t)s2 << 16) |
                           ((uint32_t)s << 8) | s;
            aes_te[2][x] = ((uint32_t)s << 24) | ((uint32_t)s3 << 16) |
                           ((uint32_t)s2 << 8) | s;
            aes_te[3][x] = ((uint32_t)s << 24) | ((uint32_t)s << 16) |
                           ((uint32_t)s3 << 8) | s2;
        }
        atomic_store_explicit(&aes_tables_state, 2, memory_order_release);
    } else {
        while (atomic_load_explicit(&aes_tables_state, memory_order_acquire) != 2) {}
    }
}

static void add_key(uint8_t s[16], const uint8_t *rk) {
    unsigned i;
    for (i = 0; i < 16u; ++i) s[i] ^= rk[i];
}

static void sub_shift(uint8_t s[16]) {
    uint8_t t[16];
    unsigned r, c;
    for (r = 0; r < 4u; ++r)
        for (c = 0; c < 4u; ++c)
            t[4u * c + r] = aes_sbox[s[4u * ((c + r) & 3u) + r]];
    memcpy(s, t, 16);
}

static void inv_shift_sub(uint8_t s[16]) {
    uint8_t t[16];
    unsigned r, c;
    for (r = 0; r < 4u; ++r)
        for (c = 0; c < 4u; ++c)
            t[4u * c + r] = aes_isbox[s[4u * ((c + 4u - r) & 3u) + r]];
    memcpy(s, t, 16);
}

static void mix_columns(uint8_t s[16]) {
    unsigned c;
    for (c = 0; c < 4u; ++c) {
        uint8_t *a = s + 4u * c;
        uint8_t x = (uint8_t)(a[0] ^ a[1] ^ a[2] ^ a[3]);
        uint8_t y = a[0];
        a[0] ^= x ^ xtime((uint8_t)(a[0] ^ a[1]));
        a[1] ^= x ^ xtime((uint8_t)(a[1] ^ a[2]));
        a[2] ^= x ^ xtime((uint8_t)(a[2] ^ a[3]));
        a[3] ^= x ^ xtime((uint8_t)(a[3] ^ y));
    }
}

static void inv_mix_columns(uint8_t s[16]) {
    unsigned c;
    for (c = 0; c < 4u; ++c) {
        uint8_t *a = s + 4u * c;
        uint8_t t0 = (uint8_t)(gmul(a[0],14) ^ gmul(a[1],11) ^
                               gmul(a[2],13) ^ gmul(a[3],9));
        uint8_t t1 = (uint8_t)(gmul(a[0],9) ^ gmul(a[1],14) ^
                               gmul(a[2],11) ^ gmul(a[3],13));
        uint8_t t2 = (uint8_t)(gmul(a[0],13) ^ gmul(a[1],9) ^
                               gmul(a[2],14) ^ gmul(a[3],11));
        uint8_t t3 = (uint8_t)(gmul(a[0],11) ^ gmul(a[1],13) ^
                               gmul(a[2],9) ^ gmul(a[3],14));
        a[0]=t0; a[1]=t1; a[2]=t2; a[3]=t3;
    }
}

static void aes_ref_encrypt(const sc_cipher_ctx *ctx, const uint8_t *in, uint8_t *out) {
    uint8_t s[16];
    unsigned r;
    memcpy(s, in, 16);
    add_key(s, ctx->round_keys);
    for (r = 1; r < ctx->rounds; ++r) {
        sub_shift(s);
        mix_columns(s);
        add_key(s, ctx->round_keys + 16u * r);
    }
    sub_shift(s);
    add_key(s, ctx->round_keys + 16u * ctx->rounds);
    memcpy(out, s, 16);
}

static void aes_ttable_encrypt(const sc_cipher_ctx *ctx, const uint8_t *in, uint8_t *out) {
    uint8_t s[16], t[16];
    unsigned r, c;
    memcpy(s, in, 16);
    add_key(s, ctx->round_keys);
    for (r = 1; r < ctx->rounds; ++r) {
        for (c = 0; c < 4u; ++c) {
            uint32_t w = aes_te[0][s[4u*c]] ^
                         aes_te[1][s[4u*((c+1u)&3u)+1u]] ^
                         aes_te[2][s[4u*((c+2u)&3u)+2u]] ^
                         aes_te[3][s[4u*((c+3u)&3u)+3u]] ^
                         sc_load32be(ctx->round_keys + 16u*r + 4u*c);
            sc_store32be(t + 4u*c, w);
        }
        memcpy(s, t, 16);
    }
    sub_shift(s);
    add_key(s, ctx->round_keys + 16u * ctx->rounds);
    memcpy(out, s, 16);
}

static void aes_ref_decrypt(const sc_cipher_ctx *ctx, const uint8_t *in, uint8_t *out) {
    uint8_t s[16];
    unsigned r;
    memcpy(s, in, 16);
    add_key(s, ctx->round_keys + 16u * ctx->rounds);
    for (r = ctx->rounds; r-- > 1u;) {
        inv_shift_sub(s);
        add_key(s, ctx->round_keys + 16u * r);
        inv_mix_columns(s);
    }
    inv_shift_sub(s);
    add_key(s, ctx->round_keys);
    memcpy(out, s, 16);
}

#if defined(__x86_64__) || defined(__i386__)
__attribute__((target("aes,sse2")))
static void aesni_encrypt_one(const sc_cipher_ctx *ctx, const uint8_t *in, uint8_t *out) {
    __m128i x = _mm_loadu_si128((const __m128i *)(const void *)in);
    unsigned r;
    x = _mm_xor_si128(x, _mm_loadu_si128((const __m128i *)(const void *)ctx->round_keys));
    for (r = 1; r < ctx->rounds; ++r)
        x = _mm_aesenc_si128(x, _mm_loadu_si128((const __m128i *)(const void *)(ctx->round_keys + 16u*r)));
    x = _mm_aesenclast_si128(x, _mm_loadu_si128((const __m128i *)(const void *)(ctx->round_keys + 16u*ctx->rounds)));
    _mm_storeu_si128((__m128i *)(void *)out, x);
}

__attribute__((target("aes,sse2")))
static void aesni_encrypt_four(const sc_cipher_ctx *ctx, const uint8_t *in, uint8_t *out) {
    __m128i x[4], k;
    unsigned i, r;
    k = _mm_loadu_si128((const __m128i *)(const void *)ctx->round_keys);
    for (i=0;i<4u;++i) x[i]=_mm_xor_si128(_mm_loadu_si128((const __m128i *)(const void *)(in+16u*i)),k);
    for (r=1;r<ctx->rounds;++r) {
        k=_mm_loadu_si128((const __m128i *)(const void *)(ctx->round_keys+16u*r));
        for(i=0;i<4u;++i) x[i]=_mm_aesenc_si128(x[i],k);
    }
    k=_mm_loadu_si128((const __m128i *)(const void *)(ctx->round_keys+16u*ctx->rounds));
    for(i=0;i<4u;++i) {
        x[i]=_mm_aesenclast_si128(x[i],k);
        _mm_storeu_si128((__m128i *)(void *)(out+16u*i),x[i]);
    }
}

__attribute__((target("aes,sse2")))
static void aesni_decrypt_many_hw(const sc_cipher_ctx *ctx,const uint8_t *in,uint8_t *out,size_t n){
    size_t done=0;
    while(done<n){
        __m128i x[4],k;
        size_t batch=n-done,i;
        unsigned r;
        if(batch>4u)batch=4u;
        k=_mm_loadu_si128((const __m128i *)(const void *)(ctx->round_keys+16u*ctx->rounds));
        for(i=0;i<batch;++i)x[i]=_mm_xor_si128(_mm_loadu_si128((const __m128i *)(const void *)(in+16u*(done+i))),k);
        for(r=ctx->rounds-1u;r>0u;--r){
            k=_mm_aesimc_si128(_mm_loadu_si128((const __m128i *)(const void *)(ctx->round_keys+16u*r)));
            for(i=0;i<batch;++i)x[i]=_mm_aesdec_si128(x[i],k);
        }
        k=_mm_loadu_si128((const __m128i *)(const void *)ctx->round_keys);
        for(i=0;i<batch;++i){
            x[i]=_mm_aesdeclast_si128(x[i],k);
            _mm_storeu_si128((__m128i *)(void *)(out+16u*(done+i)),x[i]);
        }
        done+=batch;
    }
}
#endif

sc_status sc_aes_init(sc_cipher_ctx *ctx, const uint8_t *key, size_t n, sc_backend b) {
    unsigned nk, nr, bytes, rcon = 1;
    uint8_t *rk = ctx->round_keys;
    uint32_t features = sc_cpu_features();
    if (n != 16u && n != 24u && n != 32u) return SC_ERR_KEY_SIZE;
    if (b == SC_BACKEND_AUTO) b = (features & SC_CPU_AESNI) ? SC_BACKEND_HARDWARE : SC_BACKEND_TTABLE;
    if (b == SC_BACKEND_HARDWARE && !(features & SC_CPU_AESNI)) return SC_ERR_BACKEND;
    if (b == SC_BACKEND_SIMD) return SC_ERR_BACKEND;
    if (b != SC_BACKEND_REFERENCE && b != SC_BACKEND_TTABLE && b != SC_BACKEND_HARDWARE)
        return SC_ERR_BACKEND;
    aes_tables_init();
    nk = (unsigned)(n / 4u);
    nr = nk + 6u;
    memcpy(rk, key, n);
    bytes = (unsigned)n;
    while (bytes < 16u * (nr + 1u)) {
        uint8_t t[4];
        unsigned i;
        memcpy(t, rk + bytes - 4u, 4);
        if ((bytes / 4u) % nk == 0u) {
            uint8_t z=t[0];
            t[0]=(uint8_t)(aes_sbox[t[1]] ^ rcon);
            t[1]=aes_sbox[t[2]]; t[2]=aes_sbox[t[3]]; t[3]=aes_sbox[z];
            rcon=xtime((uint8_t)rcon);
        } else if (nk > 6u && (bytes / 4u) % nk == 4u) {
            for (i=0;i<4u;++i) t[i]=aes_sbox[t[i]];
        }
        for (i=0;i<4u;++i) {
            rk[bytes]=(uint8_t)(rk[bytes-4u*nk]^t[i]);
            ++bytes;
        }
    }
    ctx->backend=b; ctx->block_size=16; ctx->key_size=n; ctx->rounds=nr;
    return SC_OK;
}

void sc_aes_encrypt(const sc_cipher_ctx *ctx, const uint8_t *in, uint8_t *out) {
#if defined(__x86_64__) || defined(__i386__)
    if (ctx->backend == SC_BACKEND_HARDWARE) { aesni_encrypt_one(ctx,in,out); return; }
#endif
    if (ctx->backend == SC_BACKEND_TTABLE) aes_ttable_encrypt(ctx,in,out);
    else aes_ref_encrypt(ctx,in,out);
}

void sc_aes_decrypt(const sc_cipher_ctx *ctx, const uint8_t *in, uint8_t *out) {
#if defined(__x86_64__) || defined(__i386__)
    if(ctx->backend==SC_BACKEND_HARDWARE){aesni_decrypt_many_hw(ctx,in,out,1);return;}
#endif
    aes_ref_decrypt(ctx,in,out);
}

void sc_aes_encrypt_many(const sc_cipher_ctx *ctx, const uint8_t *in, uint8_t *out, size_t n) {
    size_t i=0;
#if defined(__x86_64__) || defined(__i386__)
    if (ctx->backend == SC_BACKEND_HARDWARE) {
        for (; i+4u<=n; i+=4u) aesni_encrypt_four(ctx,in+16u*i,out+16u*i);
    }
#endif
    for (;i<n;++i) sc_aes_encrypt(ctx,in+16u*i,out+16u*i);
}

void sc_aes_decrypt_many(const sc_cipher_ctx *ctx,const uint8_t *in,uint8_t *out,size_t n){
#if defined(__x86_64__) || defined(__i386__)
    if(ctx->backend==SC_BACKEND_HARDWARE){aesni_decrypt_many_hw(ctx,in,out,n);return;}
#endif
    {size_t i;for(i=0;i<n;++i)aes_ref_decrypt(ctx,in+16u*i,out+16u*i);}
}
