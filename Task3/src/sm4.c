#include "internal.h"

#include <stdatomic.h>

#if defined(__x86_64__) || defined(__i386__)
#include <immintrin.h>
#endif

static const uint8_t sm4_sbox[256] = {
0xd6,0x90,0xe9,0xfe,0xcc,0xe1,0x3d,0xb7,0x16,0xb6,0x14,0xc2,0x28,0xfb,0x2c,0x05,
0x2b,0x67,0x9a,0x76,0x2a,0xbe,0x04,0xc3,0xaa,0x44,0x13,0x26,0x49,0x86,0x06,0x99,
0x9c,0x42,0x50,0xf4,0x91,0xef,0x98,0x7a,0x33,0x54,0x0b,0x43,0xed,0xcf,0xac,0x62,
0xe4,0xb3,0x1c,0xa9,0xc9,0x08,0xe8,0x95,0x80,0xdf,0x94,0xfa,0x75,0x8f,0x3f,0xa6,
0x47,0x07,0xa7,0xfc,0xf3,0x73,0x17,0xba,0x83,0x59,0x3c,0x19,0xe6,0x85,0x4f,0xa8,
0x68,0x6b,0x81,0xb2,0x71,0x64,0xda,0x8b,0xf8,0xeb,0x0f,0x4b,0x70,0x56,0x9d,0x35,
0x1e,0x24,0x0e,0x5e,0x63,0x58,0xd1,0xa2,0x25,0x22,0x7c,0x3b,0x01,0x21,0x78,0x87,
0xd4,0x00,0x46,0x57,0x9f,0xd3,0x27,0x52,0x4c,0x36,0x02,0xe7,0xa0,0xc4,0xc8,0x9e,
0xea,0xbf,0x8a,0xd2,0x40,0xc7,0x38,0xb5,0xa3,0xf7,0xf2,0xce,0xf9,0x61,0x15,0xa1,
0xe0,0xae,0x5d,0xa4,0x9b,0x34,0x1a,0x55,0xad,0x93,0x32,0x30,0xf5,0x8c,0xb1,0xe3,
0x1d,0xf6,0xe2,0x2e,0x82,0x66,0xca,0x60,0xc0,0x29,0x23,0xab,0x0d,0x53,0x4e,0x6f,
0xd5,0xdb,0x37,0x45,0xde,0xfd,0x8e,0x2f,0x03,0xff,0x6a,0x72,0x6d,0x6c,0x5b,0x51,
0x8d,0x1b,0xaf,0x92,0xbb,0xdd,0xbc,0x7f,0x11,0xd9,0x5c,0x41,0x1f,0x10,0x5a,0xd8,
0x0a,0xc1,0x31,0x88,0xa5,0xcd,0x7b,0xbd,0x2d,0x74,0xd0,0x12,0xb8,0xe5,0xb4,0xb0,
0x89,0x69,0x97,0x4a,0x0c,0x96,0x77,0x7e,0x65,0xb9,0xf1,0x09,0xc5,0x6e,0xc6,0x84,
0x18,0xf0,0x7d,0xec,0x3a,0xdc,0x4d,0x20,0x79,0xee,0x5f,0x3e,0xd7,0xcb,0x39,0x48
};

static const uint32_t sm4_fk[4] = {0xa3b1bac6,0x56aa3350,0x677d9197,0xb27022dc};
static const uint32_t sm4_ck[32] = {
0x00070e15,0x1c232a31,0x383f464d,0x545b6269,0x70777e85,0x8c939aa1,0xa8afb6bd,0xc4cbd2d9,
0xe0e7eef5,0xfc030a11,0x181f262d,0x343b4249,0x50575e65,0x6c737a81,0x888f969d,0xa4abb2b9,
0xc0c7ced5,0xdce3eaf1,0xf8ff060d,0x141b2229,0x30373e45,0x4c535a61,0x686f767d,0x848b9299,
0xa0a7aeb5,0xbcc3cad1,0xd8dfe6ed,0xf4fb0209,0x10171e25,0x2c333a41,0x484f565d,0x646b7279
};

static uint32_t sm4_tab[4][256];
static atomic_int sm4_table_state = 0;

static uint32_t sm4_tau(uint32_t x) {
    return ((uint32_t)sm4_sbox[x>>24]<<24) |
           ((uint32_t)sm4_sbox[(x>>16)&255u]<<16) |
           ((uint32_t)sm4_sbox[(x>>8)&255u]<<8) |
           sm4_sbox[x&255u];
}

static uint32_t sm4_l(uint32_t x) {
    return x ^ sc_rotl32(x,2) ^ sc_rotl32(x,10) ^ sc_rotl32(x,18) ^ sc_rotl32(x,24);
}

static void sm4_tables_init(void) {
    int expected=0;
    unsigned p,x;
    if (atomic_load_explicit(&sm4_table_state,memory_order_acquire)==2) return;
    if (atomic_compare_exchange_strong(&sm4_table_state,&expected,1)) {
        for(p=0;p<4u;++p) for(x=0;x<256u;++x)
            sm4_tab[p][x]=sm4_l((uint32_t)sm4_sbox[x] << (24u-8u*p));
        atomic_store_explicit(&sm4_table_state,2,memory_order_release);
    } else {
        while(atomic_load_explicit(&sm4_table_state,memory_order_acquire)!=2) {}
    }
}

static uint32_t sm4_ttable(uint32_t x) {
    return sm4_tab[0][x>>24]^sm4_tab[1][(x>>16)&255u]^
           sm4_tab[2][(x>>8)&255u]^sm4_tab[3][x&255u];
}

static uint32_t sm4_tref(uint32_t x) { return sm4_l(sm4_tau(x)); }

static uint32_t sm4_rk(const sc_cipher_ctx *ctx,unsigned i){
    uint32_t k;
    memcpy(&k,ctx->round_keys+4u*i,4);
    return k;
}

static void sm4_crypt(const sc_cipher_ctx *ctx,const uint8_t *in,uint8_t *out,int dec) {
    uint32_t x[36];
    unsigned i;
    x[0]=sc_load32be(in); x[1]=sc_load32be(in+4); x[2]=sc_load32be(in+8); x[3]=sc_load32be(in+12);
    for(i=0;i<32u;++i) {
        uint32_t k=sm4_rk(ctx,dec ? 31u-i : i);
        uint32_t q=x[i+1u]^x[i+2u]^x[i+3u]^k;
        x[i+4u]=x[i]^((ctx->backend==SC_BACKEND_REFERENCE)?sm4_tref(q):sm4_ttable(q));
    }
    sc_store32be(out,x[35]); sc_store32be(out+4,x[34]);
    sc_store32be(out+8,x[33]); sc_store32be(out+12,x[32]);
}

#if defined(__x86_64__) || defined(__i386__)
__attribute__((target("avx2")))
static void sm4_avx2_eight(const sc_cipher_ctx *ctx,const uint8_t *in,uint8_t *out,int dec) {
    uint32_t a[4][8], z[4][8];
    __m256i x0,x1,x2,x3;
    unsigned i,j;
    for(j=0;j<8u;++j) for(i=0;i<4u;++i) a[i][j]=sc_load32be(in+16u*j+4u*i);
    x0=_mm256_loadu_si256((const __m256i *)(const void *)a[0]);
    x1=_mm256_loadu_si256((const __m256i *)(const void *)a[1]);
    x2=_mm256_loadu_si256((const __m256i *)(const void *)a[2]);
    x3=_mm256_loadu_si256((const __m256i *)(const void *)a[3]);
    for(i=0;i<32u;++i) {
        __m256i q=_mm256_xor_si256(_mm256_xor_si256(x1,x2),_mm256_xor_si256(x3,_mm256_set1_epi32((int)sm4_rk(ctx,dec?31u-i:i))));
        __m256i i0=_mm256_srli_epi32(q,24);
        __m256i i1=_mm256_and_si256(_mm256_srli_epi32(q,16),_mm256_set1_epi32(255));
        __m256i i2=_mm256_and_si256(_mm256_srli_epi32(q,8),_mm256_set1_epi32(255));
        __m256i i3=_mm256_and_si256(q,_mm256_set1_epi32(255));
        __m256i t=_mm256_i32gather_epi32((const int *)sm4_tab[0],i0,4);
        t=_mm256_xor_si256(t,_mm256_i32gather_epi32((const int *)sm4_tab[1],i1,4));
        t=_mm256_xor_si256(t,_mm256_i32gather_epi32((const int *)sm4_tab[2],i2,4));
        t=_mm256_xor_si256(t,_mm256_i32gather_epi32((const int *)sm4_tab[3],i3,4));
        t=_mm256_xor_si256(t,x0);
        x0=x1;x1=x2;x2=x3;x3=t;
    }
    _mm256_storeu_si256((__m256i *)(void *)z[0],x3);
    _mm256_storeu_si256((__m256i *)(void *)z[1],x2);
    _mm256_storeu_si256((__m256i *)(void *)z[2],x1);
    _mm256_storeu_si256((__m256i *)(void *)z[3],x0);
    for(j=0;j<8u;++j) for(i=0;i<4u;++i) sc_store32be(out+16u*j+4u*i,z[i][j]);
}
#endif

sc_status sc_sm4_init(sc_cipher_ctx *ctx,const uint8_t *key,size_t n,sc_backend b) {
    uint32_t k[36];
    uint32_t f=sc_cpu_features();
    unsigned i;
    if(n!=16u) return SC_ERR_KEY_SIZE;
    if(b==SC_BACKEND_AUTO) b=(f&SC_CPU_AVX2)?SC_BACKEND_SIMD:SC_BACKEND_TTABLE;
    if(b==SC_BACKEND_HARDWARE) return SC_ERR_BACKEND;
    if(b==SC_BACKEND_SIMD && !(f&SC_CPU_AVX2)) return SC_ERR_BACKEND;
    if(b!=SC_BACKEND_REFERENCE && b!=SC_BACKEND_TTABLE && b!=SC_BACKEND_SIMD) return SC_ERR_BACKEND;
    sm4_tables_init();
    for(i=0;i<4u;++i) k[i]=sc_load32be(key+4u*i)^sm4_fk[i];
    for(i=0;i<32u;++i) {
        uint32_t q=sm4_tau(k[i+1]^k[i+2]^k[i+3]^sm4_ck[i]);
        k[i+4]=k[i]^q^sc_rotl32(q,13)^sc_rotl32(q,23);
        memcpy(ctx->round_keys+4u*i,&k[i+4],4);
    }
    sc_secure_zero(k,sizeof(k));
    ctx->backend=b;ctx->block_size=16;ctx->key_size=16;ctx->rounds=32;
    return SC_OK;
}

void sc_sm4_encrypt(const sc_cipher_ctx *ctx,const uint8_t *in,uint8_t *out){sm4_crypt(ctx,in,out,0);}
void sc_sm4_decrypt(const sc_cipher_ctx *ctx,const uint8_t *in,uint8_t *out){sm4_crypt(ctx,in,out,1);}

void sc_sm4_encrypt_many(const sc_cipher_ctx *ctx,const uint8_t *in,uint8_t *out,size_t n){
    size_t i=0;
#if defined(__x86_64__) || defined(__i386__)
    if(ctx->backend==SC_BACKEND_SIMD)
        for(;i+8u<=n;i+=8u) sm4_avx2_eight(ctx,in+16u*i,out+16u*i,0);
#endif
    for(;i<n;++i) sc_sm4_encrypt(ctx,in+16u*i,out+16u*i);
}

void sc_sm4_decrypt_many(const sc_cipher_ctx *ctx,const uint8_t *in,uint8_t *out,size_t n){
    size_t i=0;
#if defined(__x86_64__) || defined(__i386__)
    if(ctx->backend==SC_BACKEND_SIMD)
        for(;i+8u<=n;i+=8u)sm4_avx2_eight(ctx,in+16u*i,out+16u*i,1);
#endif
    for(;i<n;++i)sc_sm4_decrypt(ctx,in+16u*i,out+16u*i);
}
