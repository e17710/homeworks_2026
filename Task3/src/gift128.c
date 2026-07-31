#include "internal.h"

#include <stdatomic.h>

#if defined(__x86_64__) || defined(__i386__)
#include <immintrin.h>
#endif

static const uint8_t gift_s[16]={1,10,4,12,6,15,3,9,2,13,11,7,5,0,8,14};
static const uint8_t gift_si[16]={13,0,8,6,2,12,4,11,14,7,1,10,3,9,15,5};
static const uint8_t gift_rc[40]={
0x01,0x03,0x07,0x0f,0x1f,0x3e,0x3d,0x3b,0x37,0x2f,
0x1e,0x3c,0x39,0x33,0x27,0x0e,0x1d,0x3a,0x35,0x2b,
0x16,0x2c,0x18,0x30,0x21,0x02,0x05,0x0b,0x17,0x2e,
0x1c,0x38,0x31,0x23,0x06,0x0d,0x1b,0x36,0x2d,0x1a
};
static const uint8_t gift_p[128]={
0,33,66,99,96,1,34,67,64,97,2,35,32,65,98,3,
4,37,70,103,100,5,38,71,68,101,6,39,36,69,102,7,
8,41,74,107,104,9,42,75,72,105,10,43,40,73,106,11,
12,45,78,111,108,13,46,79,76,109,14,47,44,77,110,15,
16,49,82,115,112,17,50,83,80,113,18,51,48,81,114,19,
20,53,86,119,116,21,54,87,84,117,22,55,52,85,118,23,
24,57,90,123,120,25,58,91,88,121,26,59,56,89,122,27,
28,61,94,127,124,29,62,95,92,125,30,63,60,93,126,31
};

static uint8_t gift_pi[128];
static uint64_t gift_tab[32][16][2];
static uint64_t gift_ptab[32][16][2];
static atomic_int gift_table_state=0;

static void bytes_to_cells(const uint8_t in[16],uint8_t c[32]){
    unsigned i;
    for(i=0;i<16u;++i){
        c[31u-2u*i]=(uint8_t)(in[i]>>4);
        c[30u-2u*i]=(uint8_t)(in[i]&15u);
    }
}
static void cells_to_bytes(const uint8_t c[32],uint8_t out[16]){
    unsigned i;
    for(i=0;i<16u;++i)
        out[i]=(uint8_t)((c[31u-2u*i]<<4)|c[30u-2u*i]);
}
static void cells_to_bits(const uint8_t c[32],uint8_t bits[16]){
    unsigned i,j;
    memset(bits,0,16);
    for(i=0;i<32u;++i) for(j=0;j<4u;++j)
        bits[(4u*i+j)>>3]|=(uint8_t)(((c[i]>>j)&1u)<<((4u*i+j)&7u));
}
static void bits_to_cells(const uint8_t bits[16],uint8_t c[32]){
    unsigned i,j;
    for(i=0;i<32u;++i){
        c[i]=0;
        for(j=0;j<4u;++j)
            c[i]|=(uint8_t)((((unsigned)bits[(4u*i+j)>>3]>>((4u*i+j)&7u))&1u)<<j);
    }
}

static void gift_tables_init(void){
    int expected=0;
    unsigned i,x,j;
    if(atomic_load_explicit(&gift_table_state,memory_order_acquire)==2)return;
    if(atomic_compare_exchange_strong(&gift_table_state,&expected,1)){
        for(i=0;i<128u;++i)gift_pi[gift_p[i]]=(uint8_t)i;
        memset(gift_tab,0,sizeof(gift_tab));
        memset(gift_ptab,0,sizeof(gift_ptab));
        for(i=0;i<32u;++i)for(x=0;x<16u;++x){
            uint8_t s=gift_s[x];
            for(j=0;j<4u;++j)if(((unsigned)s>>j)&1u){
                unsigned d=gift_p[4u*i+j];
                gift_tab[i][x][d>>6]|=(uint64_t)1u<<(d&63u);
            }
            for(j=0;j<4u;++j)if((x>>j)&1u){
                unsigned d=gift_p[4u*i+j];
                gift_ptab[i][x][d>>6]|=(uint64_t)1u<<(d&63u);
            }
        }
        atomic_store_explicit(&gift_table_state,2,memory_order_release);
    }else while(atomic_load_explicit(&gift_table_state,memory_order_acquire)!=2){}
}

static void gift_perm_ref(uint8_t c[32]){
    uint8_t a[16],b[16]={0};
    unsigned i;
    cells_to_bits(c,a);
    for(i=0;i<128u;++i)
        b[gift_p[i]>>3]|=(uint8_t)((((unsigned)a[i>>3]>>(i&7u))&1u)<<(gift_p[i]&7u));
    bits_to_cells(b,c);
}
static void gift_perm_table(uint8_t c[32],int substituted){
    uint64_t lo=0,hi=0;
    unsigned i;
    for(i=0;i<32u;++i){
        const uint64_t *v=substituted?gift_ptab[i][c[i]]:gift_tab[i][c[i]];
        lo|=v[0];hi|=v[1];
    }
    for(i=0;i<16u;++i){
        c[i]=(uint8_t)((lo>>(4u*i))&15u);
        c[16u+i]=(uint8_t)((hi>>(4u*i))&15u);
    }
}
static void gift_inv_perm(uint8_t c[32]){
    uint8_t a[16],b[16]={0};
    unsigned i;
    cells_to_bits(c,a);
    for(i=0;i<128u;++i)
        b[gift_pi[i]>>3]|=(uint8_t)((((unsigned)a[i>>3]>>(i&7u))&1u)<<(gift_pi[i]&7u));
    bits_to_cells(b,c);
}

static void gift_add_key(uint8_t c[32],const uint8_t *rk,unsigned r){
    uint8_t bits[16];
    unsigned i;
    cells_to_bits(c,bits);
    for(i=0;i<32u;++i){
        uint8_t u=(uint8_t)(((unsigned)rk[8u*r+(i>>3)]>>(i&7u))&1u);
        uint8_t v=(uint8_t)(((unsigned)rk[8u*r+4u+(i>>3)]>>(i&7u))&1u);
        bits[(4u*i+1u)>>3]^=(uint8_t)(u<<((4u*i+1u)&7u));
        bits[(4u*i+2u)>>3]^=(uint8_t)(v<<((4u*i+2u)&7u));
    }
    for(i=0;i<6u;++i)
        bits[(4u*i+3u)>>3]^=(uint8_t)(((gift_rc[r]>>i)&1u)<<((4u*i+3u)&7u));
    bits[15]^=0x80u;
    bits_to_cells(bits,c);
}

#if defined(__x86_64__) || defined(__i386__)
__attribute__((target("ssse3")))
static void gift_sub_simd(uint8_t c[32]){
    const __m128i tab=_mm_setr_epi8(1,10,4,12,6,15,3,9,2,13,11,7,5,0,8,14);
    __m128i a=_mm_loadu_si128((const __m128i *)(const void *)c);
    __m128i b=_mm_loadu_si128((const __m128i *)(const void *)(c+16));
    _mm_storeu_si128((__m128i *)(void *)c,_mm_shuffle_epi8(tab,a));
    _mm_storeu_si128((__m128i *)(void *)(c+16),_mm_shuffle_epi8(tab,b));
}
__attribute__((target("ssse3")))
static void gift_invsub_simd(uint8_t c[32]){
    const __m128i tab=_mm_setr_epi8(13,0,8,6,2,12,4,11,14,7,1,10,3,9,15,5);
    __m128i a=_mm_loadu_si128((const __m128i *)(const void *)c);
    __m128i b=_mm_loadu_si128((const __m128i *)(const void *)(c+16));
    _mm_storeu_si128((__m128i *)(void *)c,_mm_shuffle_epi8(tab,a));
    _mm_storeu_si128((__m128i *)(void *)(c+16),_mm_shuffle_epi8(tab,b));
}
#endif

void sc_gift128_encrypt(const sc_cipher_ctx *ctx,const uint8_t *in,uint8_t *out){
    uint8_t c[32];
    unsigned r,i;
    bytes_to_cells(in,c);
    for(r=0;r<40u;++r){
        if(ctx->backend==SC_BACKEND_TTABLE){
            gift_perm_table(c,0);
        }else{
#if defined(__x86_64__) || defined(__i386__)
            if(ctx->backend==SC_BACKEND_SIMD){
                gift_sub_simd(c);
                gift_perm_table(c,1);
            }else
#endif
            {
                for(i=0;i<32u;++i)c[i]=gift_s[c[i]];
                gift_perm_ref(c);
            }
        }
        gift_add_key(c,ctx->round_keys,r);
    }
    cells_to_bytes(c,out);
}

void sc_gift128_decrypt(const sc_cipher_ctx *ctx,const uint8_t *in,uint8_t *out){
    uint8_t c[32];
    unsigned r,i;
    bytes_to_cells(in,c);
    for(r=40u;r-- >0u;){
        gift_add_key(c,ctx->round_keys,r);
        gift_inv_perm(c);
#if defined(__x86_64__) || defined(__i386__)
        if(ctx->backend==SC_BACKEND_SIMD)gift_invsub_simd(c);
        else
#endif
            for(i=0;i<32u;++i)c[i]=gift_si[c[i]];
    }
    cells_to_bytes(c,out);
}

sc_status sc_gift128_init(sc_cipher_ctx *ctx,const uint8_t *key,size_t n,sc_backend b){
    uint8_t k[32],t[32];
    uint32_t f=sc_cpu_features();
    unsigned r,i,j;
    if(n!=16u)return SC_ERR_KEY_SIZE;
    if(b==SC_BACKEND_AUTO)b=(f&SC_CPU_SSSE3)?SC_BACKEND_SIMD:SC_BACKEND_TTABLE;
    if(b==SC_BACKEND_HARDWARE)return SC_ERR_BACKEND;
    if(b==SC_BACKEND_SIMD && !(f&SC_CPU_SSSE3))return SC_ERR_BACKEND;
    if(b!=SC_BACKEND_REFERENCE&&b!=SC_BACKEND_TTABLE&&b!=SC_BACKEND_SIMD)return SC_ERR_BACKEND;
    gift_tables_init();
    bytes_to_cells(key,k);
    memset(ctx->round_keys,0,320);
    for(r=0;r<40u;++r){
        for(i=0;i<32u;++i){
            unsigned bit=i;
            uint8_t u=(uint8_t)(((unsigned)k[bit>>2]>>(bit&3u))&1u);
            bit=i+64u;
            ctx->round_keys[8u*r+(i>>3)]|=(uint8_t)(u<<(i&7u));
            ctx->round_keys[8u*r+4u+(i>>3)]|=(uint8_t)((((unsigned)k[bit>>2]>>(bit&3u))&1u)<<(i&7u));
        }
        for(i=0;i<32u;++i)t[i]=k[(i+8u)&31u];
        for(i=0;i<24u;++i)k[i]=t[i];
        k[24]=t[27];k[25]=t[24];k[26]=t[25];k[27]=t[26];
        for(j=0;j<4u;++j)
            k[28u+j]=(uint8_t)(((t[28u+j]&12u)>>2)|((t[28u+((j+1u)&3u)]&3u)<<2));
    }
    sc_secure_zero(k,sizeof(k));sc_secure_zero(t,sizeof(t));
    ctx->backend=b;ctx->block_size=16;ctx->key_size=16;ctx->rounds=40;
    return SC_OK;
}

void sc_gift128_encrypt_many(const sc_cipher_ctx *ctx,const uint8_t *in,uint8_t *out,size_t n){
    size_t i;
    for(i=0;i<n;++i)sc_gift128_encrypt(ctx,in+16u*i,out+16u*i);
}
void sc_gift128_decrypt_many(const sc_cipher_ctx *ctx,const uint8_t *in,uint8_t *out,size_t n){
    size_t i;for(i=0;i<n;++i)sc_gift128_decrypt(ctx,in+16u*i,out+16u*i);
}
