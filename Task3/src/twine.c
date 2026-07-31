#include "internal.h"

#include <stdatomic.h>

#if defined(__x86_64__) || defined(__i386__)
#include <immintrin.h>
#endif

static const uint8_t tw_s[16]={12,0,15,10,2,11,9,5,8,3,13,7,1,14,6,4};
static const uint8_t tw_pi[16]={5,0,1,4,7,12,3,8,13,6,9,2,15,10,11,14};
static const uint8_t tw_pii[16]={1,2,11,6,3,0,9,4,7,10,13,14,5,8,15,12};
static const uint8_t tw_con[35]={
0x01,0x02,0x04,0x08,0x10,0x20,0x03,0x06,0x0c,0x18,0x30,0x23,
0x05,0x0a,0x14,0x28,0x13,0x26,0x0f,0x1e,0x3c,0x3b,0x35,0x29,
0x11,0x22,0x07,0x0e,0x1c,0x38,0x33,0x25,0x09,0x12,0x24
};

static void tw_unpack(const uint8_t in[8],uint8_t x[16]){
    unsigned i;
    for(i=0;i<8u;++i){x[2u*i]=(uint8_t)(in[i]>>4);x[2u*i+1u]=(uint8_t)(in[i]&15u);}
}
static void tw_pack(const uint8_t x[16],uint8_t out[8]){
    unsigned i;
    for(i=0;i<8u;++i)out[i]=(uint8_t)((x[2u*i]<<4)|x[2u*i+1u]);
}
static void tw_f_ref(uint8_t x[16],const uint8_t *rk){
    unsigned i;
    for(i=0;i<8u;++i)x[2u*i+1u]^=tw_s[x[2u*i]^rk[i]];
}
static void tw_f_table(uint8_t x[16],const uint8_t *rk){
    static uint8_t pair[256];
    static atomic_int state=0;
    int expected=0;
    unsigned i;
    if(atomic_load_explicit(&state,memory_order_acquire)!=2&&
       atomic_compare_exchange_strong(&state,&expected,1)){
        unsigned z;
        for(z=0;z<256u;++z)pair[z]=(uint8_t)((z&15u)^tw_s[z>>4]);
        atomic_store_explicit(&state,2,memory_order_release);
    }else while(atomic_load_explicit(&state,memory_order_acquire)!=2){}
    for(i=0;i<8u;++i)
        x[2u*i+1u]=pair[((unsigned)(x[2u*i]^rk[i])<<4)|x[2u*i+1u]];
}
static void tw_perm(uint8_t x[16],const uint8_t p[16]){
    uint8_t y[16];
    unsigned i;
    for(i=0;i<16u;++i)y[p[i]]=x[i];
    memcpy(x,y,16);
}

#if defined(__x86_64__) || defined(__i386__)
__attribute__((target("ssse3")))
static void tw_round_simd(uint8_t x[16],const uint8_t *rk,int permute){
    const __m128i sbox=_mm_setr_epi8(12,0,15,10,2,11,9,5,8,3,13,7,1,14,6,4);
    const __m128i dup=_mm_setr_epi8(0,0,2,2,4,4,6,6,8,8,10,10,12,12,14,14);
    const __m128i odd=_mm_setr_epi8(0,-1,0,-1,0,-1,0,-1,0,-1,0,-1,0,-1,0,-1);
    const __m128i invp=_mm_setr_epi8(1,2,11,6,3,0,9,4,7,10,13,14,5,8,15,12);
    uint8_t kv[16]={0};
    __m128i v,k,e,s;
    unsigned i;
    for(i=0;i<8u;++i)kv[2u*i+1u]=rk[i];
    v=_mm_loadu_si128((const __m128i *)(const void *)x);
    k=_mm_loadu_si128((const __m128i *)(const void *)kv);
    e=_mm_xor_si128(_mm_shuffle_epi8(v,dup),k);
    s=_mm_and_si128(_mm_shuffle_epi8(sbox,e),odd);
    v=_mm_xor_si128(v,s);
    if(permute)v=_mm_shuffle_epi8(v,invp);
    _mm_storeu_si128((__m128i *)(void *)x,v);
}
#endif

void sc_twine_encrypt(const sc_cipher_ctx *ctx,const uint8_t *in,uint8_t *out){
    uint8_t x[16];
    unsigned r;
    tw_unpack(in,x);
    for(r=0;r<36u;++r){
#if defined(__x86_64__) || defined(__i386__)
        if(ctx->backend==SC_BACKEND_SIMD)
            tw_round_simd(x,ctx->round_keys+8u*r,r!=35u);
        else
#endif
        {
            if(ctx->backend==SC_BACKEND_TTABLE)tw_f_table(x,ctx->round_keys+8u*r);
            else tw_f_ref(x,ctx->round_keys+8u*r);
            if(r!=35u)tw_perm(x,tw_pi);
        }
    }
    tw_pack(x,out);
}

void sc_twine_decrypt(const sc_cipher_ctx *ctx,const uint8_t *in,uint8_t *out){
    uint8_t x[16];
    unsigned r;
    tw_unpack(in,x);
 #if defined(__x86_64__) || defined(__i386__)
    if(ctx->backend==SC_BACKEND_SIMD)tw_round_simd(x,ctx->round_keys+35u*8u,0);
    else
 #endif
        tw_f_ref(x,ctx->round_keys+35u*8u);
    for(r=35u;r-- >0u;){
        tw_perm(x,tw_pii);
 #if defined(__x86_64__) || defined(__i386__)
        if(ctx->backend==SC_BACKEND_SIMD)tw_round_simd(x,ctx->round_keys+8u*r,0);
        else
 #endif
            tw_f_ref(x,ctx->round_keys+8u*r);
    }
    tw_pack(x,out);
}

sc_status sc_twine_init(sc_cipher_ctx *ctx,const uint8_t *key,size_t n,sc_backend b){
    uint8_t k[32],t[32];
    static const uint8_t idx80[8]={1,3,4,6,13,14,15,16};
    static const uint8_t idx128[8]={2,3,12,15,17,18,28,31};
    const uint8_t *idx;
    uint32_t f=sc_cpu_features();
    unsigned cells,r,i,total;
    if(n!=10u&&n!=16u)return SC_ERR_KEY_SIZE;
    if(b==SC_BACKEND_AUTO)b=(f&SC_CPU_SSSE3)?SC_BACKEND_SIMD:SC_BACKEND_TTABLE;
    if(b==SC_BACKEND_HARDWARE)return SC_ERR_BACKEND;
    if(b==SC_BACKEND_SIMD&&!(f&SC_CPU_SSSE3))return SC_ERR_BACKEND;
    if(b!=SC_BACKEND_REFERENCE&&b!=SC_BACKEND_TTABLE&&b!=SC_BACKEND_SIMD)return SC_ERR_BACKEND;
    cells=(unsigned)(2u*n);total=cells;idx=n==10u?idx80:idx128;
    for(i=0;i<(unsigned)n;++i){k[2u*i]=(uint8_t)(key[i]>>4);k[2u*i+1u]=(uint8_t)(key[i]&15u);}
    for(r=0;r<36u;++r){
        for(i=0;i<8u;++i)ctx->round_keys[8u*r+i]=k[idx[i]];
        if(r==35u)break;
        k[1]^=tw_s[k[0]];
        k[4]^=tw_s[k[16]];
        if(n==16u)k[23]^=tw_s[k[30]];
        k[7]^=(uint8_t)(tw_con[r]>>3);
        k[19]^=(uint8_t)(tw_con[r]&7u);
        {uint8_t z=k[0];k[0]=k[1];k[1]=k[2];k[2]=k[3];k[3]=z;}
        for(i=0;i<total;++i)t[i]=k[(i+4u)%total];
        memcpy(k,t,total);
    }
    sc_secure_zero(k,sizeof(k));sc_secure_zero(t,sizeof(t));
    ctx->backend=b;ctx->block_size=8;ctx->key_size=n;ctx->rounds=36;
    return SC_OK;
}

void sc_twine_encrypt_many(const sc_cipher_ctx *ctx,const uint8_t *in,uint8_t *out,size_t n){
    size_t i;
    for(i=0;i<n;++i)sc_twine_encrypt(ctx,in+8u*i,out+8u*i);
}
void sc_twine_decrypt_many(const sc_cipher_ctx *ctx,const uint8_t *in,uint8_t *out,size_t n){
    size_t i;for(i=0;i<n;++i)sc_twine_decrypt(ctx,in+8u*i,out+8u*i);
}
