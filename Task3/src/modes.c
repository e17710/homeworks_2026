#include "internal.h"

#if defined(__x86_64__) || defined(__i386__)
#include <immintrin.h>
#endif

static int add_be(uint8_t *v,size_t n,size_t add){
    size_t i=n;
    unsigned carry=0;
    while(i!=0u){
        unsigned part=(unsigned)(add&255u);
        unsigned sum=(unsigned)v[--i]+part+carry;
        v[i]=(uint8_t)sum;
        carry=sum>>8;
        add>>=8;
    }
    return add==0u&&carry==0u;
}

sc_status sc_ctr_crypt(const sc_cipher_ctx *ctx,const uint8_t *counter,
                       size_t counter_len,const uint8_t *in,uint8_t *out,size_t len){
    uint8_t ctr[SC_MAX_BLOCK_SIZE],last[SC_MAX_BLOCK_SIZE];
    uint8_t counters[16u*SC_MAX_BLOCK_SIZE],stream[16u*SC_MAX_BLOCK_SIZE];
    size_t blocks,batch,i,j,done=0,bs;
    if(ctx==NULL||counter==NULL)return SC_ERR_ARGUMENT;
    bs=ctx->block_size;
    if(counter_len!=bs)return SC_ERR_LENGTH;
    if(!sc_buffers_valid(in,out,len))return SC_ERR_ARGUMENT;
    if(len==0u)return SC_OK;
    blocks=len/bs+(len%bs!=0u);
    memcpy(last,counter,bs);
    if(!add_be(last,bs,blocks-1u))return SC_ERR_COUNTER_WRAP;
    memcpy(ctr,counter,bs);
    while(done<blocks){
        batch=blocks-done;
        if(batch>16u)batch=16u;
        for(i=0;i<batch;++i){
            memcpy(counters+i*bs,ctr,bs);
            if(done+i+1u<blocks)(void)add_be(ctr,bs,1u);
        }
        (void)sc_encrypt_blocks(ctx,counters,stream,batch);
        for(i=0;i<batch;++i){
            size_t take=len-(done+i)*bs;
            if(take>bs)take=bs;
            for(j=0;j<take;++j)out[(done+i)*bs+j]=in[(done+i)*bs+j]^stream[i*bs+j];
        }
        done+=batch;
    }
    sc_secure_zero(stream,sizeof(stream));
    sc_secure_zero(counters,sizeof(counters));
    sc_secure_zero(ctr,sizeof(ctr));
    return SC_OK;
}

static void xor16(uint8_t a[16],const uint8_t b[16]){
    unsigned i;for(i=0;i<16u;++i)a[i]^=b[i];
}

static void gf_mul_scalar(const uint8_t a[16],const uint8_t b[16],uint8_t out[16]){
    uint8_t z[16]={0},v[16];
    unsigned i,j;
    memcpy(v,b,16);
    for(i=0;i<128u;++i){
        uint8_t mask=(uint8_t)-(int)(((unsigned)a[i>>3]>>(7u-(i&7u)))&1u);
        uint8_t lsb=(uint8_t)(v[15]&1u);
        for(j=0;j<16u;++j)z[j]^=(uint8_t)(v[j]&mask);
        for(j=16u;j-- >0u;)
            v[j]=(uint8_t)((v[j]>>1)|((j!=0u?(v[j-1u]&1u):0u)<<7));
        if(lsb)v[0]^=0xe1u;
    }
    memcpy(out,z,16);
}

#if defined(__x86_64__) || defined(__i386__)
static uint8_t reverse8(uint8_t x){
    x=(uint8_t)(((x&0x55u)<<1)|((x>>1)&0x55u));
    x=(uint8_t)(((x&0x33u)<<2)|((x>>2)&0x33u));
    return (uint8_t)((x<<4)|(x>>4));
}

__attribute__((target("pclmul,sse2")))
static void gf_mul_pclmul(const uint8_t a[16],const uint8_t b[16],uint8_t out[16]){
    uint8_t ar[16],br[16],rr[16];
    uint64_t al,ah,bl,bh;
    unsigned i;
    for(i=0;i<16u;++i){ar[i]=reverse8(a[i]);br[i]=reverse8(b[i]);}
    memcpy(&al,ar,8);memcpy(&ah,ar+8,8);
    memcpy(&bl,br,8);memcpy(&bh,br+8,8);
    __m128i av=_mm_set_epi64x((long long)ah,(long long)al);
    __m128i bv=_mm_set_epi64x((long long)bh,(long long)bl);
    __m128i p00=_mm_clmulepi64_si128(av,bv,0x00);
    __m128i p11=_mm_clmulepi64_si128(av,bv,0x11);
    __m128i pc=_mm_xor_si128(_mm_clmulepi64_si128(av,bv,0x01),
                             _mm_clmulepi64_si128(av,bv,0x10));
    uint64_t q00[2],q11[2],qc[2],p[4];
    __m128i hv,rv,ql,qh,qo;
    uint64_t l[2],h[2],o[2];
    _mm_storeu_si128((__m128i *)(void *)q00,p00);
    _mm_storeu_si128((__m128i *)(void *)q11,p11);
    _mm_storeu_si128((__m128i *)(void *)qc,pc);
    p[0]=q00[0];p[1]=q00[1]^qc[0];p[2]=q11[0]^qc[1];p[3]=q11[1];
    hv=_mm_set_epi64x((long long)p[3],(long long)p[2]);
    rv=_mm_set_epi64x(0,0x87);
    ql=_mm_clmulepi64_si128(hv,rv,0x00);
    qh=_mm_clmulepi64_si128(_mm_set_epi64x(0,(long long)p[3]),rv,0x00);
    _mm_storeu_si128((__m128i *)(void *)l,ql);
    _mm_storeu_si128((__m128i *)(void *)h,qh);
    p[0]^=l[0];p[1]^=l[1]^h[0];
    qo=_mm_clmulepi64_si128(_mm_set_epi64x(0,(long long)h[1]),rv,0x00);
    _mm_storeu_si128((__m128i *)(void *)o,qo);
    p[0]^=o[0];p[1]^=o[1];
    memcpy(rr,p,16);
    for(i=0;i<16u;++i)out[i]=reverse8(rr[i]);
}
#endif

static void gf_mul(const uint8_t a[16],const uint8_t b[16],uint8_t out[16]){
#if defined(__x86_64__) || defined(__i386__)
    if(sc_cpu_features()&SC_CPU_PCLMUL){gf_mul_pclmul(a,b,out);return;}
#endif
    gf_mul_scalar(a,b,out);
}

static void ghash_update(uint8_t y[16],const uint8_t h[16],
                         const uint8_t *data,size_t len){
    uint8_t block[16];
    size_t take;
    while(len!=0u){
        take=len<16u?len:16u;
        memset(block,0,16);memcpy(block,data,take);
        xor16(y,block);gf_mul(y,h,y);
        data+=take;len-=take;
    }
}
static void store64be_local(uint8_t *p,uint64_t x){sc_store64be(p,x);}
static int inc32(uint8_t c[16]){
    uint32_t x=sc_load32be(c+12);
    ++x;sc_store32be(c+12,x);
    return x!=0u;
}
static sc_status gcm_j0(const uint8_t h[16],const uint8_t *nonce,size_t n,uint8_t j0[16]){
    uint8_t lens[16]={0};
    if(n!=0u&&nonce==NULL)return SC_ERR_ARGUMENT;
    if(n>UINT64_MAX/8u)return SC_ERR_LENGTH;
    if(n==12u){memcpy(j0,nonce,12);j0[12]=0;j0[13]=0;j0[14]=0;j0[15]=1;return SC_OK;}
    memset(j0,0,16);ghash_update(j0,h,nonce,n);
    store64be_local(lens+8,(uint64_t)n*8u);
    xor16(j0,lens);gf_mul(j0,h,j0);
    return SC_OK;
}
static sc_status gcm_tag(const sc_cipher_ctx *ctx,const uint8_t j0[16],
                         const uint8_t h[16],const uint8_t *aad,size_t aad_len,
                         const uint8_t *ct,size_t len,uint8_t tag[16]){
    uint8_t y[16]={0},lens[16],e[16];
    if(aad_len>UINT64_MAX/8u||len>UINT64_MAX/8u)return SC_ERR_LENGTH;
    if((aad_len!=0u&&aad==NULL)||(len!=0u&&ct==NULL))return SC_ERR_ARGUMENT;
    ghash_update(y,h,aad,aad_len);ghash_update(y,h,ct,len);
    store64be_local(lens,(uint64_t)aad_len*8u);
    store64be_local(lens+8,(uint64_t)len*8u);
    xor16(y,lens);gf_mul(y,h,y);
    (void)sc_encrypt_block(ctx,j0,e);
    memcpy(tag,y,16);xor16(tag,e);
    return SC_OK;
}
static sc_status gcm_ctr(const sc_cipher_ctx *ctx,const uint8_t j0[16],
                         const uint8_t *in,uint8_t *out,size_t len){
    uint8_t c[16],blocks[256],stream[256];
    size_t total=len/16u+(len%16u!=0u),done=0,batch,i,j,take;
    memcpy(c,j0,16);
    if(total>(size_t)(UINT32_MAX-sc_load32be(j0+12)))return SC_ERR_COUNTER_WRAP;
    while(done<total){
        batch=total-done;if(batch>16u)batch=16u;
        for(i=0;i<batch;++i){
            if(!inc32(c))return SC_ERR_COUNTER_WRAP;
            memcpy(blocks+16u*i,c,16);
        }
        (void)sc_encrypt_blocks(ctx,blocks,stream,batch);
        for(i=0;i<batch;++i){
            take=len-(done+i)*16u;if(take>16u)take=16u;
            for(j=0;j<take;++j)out[(done+i)*16u+j]=in[(done+i)*16u+j]^stream[16u*i+j];
        }
        done+=batch;
    }
    sc_secure_zero(stream,sizeof(stream));return SC_OK;
}

sc_status sc_gcm_encrypt(const sc_cipher_ctx *ctx,const uint8_t *nonce,size_t nonce_len,
                         const uint8_t *aad,size_t aad_len,const uint8_t *pt,uint8_t *ct,
                         size_t len,uint8_t *tag,size_t tag_len){
    uint8_t h[16]={0},j0[16],fulltag[16];
    sc_status s;
    if(ctx==NULL||ctx->block_size!=16u)return SC_ERR_UNSUPPORTED;
    if(tag==NULL||tag_len<12u||tag_len>16u)return SC_ERR_LENGTH;
    if(!sc_buffers_valid(pt,ct,len))return SC_ERR_ARGUMENT;
    (void)sc_encrypt_block(ctx,h,h);
    s=gcm_j0(h,nonce,nonce_len,j0);if(s!=SC_OK)return s;
    s=gcm_ctr(ctx,j0,pt,ct,len);if(s!=SC_OK)return s;
    s=gcm_tag(ctx,j0,h,aad,aad_len,ct,len,fulltag);
    if(s==SC_OK)memcpy(tag,fulltag,tag_len);
    sc_secure_zero(fulltag,sizeof(fulltag));return s;
}

sc_status sc_gcm_decrypt(const sc_cipher_ctx *ctx,const uint8_t *nonce,size_t nonce_len,
                         const uint8_t *aad,size_t aad_len,const uint8_t *ct,uint8_t *pt,
                         size_t len,const uint8_t *tag,size_t tag_len){
    uint8_t h[16]={0},j0[16],expected[16],diff=0;
    sc_status s;size_t i;
    if(ctx==NULL||ctx->block_size!=16u)return SC_ERR_UNSUPPORTED;
    if(tag==NULL||tag_len<12u||tag_len>16u)return SC_ERR_LENGTH;
    if(!sc_buffers_valid(ct,pt,len))return SC_ERR_ARGUMENT;
    (void)sc_encrypt_block(ctx,h,h);
    s=gcm_j0(h,nonce,nonce_len,j0);if(s!=SC_OK)return s;
    s=gcm_tag(ctx,j0,h,aad,aad_len,ct,len,expected);if(s!=SC_OK)return s;
    for(i=0;i<tag_len;++i)diff|=(uint8_t)(expected[i]^tag[i]);
    sc_secure_zero(expected,sizeof(expected));
    if(diff!=0u){if(pt!=NULL)sc_secure_zero(pt,len);return SC_ERR_AUTH;}
    return gcm_ctr(ctx,j0,ct,pt,len);
}

static void xts_mul_alpha(uint8_t t[16]){
    unsigned i;uint8_t carry=0;
    for(i=0;i<16u;++i){
        uint8_t next=(uint8_t)(t[i]>>7);
        t[i]=(uint8_t)((t[i]<<1)|carry);carry=next;
    }
    if(carry)t[0]^=0x87u;
}
static void xts_one(const sc_cipher_ctx *c,int enc,const uint8_t t[16],
                    const uint8_t in[16],uint8_t out[16]){
    uint8_t x[16];unsigned i;
    for(i=0;i<16u;++i)x[i]=in[i]^t[i];
    if(enc)(void)sc_encrypt_block(c,x,x);else (void)sc_decrypt_block(c,x,x);
    for(i=0;i<16u;++i)out[i]=x[i]^t[i];
}
static void xts_many(const sc_cipher_ctx *c,int enc,uint8_t t[16],
                     const uint8_t *in,uint8_t *out,size_t n){
    uint8_t tweaks[256],x[256];size_t done=0,batch,i,j;
    while(done<n){
        batch=n-done;if(batch>16u)batch=16u;
        for(i=0;i<batch;++i){
            memcpy(tweaks+16u*i,t,16);xts_mul_alpha(t);
            for(j=0;j<16u;++j)x[16u*i+j]=in[16u*(done+i)+j]^tweaks[16u*i+j];
        }
        if(enc)(void)sc_encrypt_blocks(c,x,x,batch);
        else (void)sc_decrypt_blocks(c,x,x,batch);
        for(i=0;i<batch;++i)for(j=0;j<16u;++j)
            out[16u*(done+i)+j]=x[16u*i+j]^tweaks[16u*i+j];
        done+=batch;
    }
}

sc_status sc_xts_init(sc_xts_ctx *ctx,sc_algorithm a,const uint8_t *key,size_t n,sc_backend b){
    size_t half;sc_status s;
    if(ctx==NULL||key==NULL)return SC_ERR_ARGUMENT;
    if(a==SC_TWINE)return SC_ERR_UNSUPPORTED;
    if(a==SC_AES){if(n!=32u&&n!=64u)return SC_ERR_KEY_SIZE;}
    else if(a==SC_SM4||a==SC_GIFT128){if(n!=32u)return SC_ERR_KEY_SIZE;}
    else return SC_ERR_ARGUMENT;
    half=n/2u;
    s=sc_cipher_init(&ctx->data,a,key,half,b);if(s!=SC_OK)return s;
    s=sc_cipher_init(&ctx->tweak,a,key+half,half,b);
    if(s!=SC_OK)sc_cipher_clear(&ctx->data);
    return s;
}
void sc_xts_clear(sc_xts_ctx *ctx){if(ctx!=NULL)sc_secure_zero(ctx,sizeof(*ctx));}

static sc_status xts_crypt(const sc_xts_ctx *ctx,int enc,const uint8_t tweak[16],
                           const uint8_t *in,uint8_t *out,size_t len){
    uint8_t t[16],tn[16],cc[16],pp[16],tail[16];
    size_t full,rem,prefix,i;
    if(ctx==NULL||tweak==NULL)return SC_ERR_ARGUMENT;
    if(len<16u)return SC_ERR_LENGTH;
    if(!sc_buffers_valid(in,out,len))return SC_ERR_ARGUMENT;
    full=len/16u;rem=len%16u;
    if(full+(rem!=0u)>(1u<<20))return SC_ERR_LENGTH;
    (void)sc_encrypt_block(&ctx->tweak,tweak,t);
    prefix=rem==0u?full:full-1u;
    xts_many(&ctx->data,enc,t,in,out,prefix);
    if(rem==0u)return SC_OK;
    memcpy(tail,in+16u*full,rem);
    memcpy(tn,t,16);xts_mul_alpha(tn);
    if(enc){
        xts_one(&ctx->data,1,t,in+16u*prefix,cc);
        memcpy(pp,tail,rem);memcpy(pp+rem,cc+rem,16u-rem);
        xts_one(&ctx->data,1,tn,pp,out+16u*prefix);
        for(i=0;i<rem;++i)out[16u*full+i]=cc[i];
    }else{
        xts_one(&ctx->data,0,tn,in+16u*prefix,pp);
        memcpy(cc,tail,rem);memcpy(cc+rem,pp+rem,16u-rem);
        xts_one(&ctx->data,0,t,cc,out+16u*prefix);
        for(i=0;i<rem;++i)out[16u*full+i]=pp[i];
    }
    sc_secure_zero(cc,sizeof(cc));sc_secure_zero(pp,sizeof(pp));
    return SC_OK;
}
sc_status sc_xts_encrypt(const sc_xts_ctx *c,const uint8_t t[16],
                         const uint8_t *in,uint8_t *out,size_t n){return xts_crypt(c,1,t,in,out,n);}
sc_status sc_xts_decrypt(const sc_xts_ctx *c,const uint8_t t[16],
                         const uint8_t *in,uint8_t *out,size_t n){return xts_crypt(c,0,t,in,out,n);}
