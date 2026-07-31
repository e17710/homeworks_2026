#include "symcrypto.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static unsigned failures=0;

static int unhex(const char *s,uint8_t *out,size_t n){
    size_t i;
    for(i=0;i<n;++i){
        unsigned a,b;
        if(sscanf(s+2u*i,"%1x%1x",&a,&b)!=2)return 0;
        out[i]=(uint8_t)((a<<4)|b);
    }
    return s[2u*n]=='\0';
}
static void check(int ok,const char *name){
    if(!ok){fprintf(stderr,"FAIL: %s\n",name);++failures;}
}

static void kat(sc_algorithm a,const char *kh,const char *ph,const char *ch){
    uint8_t k[32],p[16],want[16],got[16],back[16];
    size_t kn=strlen(kh)/2u,bn=strlen(ph)/2u;
    sc_backend list[4]={SC_BACKEND_REFERENCE,SC_BACKEND_TTABLE,SC_BACKEND_SIMD,SC_BACKEND_HARDWARE};
    unsigned i;
    (void)unhex(kh,k,kn);(void)unhex(ph,p,bn);(void)unhex(ch,want,bn);
    for(i=0;i<4u;++i){
        sc_cipher_ctx c;sc_status s=sc_cipher_init(&c,a,k,kn,list[i]);
        if(s==SC_ERR_BACKEND)continue;
        check(s==SC_OK,"KAT init");
        if(s!=SC_OK)continue;
        check(sc_encrypt_block(&c,p,got)==SC_OK&&memcmp(got,want,bn)==0,"encrypt KAT");
        check(sc_decrypt_block(&c,got,back)==SC_OK&&memcmp(back,p,bn)==0,"decrypt KAT");
        sc_cipher_clear(&c);
    }
}

static void test_kats(void){
    kat(SC_AES,"000102030405060708090a0b0c0d0e0f","00112233445566778899aabbccddeeff","69c4e0d86a7b0430d8cdb78070b4c55a");
    kat(SC_AES,"000102030405060708090a0b0c0d0e0f1011121314151617","00112233445566778899aabbccddeeff","dda97ca4864cdfe06eaf70a0ec0d7191");
    kat(SC_AES,"000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f","00112233445566778899aabbccddeeff","8ea2b7ca516745bfeafc49904b496089");
    kat(SC_SM4,"0123456789abcdeffedcba9876543210","0123456789abcdeffedcba9876543210","681edf34d206965e86b3e94f536e4246");
    kat(SC_GIFT128,"00000000000000000000000000000000","00000000000000000000000000000000","cd0bd738388ad3f668b15a36ceb6ff92");
    kat(SC_TWINE,"00112233445566778899","0123456789abcdef","7c1f0f80b1df9c28");
    kat(SC_TWINE,"00112233445566778899aabbccddeeff","0123456789abcdef","979ff9b379b5a9b8");
}

static void test_ctr(void){
    uint8_t k[16],ctr[16],p[16],want[16],got[16],back[16];
    sc_cipher_ctx c;
    (void)unhex("2b7e151628aed2a6abf7158809cf4f3c",k,16);
    (void)unhex("f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff",ctr,16);
    (void)unhex("6bc1bee22e409f96e93d7e117393172a",p,16);
    (void)unhex("874d6191b620e3261bef6864990db6ce",want,16);
    check(sc_cipher_init(&c,SC_AES,k,16,SC_BACKEND_AUTO)==SC_OK,"CTR init");
    check(sc_ctr_crypt(&c,ctr,16,p,got,16)==SC_OK&&memcmp(got,want,16)==0,"CTR vector");
    check(sc_ctr_crypt(&c,ctr,16,got,back,16)==SC_OK&&memcmp(back,p,16)==0,"CTR inverse");
    sc_cipher_clear(&c);
}

static void test_gcm(void){
    uint8_t k[16]={0},nonce[12]={0},p[16]={0},ct[16],tag[16],back[16];
    uint8_t wantct[16],wanttag[16];
    sc_cipher_ctx c;
    (void)unhex("0388dace60b6a392f328c2b971b2fe78",wantct,16);
    (void)unhex("ab6e47d42cec13bdf53a67b21257bddf",wanttag,16);
    check(sc_cipher_init(&c,SC_AES,k,16,SC_BACKEND_AUTO)==SC_OK,"GCM init");
    check(sc_gcm_encrypt(&c,nonce,12,NULL,0,p,ct,16,tag,16)==SC_OK,"GCM encrypt status");
    check(memcmp(ct,wantct,16)==0,"GCM ciphertext");
    check(memcmp(tag,wanttag,16)==0,"GCM tag");
    check(sc_gcm_decrypt(&c,nonce,12,NULL,0,ct,back,16,tag,16)==SC_OK&&memcmp(back,p,16)==0,"GCM decrypt");
    tag[0]^=1;
    memset(back,0xa5,16);
    check(sc_gcm_decrypt(&c,nonce,12,NULL,0,ct,back,16,tag,16)==SC_ERR_AUTH,"GCM reject");
    check(memcmp(back,p,16)==0,"GCM wipe");
    check(sc_gcm_encrypt(&c,nonce,12,NULL,0,NULL,NULL,0,tag,16)==SC_OK,"GCM empty status");
    (void)unhex("58e2fccefa7e3061367f1d57a4e7455a",wanttag,16);
    check(memcmp(tag,wanttag,16)==0,"GCM empty tag");
    sc_cipher_clear(&c);
}

static void test_gcm_case5(void){
    uint8_t k[16],iv[8],aad[20],pt[60],want[60],ct[60],tag[16],wanttag[16],back[60];
    sc_cipher_ctx c;
    (void)unhex("feffe9928665731c6d6a8f9467308308",k,16);
    (void)unhex("cafebabefacedbad",iv,8);
    (void)unhex("feedfacedeadbeeffeedfacedeadbeefabaddad2",aad,20);
    (void)unhex("d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39",pt,60);
    (void)unhex("61353b4c2806934a777ff51fa22a4755699b2a714fcdc6f83766e5f97b6c742373806900e49f24b22b097544d4896b424989b5e1ebac0f07c23f4598",want,60);
    (void)unhex("3612d2e79e3b0785561be14aaca2fccb",wanttag,16);
    check(sc_cipher_init(&c,SC_AES,k,16,SC_BACKEND_AUTO)==SC_OK,"GCM case5 init");
    check(sc_gcm_encrypt(&c,iv,8,aad,20,pt,ct,60,tag,16)==SC_OK&&
          memcmp(ct,want,60)==0&&memcmp(tag,wanttag,16)==0,"GCM NIST case5 encrypt");
    check(sc_gcm_decrypt(&c,iv,8,aad,20,ct,back,60,tag,16)==SC_OK&&
          memcmp(back,pt,60)==0,"GCM NIST case5 decrypt");
    sc_cipher_clear(&c);
}

static void test_backend_batches(void){
    uint8_t key[32],in[512],refout[512],out[512],back[512];
    sc_algorithm a;
    sc_backend b;
    size_t i,kn,bs,blocks;
    for(i=0;i<sizeof(key);++i)key[i]=(uint8_t)(i*7u+3u);
    for(i=0;i<sizeof(in);++i)in[i]=(uint8_t)(i*11u+5u);
    for(a=SC_AES;a<=SC_TWINE;a=(sc_algorithm)(a+1)){
        sc_cipher_ctx ref,c;
        kn=a==SC_TWINE?10u:16u;
        check(sc_cipher_init(&ref,a,key,kn,SC_BACKEND_REFERENCE)==SC_OK,"batch ref init");
        bs=ref.block_size;blocks=sizeof(in)/bs;
        check(sc_encrypt_blocks(&ref,in,refout,blocks)==SC_OK,"batch ref encrypt");
        for(b=SC_BACKEND_TTABLE;b<=SC_BACKEND_HARDWARE;b=(sc_backend)(b+1)){
            sc_status s=sc_cipher_init(&c,a,key,kn,b);
            if(s==SC_ERR_BACKEND)continue;
            check(s==SC_OK,"batch backend init");
            if(s!=SC_OK)continue;
            check(sc_encrypt_blocks(&c,in,out,blocks)==SC_OK&&
                  memcmp(out,refout,blocks*bs)==0,"batch backend encrypt");
            check(sc_decrypt_blocks(&c,out,back,blocks)==SC_OK&&
                  memcmp(back,in,blocks*bs)==0,"batch backend decrypt");
            sc_cipher_clear(&c);
        }
        sc_cipher_clear(&ref);
    }
}

static void test_xts_vectors(void){
    uint8_t key[32],tweak[16],pt[32],want[32],ct[32],back[32];
    sc_xts_ctx x;
    (void)unhex("0000000000000000000000000000000000000000000000000000000000000000",key,32);
    memset(tweak,0,16);memset(pt,0,32);
    (void)unhex("917cf69ebd68b2ec9b9fe9a3eadda692cd43d2f59598ed858c02c2652fbf922e",want,32);
    check(sc_xts_init(&x,SC_AES,key,32,SC_BACKEND_AUTO)==SC_OK,"XTS vector init");
    check(sc_xts_encrypt(&x,tweak,pt,ct,32)==SC_OK&&memcmp(ct,want,32)==0,"XTS IEEE vector 1");
    check(sc_xts_decrypt(&x,tweak,ct,back,32)==SC_OK&&memcmp(back,pt,32)==0,"XTS IEEE decrypt 1");
    sc_xts_clear(&x);
    (void)unhex("fffefdfcfbfaf9f8f7f6f5f4f3f2f1f0bfbebdbcbbbab9b8b7b6b5b4b3b2b1b0",key,32);
    (void)unhex("9a785634120000000000000000000000",tweak,16);
    (void)unhex("000102030405060708090a0b0c0d0e0f10",pt,17);
    (void)unhex("6c1625db4671522d3d7599601de7ca09ed",want,17);
    check(sc_xts_init(&x,SC_AES,key,32,SC_BACKEND_AUTO)==SC_OK,"XTS CTS init");
    check(sc_xts_encrypt(&x,tweak,pt,ct,17)==SC_OK&&memcmp(ct,want,17)==0,"XTS IEEE vector 15");
    check(sc_xts_decrypt(&x,tweak,ct,back,17)==SC_OK&&memcmp(back,pt,17)==0,"XTS IEEE decrypt 15");
    sc_xts_clear(&x);
}

static void test_modes_roundtrip(void){
    sc_algorithm a;
    uint8_t key[32],ctr[16],p[97],ct[97],back[97],tweak[16];
    size_t i,n;
    for(i=0;i<sizeof(key);++i)key[i]=(uint8_t)i;
    for(i=0;i<sizeof(p);++i)p[i]=(uint8_t)(i*29u+7u);
    memset(ctr,0x33,16);memset(tweak,0x55,16);
    for(a=SC_AES;a<=SC_TWINE;a=(sc_algorithm)(a+1)){
        sc_cipher_ctx c;n=a==SC_TWINE?10u:16u;
        check(sc_cipher_init(&c,a,key,n,SC_BACKEND_AUTO)==SC_OK,"roundtrip init");
        check(sc_ctr_crypt(&c,ctr,c.block_size,p,ct,sizeof(p))==SC_OK,"CTR all encrypt");
        check(sc_ctr_crypt(&c,ctr,c.block_size,ct,back,sizeof(p))==SC_OK&&memcmp(back,p,sizeof(p))==0,"CTR all roundtrip");
        if(c.block_size==16u){
            uint8_t tag[16];
            check(sc_gcm_encrypt(&c,ctr,12,p,13,p,ct,sizeof(p),tag,16)==SC_OK,"GCM all encrypt");
            check(sc_gcm_decrypt(&c,ctr,12,p,13,ct,back,sizeof(p),tag,16)==SC_OK&&memcmp(back,p,sizeof(p))==0,"GCM all roundtrip");
        }
        sc_cipher_clear(&c);
    }
    for(a=SC_AES;a<=SC_GIFT128;a=(sc_algorithm)(a+1)){
        sc_xts_ctx x;
        if(a==SC_AES)n=32u;else n=32u;
        check(sc_xts_init(&x,a,key,n,SC_BACKEND_AUTO)==SC_OK,"XTS init");
        for(i=16u;i<=65u;++i){
            check(sc_xts_encrypt(&x,tweak,p,ct,i)==SC_OK,"XTS encrypt");
            check(sc_xts_decrypt(&x,tweak,ct,back,i)==SC_OK&&memcmp(back,p,i)==0,"XTS roundtrip");
            memcpy(back,p,i);
            check(sc_xts_encrypt(&x,tweak,back,back,i)==SC_OK&&
                  sc_xts_decrypt(&x,tweak,back,back,i)==SC_OK&&
                  memcmp(back,p,i)==0,"XTS in-place roundtrip");
        }
        sc_xts_clear(&x);
    }
}

static void test_errors(void){
    uint8_t key[32]={0},buf[64]={0},counter[16],tag[16]={0};
    sc_cipher_ctx c,tw;
    sc_xts_ctx x;
    memset(counter,0xff,16);
    check(sc_cipher_init(&c,SC_AES,key,15,SC_BACKEND_AUTO)==SC_ERR_KEY_SIZE,"reject AES key length");
    check(sc_cipher_init(&c,SC_AES,key,16,SC_BACKEND_AUTO)==SC_OK,"error test AES init");
    check(sc_ctr_crypt(&c,counter,16,buf,buf+32,17)==SC_ERR_COUNTER_WRAP,"CTR wrap rejection");
    check(sc_encrypt_blocks(&c,buf,buf+1,2)==SC_ERR_ARGUMENT,"partial overlap rejection");
    check(sc_gcm_encrypt(&c,counter,12,NULL,0,buf,buf+32,16,tag,11)==SC_ERR_LENGTH,"GCM tag length rejection");
    sc_cipher_clear(&c);
    check(sc_cipher_init(&tw,SC_TWINE,key,10,SC_BACKEND_AUTO)==SC_OK,"error test TWINE init");
    check(sc_gcm_encrypt(&tw,counter,12,NULL,0,buf,buf+32,16,tag,16)==SC_ERR_UNSUPPORTED,"TWINE GCM rejection");
    sc_cipher_clear(&tw);
    check(sc_xts_init(&x,SC_TWINE,key,20,SC_BACKEND_AUTO)==SC_ERR_UNSUPPORTED,"TWINE XTS rejection");
    check(sc_xts_init(&x,SC_AES,key,32,SC_BACKEND_AUTO)==SC_OK,"error test XTS init");
    check(sc_xts_encrypt(&x,counter,buf,buf+32,15)==SC_ERR_LENGTH,"XTS short unit rejection");
    sc_xts_clear(&x);
}

int main(void){
    test_kats();test_backend_batches();test_ctr();test_gcm();test_gcm_case5();
    test_xts_vectors();test_modes_roundtrip();test_errors();
    if(failures!=0u){fprintf(stderr,"%u test(s) failed\n",failures);return 1;}
    puts("all tests passed");return 0;
}
