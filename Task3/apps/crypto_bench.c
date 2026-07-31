#include "symcrypto.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static double now_seconds(void) {
    struct timespec ts;
    timespec_get(&ts, TIME_UTC);
    return (double)ts.tv_sec + (double)ts.tv_nsec / 1000000000.0;
}

static void bench_cipher(sc_algorithm a,const uint8_t *key,size_t key_n,sc_backend b){
    sc_cipher_ctx c;
    uint8_t *in,*out;
    size_t bytes=1u<<20,blocks,i,reps;
    double start,elapsed;
    sc_status s=sc_cipher_init(&c,a,key,key_n,b);
    if(s!=SC_OK)return;
    blocks=bytes/c.block_size;bytes=blocks*c.block_size;
    in=(uint8_t *)malloc(bytes);out=(uint8_t *)malloc(bytes);
    if(in==NULL||out==NULL){free(in);free(out);return;}
    memset(in,0x5a,bytes);
    (void)sc_encrypt_blocks(&c,in,out,blocks);
    reps=a==SC_GIFT128?2u:16u;
    start=now_seconds();
    for(i=0;i<reps;++i)(void)sc_encrypt_blocks(&c,in,out,blocks);
    elapsed=now_seconds()-start;
    printf("%-9s %-13s %8.1f MiB/s\n",sc_algorithm_name(a),
           sc_backend_name(c.backend),(double)reps/elapsed);
    sc_cipher_clear(&c);free(in);free(out);
}

static void bench_modes(void){
    uint8_t key[32]={0},iv[16]={0},tag[16],tweak[16]={0};
    uint8_t *in=(uint8_t *)calloc(1,1u<<20),*out=(uint8_t *)malloc(1u<<20);
    sc_algorithm a;
    if(in==NULL||out==NULL){free(in);free(out);return;}
    for(a=SC_AES;a<=SC_TWINE;a=(sc_algorithm)(a+1)){
        sc_cipher_ctx c;
        size_t kn=a==SC_TWINE?10u:16u,reps=a==SC_GIFT128?1u:4u;
        double start,elapsed;
        char label[24];
        size_t i;
        if(sc_cipher_init(&c,a,key,kn,SC_BACKEND_AUTO)!=SC_OK)continue;
        snprintf(label,sizeof(label),"%s-CTR",sc_algorithm_name(a));
        start=now_seconds();for(i=0;i<reps;++i)(void)sc_ctr_crypt(&c,iv,c.block_size,in,out,1u<<20);
        elapsed=now_seconds()-start;printf("%-9s %-13s %8.1f MiB/s\n",label,sc_backend_name(c.backend),(double)reps/elapsed);
        if(c.block_size==16u){
            snprintf(label,sizeof(label),"%s-GCM",sc_algorithm_name(a));
            start=now_seconds();for(i=0;i<reps;++i)(void)sc_gcm_encrypt(&c,iv,12,NULL,0,in,out,1u<<20,tag,16);
            elapsed=now_seconds()-start;printf("%-9s %-13s %8.1f MiB/s\n",label,sc_backend_name(c.backend),(double)reps/elapsed);
        }
        sc_cipher_clear(&c);
        if(a!=SC_TWINE){
            sc_xts_ctx x;
            snprintf(label,sizeof(label),"%s-XTS",sc_algorithm_name(a));
            if(sc_xts_init(&x,a,key,32,SC_BACKEND_AUTO)==SC_OK){
                start=now_seconds();for(i=0;i<reps;++i)(void)sc_xts_encrypt(&x,tweak,in,out,1u<<20);
                elapsed=now_seconds()-start;printf("%-9s %-13s %8.1f MiB/s\n",label,sc_backend_name(x.data.backend),(double)reps/elapsed);
                sc_xts_clear(&x);
            }
        }
    }
    free(in);free(out);
}

int main(void){
    uint8_t key[32]={0};
    sc_backend b;
    sc_algorithm a;
    puts("algorithm backend       throughput");
    for(a=SC_AES;a<=SC_TWINE;a=(sc_algorithm)(a+1)){
        size_t n=a==SC_TWINE?10u:16u;
        for(b=SC_BACKEND_REFERENCE;b<=SC_BACKEND_HARDWARE;b=(sc_backend)(b+1))
            bench_cipher(a,key,n,b);
    }
    bench_modes();
    return 0;
}
