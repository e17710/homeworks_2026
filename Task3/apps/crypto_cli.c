#include "symcrypto.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int read_number(const char *prompt) {
    char line[64];
    long v;
    char *end;
    fputs(prompt, stdout);
    if (fgets(line, sizeof(line), stdin) == NULL) return -1;
    v = strtol(line, &end, 10);
    return end == line ? -1 : (int)v;
}

static int hex_value(int c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static int read_hex(const char *prompt, uint8_t **data, size_t *len) {
    char line[16384];
    char compact[16384];
    size_t i, n = 0;
    fputs(prompt, stdout);
    if (fgets(line, sizeof(line), stdin) == NULL) return 0;
    for (i = 0; line[i] != '\0'; ++i) {
        if (isspace((unsigned char)line[i])) continue;
        if (hex_value((unsigned char)line[i]) < 0 || n + 1u >= sizeof(compact)) return 0;
        compact[n++] = line[i];
    }
    if ((n & 1u) != 0u) return 0;
    *data = (uint8_t *)malloc(n / 2u + (n == 0u));
    if (*data == NULL) return 0;
    for (i = 0; i < n / 2u; ++i)
        (*data)[i] = (uint8_t)((hex_value(compact[2u*i]) << 4) |
                               hex_value(compact[2u*i+1u]));
    *len = n / 2u;
    return 1;
}

static void print_hex(const char *label, const uint8_t *p, size_t n) {
    size_t i;
    fputs(label, stdout);
    for (i = 0; i < n; ++i) printf("%02x", p[i]);
    putchar('\n');
}

static void free_secret(uint8_t *p, size_t n) {
    volatile uint8_t *v = p;
    if (p == NULL) return;
    while (n-- != 0u) *v++ = 0;
    free(p);
}

int main(void) {
    int mode, action, alg_i, backend_i;
    sc_algorithm alg;
    sc_backend backend;
    sc_cipher_ctx cipher;
    sc_xts_ctx xts;
    sc_status status;
    uint8_t *key=NULL,*iv=NULL,*aad=NULL,*input=NULL,*output=NULL,*tag=NULL;
    size_t key_n=0,iv_n=0,aad_n=0,input_n=0,tag_n=0;

    {
        uint32_t f=sc_cpu_features();
        printf("Symcrypto\nCPU:");
        if(f&SC_FEATURE_SSSE3)printf(" SSSE3");
        if(f&SC_FEATURE_AESNI)printf(" AES-NI");
        if(f&SC_FEATURE_AVX2)printf(" AVX2");
        if(f&SC_FEATURE_PCLMUL)printf(" PCLMUL");
        if(f&SC_FEATURE_VAES)printf(" VAES");
        if(f==0u)printf(" portable");
        putchar('\n');
    }
    puts("模式: 1=基础分组 2=CTR 3=GCM 4=XTS");
    mode=read_number("> ");
    puts("算法: 1=AES 2=SM4 3=GIFT-128 4=TWINE");
    alg_i=read_number("> ");
    puts("操作: 1=加密 2=解密");
    action=read_number("> ");
    puts("后端: 0=自动 1=参考 2=T-table 3=SIMD-shuffle 4=硬件");
    backend_i=read_number("> ");
    if(mode<1||mode>4||alg_i<1||alg_i>4||(action!=1&&action!=2)||
       backend_i<0||backend_i>4){fputs("选择无效\n",stderr);return 2;}
    alg=(sc_algorithm)alg_i;backend=(sc_backend)backend_i;
    if(!read_hex("密钥(hex): ",&key,&key_n)||
       !read_hex(mode==2?"Counter(hex): ":mode==3?"Nonce(hex): ":mode==4?"Tweak(hex): ":"数据(hex，单个分组): ",
                 &iv,&iv_n)) goto input_error;
    if(mode==1){input=iv;input_n=iv_n;iv=NULL;iv_n=0;}
    else if(mode==3){
        if(!read_hex("AAD(hex，可为空): ",&aad,&aad_n))goto input_error;
    }
    if(mode!=1&&!read_hex(action==1?"明文(hex): ":"密文(hex): ",&input,&input_n))goto input_error;
    if(mode==3&&action==2&&!read_hex("认证标签(hex，12-16字节): ",&tag,&tag_n))goto input_error;
    output=(uint8_t *)malloc(input_n+(input_n==0u));
    if(output==NULL)goto input_error;

    if(mode==4){
        if(iv_n!=16u){status=SC_ERR_LENGTH;goto done;}
        status=sc_xts_init(&xts,alg,key,key_n,backend);
        if(status==SC_OK){
            status=action==1?sc_xts_encrypt(&xts,iv,input,output,input_n):
                             sc_xts_decrypt(&xts,iv,input,output,input_n);
            printf("实际后端: %s\n",sc_backend_name(xts.data.backend));
            sc_xts_clear(&xts);
        }
    }else{
        status=sc_cipher_init(&cipher,alg,key,key_n,backend);
        if(status!=SC_OK)goto done;
        printf("实际后端: %s\n",sc_backend_name(cipher.backend));
        if(mode==1){
            if(input_n!=cipher.block_size)status=SC_ERR_LENGTH;
            else status=action==1?sc_encrypt_block(&cipher,input,output):
                                  sc_decrypt_block(&cipher,input,output);
        }
        else if(mode==2)status=sc_ctr_crypt(&cipher,iv,iv_n,input,output,input_n);
        else if(action==1){
            tag_n=16;tag=(uint8_t *)malloc(tag_n);
            if(tag==NULL){status=SC_ERR_ARGUMENT;}
            else status=sc_gcm_encrypt(&cipher,iv,iv_n,aad,aad_n,input,output,input_n,tag,tag_n);
        }else status=sc_gcm_decrypt(&cipher,iv,iv_n,aad,aad_n,input,output,input_n,tag,tag_n);
        sc_cipher_clear(&cipher);
    }
done:
    if(status==SC_OK){
        print_hex(action==1?"密文: ":"明文: ",output,input_n);
        if(mode==3&&action==1)print_hex("认证标签: ",tag,tag_n);
        if(mode==3&&action==2)puts("认证通过");
    }else fprintf(stderr,"失败: %s\n",sc_status_string(status));
    free_secret(key,key_n);free(iv);free(aad);free(input);free(output);free(tag);
    return status==SC_OK?0:1;
input_error:
    fputs("十六进制输入无效或内存不足\n",stderr);
    free_secret(key,key_n);free(iv);free(aad);free(input);free(output);free(tag);
    return 2;
}
