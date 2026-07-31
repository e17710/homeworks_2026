#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 199309L
#endif

#include "sm3.h"

#include <stdio.h>
#include <string.h>
#include <time.h>

#define BENCH_ITERATIONS 100000

static volatile uint8_t benchmark_sink;

static double now_seconds(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec / 1000000000.0;
}
static void print_benchmark(const char *name, double seconds,
                            unsigned long long message_count)
{
    double ns_per_message = seconds * 1.0e9 / (double)message_count;
    double messages_per_second = (double)message_count / seconds;

    printf("%-18s total: %9.3f ms, average: %9.2f ns/message, "
           "throughput: %9.2f messages/s\n",
           name, seconds * 1000.0, ns_per_message, messages_per_second);
}

static double benchmark_scalar(const uint8_t *msg[], const size_t len[],
                               int lanes, uint8_t out[][SM3_DIGEST_SIZE])
{
    double start = now_seconds();
    for (int n = 0; n < BENCH_ITERATIONS; n++)
        for (int i = 0; i < lanes; i++)
            sm3_hash(msg[i], len[i], out[i]);
    double elapsed = now_seconds() - start;

    benchmark_sink ^= out[0][0];
    print_benchmark("Scalar", elapsed,
                    (unsigned long long)BENCH_ITERATIONS * (unsigned)lanes);
    return elapsed;
}

static double benchmark_avx2(const uint8_t *msg[4], const size_t len[4],
                             uint8_t out[4][SM3_DIGEST_SIZE])
{
    double start = now_seconds();
    for (int n = 0; n < BENCH_ITERATIONS; n++)
        sm3_hash4_avx2(msg, len, out);
    double elapsed = now_seconds() - start;

    benchmark_sink ^= out[0][0];
    print_benchmark("AVX2 4-way", elapsed,
                    (unsigned long long)BENCH_ITERATIONS * 4U);
    return elapsed;
}

static double benchmark_neon(const uint8_t *msg[4], const size_t len[4],
                             uint8_t out[4][SM3_DIGEST_SIZE])
{
    double start = now_seconds();
    for (int n = 0; n < BENCH_ITERATIONS; n++)
        sm3_hash4_neon(msg, len, out);
    double elapsed = now_seconds() - start;

    benchmark_sink ^= out[0][0];
    print_benchmark("NEON 4-way", elapsed,
                    (unsigned long long)BENCH_ITERATIONS * 4U);
    return elapsed;
}

static double benchmark_avx512(const uint8_t *msg[16], const size_t len[16],
                               uint8_t out[16][SM3_DIGEST_SIZE])
{
    double start = now_seconds();
    for (int n = 0; n < BENCH_ITERATIONS; n++)
        sm3_hash16_avx512(msg, len, out);
    double elapsed = now_seconds() - start;

    benchmark_sink ^= out[0][0];
    print_benchmark("AVX512 16-way", elapsed,
                    (unsigned long long)BENCH_ITERATIONS * 16U);
    return elapsed;
}

static void hash_and_print(const char *label, const uint8_t *msg, size_t len)
{
    uint8_t digest[SM3_DIGEST_SIZE];
    sm3_hash(msg, len, digest);
    printf("%s  ", label);
    sm3_print_hex(digest);
    printf("\n");
}

static int digest_equal(const uint8_t a[SM3_DIGEST_SIZE],
                        const uint8_t b[SM3_DIGEST_SIZE])
{
    unsigned diff = 0;
    for (int i = 0; i < SM3_DIGEST_SIZE; i++)
        diff |= (unsigned)(a[i] ^ b[i]);
    return diff == 0;
}

static void self_test_simd(void)
{
    const char *texts[4] = {"abc", "abcd", "hello", "simd-sm3"};
    const char *texts16[16] = {
        "abc", "abcd", "hello", "simd-sm3",
        "0", "1", "2", "3",
        "sm3", "avx512", "lane10", "lane11",
        "lane12", "lane13", "lane14", "lane15"
    };
    const uint8_t *msg4[4];
    const uint8_t *msg16[16];
    size_t len4[4];
    size_t len16[16];
    uint8_t scalar[4][SM3_DIGEST_SIZE];
    uint8_t simd4[4][SM3_DIGEST_SIZE];
    uint8_t scalar16[16][SM3_DIGEST_SIZE];
    uint8_t simd16[16][SM3_DIGEST_SIZE];
    double scalar4_time;

    for (int i = 0; i < 4; i++) {
        msg4[i] = (const uint8_t *)texts[i];
        len4[i] = strlen(texts[i]);
        sm3_hash(msg4[i], len4[i], scalar[i]);
    }

    printf("\nBenchmark (%d iterations, short messages):\n", BENCH_ITERATIONS);
    scalar4_time = benchmark_scalar(msg4, len4, 4, scalar);

    if (sm3_hash4_avx2(msg4, len4, simd4) == 0) {
        int ok = 1;
        for (int i = 0; i < 4; i++)
            ok &= digest_equal(scalar[i], simd4[i]);
        printf("AVX2 4-way self-test: %s\n", ok ? "pass" : "fail");
        if (ok) {
            double simd_time = benchmark_avx2(msg4, len4, simd4);
            printf("AVX2 speedup: %.2fx\n", scalar4_time / simd_time);
        }
    } else {
        printf("AVX2 4-way self-test: not built or input too long\n");
    }

    if (sm3_hash4_neon(msg4, len4, simd4) == 0) {
        int ok = 1;
        for (int i = 0; i < 4; i++)
            ok &= digest_equal(scalar[i], simd4[i]);
        printf("NEON 4-way self-test: %s\n", ok ? "pass" : "fail");
        if (ok) {
            double simd_time = benchmark_neon(msg4, len4, simd4);
            printf("NEON speedup: %.2fx\n", scalar4_time / simd_time);
        }
    } else {
        printf("NEON 4-way self-test: not built or input too long\n");
    }

    for (int i = 0; i < 16; i++) {
        msg16[i] = (const uint8_t *)texts16[i];
        len16[i] = strlen(texts16[i]);
        sm3_hash(msg16[i], len16[i], scalar16[i]);
    }

    if (sm3_hash16_avx512(msg16, len16, simd16) == 0) {
        int ok = 1;
        for (int i = 0; i < 16; i++)
            ok &= digest_equal(scalar16[i], simd16[i]);
        printf("AVX512 16-way self-test: %s\n", ok ? "pass" : "fail");
        if (ok) {
            double scalar16_time =
                benchmark_scalar(msg16, len16, 16, scalar16);
            double simd_time = benchmark_avx512(msg16, len16, simd16);
            printf("AVX512 speedup: %.2fx\n", scalar16_time / simd_time);
        }
    } else {
        printf("AVX512 16-way self-test: not built or input too long\n");
    }
}

int main(int argc, char **argv)
{
    if (argc > 1) {
        for (int i = 1; i < argc; i++)
            hash_and_print(argv[i], (const uint8_t *)argv[i], strlen(argv[i]));
        return 0;
    }

    hash_and_print("SM3(\"abc\") =", (const uint8_t *)"abc", 3);
    printf("known answer = 66c7f0f462eeedd9d1f2d46bdc10e4e24167c4875cf2f7a2297da02b8f4ba8e0\n");
    self_test_simd();
    return 0;
}
