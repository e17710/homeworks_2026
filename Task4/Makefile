CC ?= gcc
CFLAGS ?= -O3 -Wall -Wextra -std=c11
LDFLAGS ?=

COMMON_SRC = sm3.c main.c
SIMD_SRC = sm3_simd_x86.c sm3_simd_arm64.c

.PHONY: all clean scalar x86-avx2 x86-avx512 arm64-neon arm64-neon-static

all: scalar x86-avx2

scalar: sm3_scalar

x86-avx2: sm3_x86_avx2

x86-avx512: sm3_x86_avx512

arm64-neon: sm3_arm64_neon

arm64-neon-static: sm3_arm64_neon_static

sm3_scalar: $(COMMON_SRC) sm3_simd_x86.c sm3_simd_arm64.c sm3.h
	$(CC) $(CFLAGS) $(COMMON_SRC) $(SIMD_SRC) $(LDFLAGS) -o $@

sm3_x86_avx2: $(COMMON_SRC) sm3_simd_x86.c sm3_simd_arm64.c sm3.h
	$(CC) $(CFLAGS) -mavx2 $(COMMON_SRC) $(SIMD_SRC) $(LDFLAGS) -o $@

sm3_x86_avx512: $(COMMON_SRC) sm3_simd_x86.c sm3_simd_arm64.c sm3.h
	$(CC) $(CFLAGS) -mavx512f $(COMMON_SRC) $(SIMD_SRC) $(LDFLAGS) -o $@

sm3_arm64_neon: $(COMMON_SRC) sm3_simd_x86.c sm3_simd_arm64.c sm3.h
	$(CC) $(CFLAGS) -march=armv8-a+simd $(COMMON_SRC) $(SIMD_SRC) $(LDFLAGS) -o $@

sm3_arm64_neon_static: $(COMMON_SRC) sm3_simd_x86.c sm3_simd_arm64.c sm3.h
	$(CC) $(CFLAGS) -march=armv8-a+simd -static $(COMMON_SRC) $(SIMD_SRC) $(LDFLAGS) -o $@

clean:
	rm -f sm3_scalar sm3_x86_avx2 sm3_x86_avx512 sm3_arm64_neon sm3_arm64_neon_static
