# 作业4

------------

## 项目概述

本工程实现了 SM3 杂凑算法，并在标量实现的基础上加入 x86 和 ARM64 两类架构的 SIMD 优化版本。重点是展示如何把 SM3 压缩函数中的 32-bit 状态字和消息扩展字放入 SIMD 寄存器中并行计算，同时由通用寄存器负责循环控制、地址计算、消息填充和结果写回。

## 文件说明

- `sm3.c`：SM3 标量实现，支持任意长度消息。
- `sm3.h`：公共接口声明。
- `sm3_simd_x86.c`：x86 SIMD 实现，包含 AVX2 4 路并行和 AVX512 16 路并行。
- `sm3_simd_arm64.c`：ARM64 NEON 实现，包含 4 路并行。
- `main.c`：可运行 demo，包含 SM3("abc") 标准测试向量、SIMD 自测和性能计时。
- `Makefile`：编译脚本。

## 实现思路

SM3 的单条消息压缩函数有较强的数据依赖，第 `j` 轮状态依赖第 `j-1` 轮状态，因此本工程采用“多消息并行”的 SIMD 优化方式。也就是同时处理多条独立短消息，把这些消息在同一轮中的状态字放进同一个 SIMD 向量寄存器。

以 AVX2 为例，`__m256i` 对应 256-bit YMM 寄存器，可以保存多个 32-bit lane。本实现使用其中 4 个 lane 保存 4 条消息的同一个状态字：

```text
A = [A_msg0, A_msg1, A_msg2, A_msg3, 0, 0, 0, 0]
E = [E_msg0, E_msg1, E_msg2, E_msg3, 0, 0, 0, 0]
W[j] = [Wj_msg0, Wj_msg1, Wj_msg2, Wj_msg3, 0, 0, 0, 0]
```

SM3 轮函数中的异或、与、或、模 `2^32` 加法和循环左移分别映射到 SIMD intrinsic：

- AVX2：`_mm256_xor_si256`、`_mm256_and_si256`、`_mm256_or_si256`、`_mm256_add_epi32`、`_mm256_slli_epi32`、`_mm256_srli_epi32`。
- AVX512：`_mm512_xor_si512`、`_mm512_and_si512`、`_mm512_or_si512`、`_mm512_add_epi32`、`_mm512_slli_epi32`、`_mm512_srli_epi32`。
- ARM64 NEON：`veorq_u32`、`vandq_u32`、`vorrq_u32`、`vaddq_u32`、`vshlq_n_u32`、`vshrq_n_u32`。

通用寄存器仍用于消息长度判断、填充、循环变量、地址计算和摘要写回。因此该实现体现了 SIMD 寄存器与通用寄存器混合使用。

当前 SIMD 接口用于展示单块短消息的并行压缩，输入长度限制为不超过 55 字节。任意长度输入由标量 `sm3_hash` 完整支持。

## 编译与运行

### Ubuntu/Debian x86_64 主机的最小完整编译环境

在 x86_64 Ubuntu/Debian 主机上编译本工程的全部五个目标，需要：

- GNU Make 和本机 GCC，用于编译标量、AVX2 和 AVX512 目标；
- AArch64 GCC 交叉编译器，用于生成 ARM64 NEON 目标；
- ARM64 glibc 交叉开发文件，用于生成 ARM64 动态和静态链接文件。

最小安装命令：

```bash
sudo apt update
sudo apt install --no-install-recommends \
    build-essential \
    gcc-aarch64-linux-gnu \
    libc6-dev-arm64-cross
```

确认工具链：

```bash
gcc --version
make --version
aarch64-linux-gnu-gcc --version
```

当前计时代码使用 POSIX `clock_gettime(CLOCK_MONOTONIC)`。`main.c` 已在
所有头文件之前按需定义 `_POSIX_C_SOURCE=199309L`，因此使用严格 C11
模式时不需要额外传入特性宏。如果外部已定义更高版本的
`_POSIX_C_SOURCE`，源码不会覆盖它。生成全部五个产物：

```bash
make scalar x86-avx2 x86-avx512
make arm64-neon arm64-neon-static \
    CC=aarch64-linux-gnu-gcc
```

生成的文件为：

```text
sm3_scalar
sm3_x86_avx2
sm3_x86_avx512
sm3_arm64_neon
sm3_arm64_neon_static
```

上述条件只针对“完整编译”。编译 AVX2 或 AVX512 目标不要求当前
CPU 支持相应指令集，但实际运行时必须分别支持 `AVX2` 或 `AVX512F`，
否则可能出现 `Illegal instruction`。ARM64 产物需要 ARM64 主机才能原生
运行；QEMU 只在 x86_64 主机上模拟验证 ARM64 程序时才需要，不是
编译环境的必需项。

### 分项编译与运行

x86_64 标量和 AVX2：

```bash
make
./sm3_scalar
./sm3_x86_avx2
```

x86 AVX512 编译：

```bash
make x86-avx512
```

该目标已使用 AVX512 intrinsic 实现 16 路短消息并行，编译后可以
通过反汇编确认生成了 `zmm` 寄存器和 AVX512 指令。只有在 CPU
支持 `AVX512F` 时才能直接运行 `./sm3_x86_avx512`。

ARM64 NEON 交叉编译与 QEMU 正确性验证：

```bash
make arm64-neon-static CC=aarch64-linux-gnu-gcc
file sm3_arm64_neon_static
qemu-aarch64 ./sm3_arm64_neon_static
```

QEMU 运行仅用于验证 ARM64 程序能够执行且内置 NEON 正确性自测
通过。由于 QEMU 是指令模拟环境，不使用其运行时间评价 NEON
性能。

## 正确性验证

不带参数运行 demo，会输出 SM3("abc") 摘要，并执行当前目标支持的 SIMD 自测。

标准测试向量：

```text
SM3("abc") =
66c7f0f462eeedd9d1f2d46bdc10e4e24167c4875cf2f7a2297da02b8f4ba8e0
```

本工程在当前环境验证结果：

```text
./sm3_scalar
SM3("abc") 匹配标准答案

./sm3_x86_avx2
AVX2 4-way self-test: pass

qemu-aarch64 ./sm3_arm64_neon_static
NEON 4-way self-test: pass

make x86-avx512
AVX512 16 路并行目标可编译，反汇编可见 AVX512 指令
```

AVX512 正确性建议在支持 `AVX512F` 的真实 Linux 机器上运行
`./sm3_x86_avx512`，或使用 Intel SDE 做指令模拟。程序应输出：

```text
AVX512 16-way self-test: pass
```

这类模拟运行只用于正确性验证，不使用其计时结果评价 AVX512
性能。

## 性能测试

不带参数运行程序时，除正确性自测外，还会自动执行性能测试。测试重复
`100000` 轮，以降低单次短消息运算时间太短所引入的计时误差。输出指标含义如下：

- `total`：完成全部测试消息的总时间，单位为毫秒；
- `average`：处理一条消息的平均时间，单位为纳秒；
- `throughput`：每秒可以处理的消息数量；
- `speedup`：标量版本总时间除以 SIMD 版本总时间，表示 SIMD 加速倍数。

在 Ubuntu 24.04 x86_64 VMware 环境中，使用 GCC 13.3.0 和
`-O3 -Wall -Wextra -std=c11` 编译。客户机
处理器已暴露 AVX2 指令集。SM3("abc") 的结果
与标准答案一致，AVX2 4 路并行自测通过，一次实测输出如下：

```text
Benchmark (100000 iterations, short messages):
Scalar             total:   141.253 ms, average:   353.13 ns/message,
                   throughput:  2831804.88 messages/s
AVX2 4-way self-test: pass
AVX2 4-way         total:    39.057 ms, average:    97.64 ns/message,
                   throughput: 10241458.78 messages/s
AVX2 speedup: 3.62x
```

标量和 AVX2 测试都处理相同的 4 条短消息。标量版本逐条调用 SM3，
AVX2 版本则把 4 条独立消息放入 SIMD lane 中并行计算。实测 AVX2 的平均
每消息耗时由 `353.13 ns` 降至 `97.64 ns`，吞吐量由约 `283 万条/秒`
提高到约 `1024 万条/秒`，整体加速约 `3.62` 倍，说明多消息并行优化有效。

AVX512 版本已将 16 条独立短消息的状态字和消息扩展字放入
512-bit `zmm` 寄存器并行计算，相比逐条调用标量 SM3，在具备
足够多独立短消息的场景中预期能提高吞吐量。实际加速效果还会
受 CPU 微架构、频率、编译器和测试负载影响。

当前环境的处理器不支持 `AVX512F`，且现有 QEMU TCG
无法执行本程序的 AVX512 指令。由于缺少真实支持 AVX512 的设备，
目前无法进行准确的 AVX512 性能测试，因此不给出 AVX512 耗时、
吞吐量或加速比数据。QEMU 或 Intel SDE 等软件模拟器的计时结果
不能代表真实硬件性能。

性能数据会受到 CPU 型号、频率、系统负载、编译器版本和编译选项影响，
因此不同电脑上的具体数值可能不同。报告中应同时记录测试环境和编译参数。
ARM64 NEON 若通过 QEMU 模拟运行，只用于验证正确性，不应将模拟运行时间
与本机 x86 的性能数据直接比较。

可以用以下命令生成多组摘要，并拿到在线 SM3 工具中对比：

```bash
./sm3_scalar '' abc hello abcd 'message digest' abcdefghijklmnopqrstuvwxyz
```

对应输出：

```text
空字符串                 1ab21d8355cfa17f8e61194831e81a8f22bec8c728fefb747ed035eb5082aa2b
abc                      66c7f0f462eeedd9d1f2d46bdc10e4e24167c4875cf2f7a2297da02b8f4ba8e0
hello                    becbbfaae6548b8bf0cfcad5a27183cd1be6093b1cceccc303d9c61d0a645268
abcd                     82ec580fe6d36ae4f81cae3c73f4a5b3b5a09c943172dc9053c69fd8e18dca1e
message digest           c522a942e89bd80d97dd666e7a5531b36188c9817149e9b258dfe51ece98ed77
abcdefghijklmnopqrstuvwxyz b80fe97a4da24afc277564f66a359ef440462ad28dcc6d63adb24d5c20a61595
```

## SIMD 使用

除了源码中的 intrinsic，也可以通过反汇编确认确实生成了 SIMD 指令。

x86 AVX2：

```bash
make
objdump -d --disassemble=sm3_compress4_avx2 sm3_x86_avx2
```

可以看到 `ymm` 寄存器和 AVX2 指令，例如：

```text
vmovdqa
vpxor
vpand
vpor
vpaddd
vpslld
vpsrld
vpbroadcastd
```

x86 AVX512：

```bash
make x86-avx512
objdump -d --disassemble=sm3_hash16_avx512 sm3_x86_avx512
```

可以看到 `zmm` 寄存器和 AVX512 指令，例如：

```text
vmovdqa64
vmovdqa32
vprold
vprord
vpternlogd
```

ARM64 NEON：

```bash
make arm64-neon-static CC=aarch64-linux-gnu-gcc
aarch64-linux-gnu-objdump -d --disassemble=sm3_hash4_neon sm3_arm64_neon_static
```

可以看到 `q` / `v` 向量寄存器和 NEON 指令，例如：

```text
ldr q0
str q0
eor v0.16b
add v0.4s
shl v0.4s
ushr v0.4s
orr v0.16b
dup v0.4s
```

这些反汇编结果可以证明 AVX2、AVX512 和 ARM64 NEON 版本
都实际生成了相应的 SIMD 指令。

## 总结

本作业完成了：

- 标准 SM3 标量实现；
- x86 AVX2 4 路 SIMD 并行实现；
- x86 AVX512 16 路 SIMD 并行实现及反汇编验证；
- ARM64 NEON 4 路 SIMD 并行实现；
- 可运行 demo 和正确性自测；
- 可重复运行的 AVX2 性能计时及加速比统计；
- AVX512 预期优化效果说明，待支持 AVX512 的真实设备补充性能实测；
- 反汇编层面的 SIMD 指令。
