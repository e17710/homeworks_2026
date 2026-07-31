# 作业3

-----------

## 1. 项目概述

这是一个使用 C11 实现的对称分组密码项目，包含四种分组密码、三种工作模式、x86 优化后端、交互式命令行程序、正确性测试和性能基准。项目自身不依赖 OpenSSL 等外部密码库。

## 2. 已实现功能

### 2.1 分组密码

| 算法       | 密钥长度          | 分组长度  | 分组加密 | 分组解密 |
| -------- | -------------:| -----:| ----:| ----:|
| AES      | 128/192/256 位 | 128 位 | 支持   | 支持   |
| SM4      | 128 位         | 128 位 | 支持   | 支持   |
| GIFT-128 | 128 位         | 128 位 | 支持   | 支持   |
| TWINE    | 80/128 位      | 64 位  | 支持   | 支持   |

所有算法均提供密钥扩展、单分组接口、批量分组接口以及运行时后端选择。

### 2.2 工作模式

| 算法       | CTR | GCM | XTS |
| -------- | ---:| ---:| ---:|
| AES      | 支持  | 支持  | 支持  |
| SM4      | 支持  | 支持  | 支持* |
| GIFT-128 | 支持  | 支持  | 支持* |
| TWINE    | 支持  | 不支持 | 不支持 |

`*` SM4-XTS 和 GIFT-XTS 使用通用 XTS 构造，但不属于标准化的 XTS-AES 算法组合。

- CTR 支持任意长度输入，使用整个分组作为大端计数器，并检测计数器回绕。
- GCM 支持 AAD、任意长度 nonce 和 12～16 字节认证标签；96 位 nonce 使用快速路径。解密时采用常量时间标签比较，认证失败会清零输出。
- XTS 支持 16 字节至 `2^20` 个分组的数据单元，并支持非整分组长度的 ciphertext stealing。
- 输入和输出可以完全同址使用，其他形式的部分重叠会被拒绝。

## 3. 优化方法

项目为每种分组密码实现了参考后端和优化后端。每个算法至少应用了题目要求的 T-table、shuffle、新指令集扩展三类方法中的两类。

| 算法       | T-table                   | Shuffle                                  | 新指令集扩展            |
| -------- | ------------------------- | ---------------------------------------- | ----------------- |
| AES      | 使用融合轮变换的 T-table          | —                                        | AES-NI，多分组交错执行    |
| SM4      | 使用融合 S-box 与线性变换的 T-table | —                                        | AVX2 gather，八分组并行 |
| GIFT-128 | 使用融合 S-box 与位置换的 T-table  | SSSE3 `pshufb` 并行 S-box                  | SSSE3             |
| TWINE    | 使用 S-box/半分组查找表           | SSSE3 `pshufb` 完成 S-box 和 nibble shuffle | SSSE3             |

工作模式同样使用批量与并行优化：

- CTR 一次生成并加密最多 16 个计数器分组，再统一异或输入数据。
- GCM 的 CTR 部分调用批量分组接口；GHASH 在支持时使用 PCLMULQDQ 完成 GF(2¹²⁸) 乘法。
- XTS 批量生成 tweak、批量执行 XEX 分组运算，仅最后的 ciphertext stealing 单独处理。
- 程序通过 CPUID 检测 SSSE3、AES-NI、AVX2、PCLMULQDQ 和 VAES。`AUTO` 后端会选择当前 CPU 可用的优化路径，缺少相应指令集时回退到可移植实现。
- 测试程序可强制选择参考、T-table、SIMD 和硬件后端，并逐字节比较输出，保证不同优化路径结果一致。

T-table 查表不是缓存恒定时间操作，可能受到缓存侧信道影响。项目未申请 FIPS、GM/T 或其他密码模块认证。

## 4. 项目结构

```text
.
├── CMakeLists.txt          # CMake 构建配置
├── README.md               # 项目说明
├── NOTICE                  # 算法规范与参考来源
├── include/
│   └── symcrypto.h         # 公共 API、上下文、算法和错误码定义
├── src/
│   ├── aes.c               # AES 参考、T-table、AES-NI 后端
│   ├── sm4.c               # SM4 参考、T-table、AVX2 后端
│   ├── gift128.c           # GIFT-128 表与 SSSE3 后端
│   ├── twine.c             # TWINE-80/128 表与 SSSE3 后端
│   ├── modes.c             # CTR、GCM、XTS 及并行优化
│   ├── common.c            # 公共接口与运行时分派
│   └── internal.h          # 内部辅助接口
├── apps/
│   ├── crypto_cli.c        # 交互式命令行程序
│   └── crypto_bench.c      # 算法与工作模式性能基准
└── tests/
    └── test_symcrypto.c    # 标准向量、后端交叉和边界测试
```

## 5. 编译测试

需要支持 C11 的 GCC 或 Clang，以及 CMake 3.16 或更高版本。

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build
```

编译后生成：

- `build/crypto_cli`：交互式命令行程序，用于调用测试所实现的各类算法和工作模式组合。
- `build/crypto_bench`：性能基准程序。
- `build/test_symcrypto`：正确性测试程序。
- `build/libsymcrypto.a`：静态库。

## 6. 运行交互程序

```bash
./build/crypto_cli
```

程序会依次要求选择：

1. 基础分组、CTR、GCM 或 XTS。
2. AES、SM4、GIFT-128 或 TWINE。
3. 加密或解密。
4. 自动、参考、T-table、SIMD-shuffle 或硬件后端。
5. 密钥以及当前模式需要的 counter、nonce、tweak、AAD、认证标签和输入数据。

所有二进制数据均使用十六进制输入，可以连续输入，也可以使用空格分隔。程序会显示 CPU 指令集能力、实际选择的后端、运算结果以及 GCM 认证状态。

例如，可输入以下数据验证 AES-GCM：

```text
模式：3
算法：1
操作：1
后端：0
密钥：00000000000000000000000000000000
Nonce：000000000000000000000000
AAD：（直接回车）
明文：00000000000000000000000000000000
```

预期结果：

```text
密文：0388dace60b6a392f328c2b971b2fe78
认证标签：ab6e47d42cec13bdf53a67b21257bddf
```

### 6.1 AES-128-XTS 运行示例

下图记录了通过 `crypto_cli` 选择 AES-128、XTS 工作模式和自动优化后端后，使用 IEEE XTS 测试向量完成加密的终端输出。程序显示当前 CPU 支持的指令集、实际选用的后端以及最终密文。

![AES-128-XTS 命令行运行结果](docs/images/aes128_xts_cli.png)

## 7. 测试与性能基准

运行全部正确性测试：

```bash
ctest --test-dir build --output-on-failure
```

测试包括 AES、SM4、GIFT-128、TWINE 标准向量，NIST CTR/GCM 向量，IEEE XTS 与 ciphertext stealing 向量，以及所有可用后端的批量交叉测试、同址处理、错误标签和非法参数测试。

运行性能基准：

```bash
./build/crypto_bench
```

基准会分别输出各算法参考/T-table/SIMD/硬件后端的吞吐量，以及四种算法在可用工作模式下的吞吐量。

如需启用 AddressSanitizer 和 UndefinedBehaviorSanitizer：

```bash
cmake -S . -B build-asan \
  -DCMAKE_BUILD_TYPE=Debug \
  -DSYMCRYPTO_SANITIZE=ON
cmake --build build-asan
ctest --test-dir build-asan --output-on-failure
```

## 8. 数据约定

- `crypto_cli` 中的十六进制字符串按大端字节序显示。
- CTR 将整个分组视为大端整数递增。
- GCM 使用 NIST SP 800-38D 的计数器、GHASH 和长度编码。
- XTS 接收 16 字节 tweak，并使用 IEEE 1619 的小端 GF(2¹²⁸) tweak 乘法约定。
- 调用者必须避免重复使用相同的密钥与 nonce/counter 组合。
