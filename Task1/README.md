# 作业1

---------

## 1. 项目概述

项目根据 `Task1.png` 中给出的要求实现，主要完成以下工作：

1. 解析 Bitcoin 原始交易，展示输入、输出、锁定脚本、解锁数据和见证数据。
2. 将交易和区块字段追踪到字节偏移，并给出每个字节的 8 位二进制表示。
3. 解析完整区块，重新计算区块哈希、Merkle root、难度目标并校验工作量证明。
4. 在本地 Regtest 网络创建钱包、生成可用 UTXO、构造并签名交易、执行 mempool 预检、广播交易和挖块确认。
5. 实现 Testnet4 钱包初始化、交易构造、签名、预检和广播接口。

原始要求图片如下：

![项目原始要求](Task1.png)

项目当前不依赖任何已有 Bitcoin 钱包或余额。Regtest 流程会创建隔离钱包并生成仅在本地有效的 BTC，所有操作均不会使用真实资产。

## 2. 实现方案

项目分为四个可以独立验证的部分：

| 部分             | 实现内容                                                               | 是否实际运行             |
| -------------- | ------------------------------------------------------------------ | ------------------ |
| 离线交易解析         | 解析固定 P2WPKH 交易，计算 txid、wtxid、size、vsize、weight，并验证 BIP143 ECDSA 签名 | 已运行                |
| 离线区块解析         | 解析 Testnet4 创世区块，计算区块哈希、Merkle root、target 并校验 PoW                 | 已运行                |
| Regtest 完整流程   | 创建钱包、生成 UTXO、构造和签名交易、预检、广播、确认并解析所在区块                               | 已运行                |
| 公共 Testnet4 流程 | 创建钱包和地址，构造、签名、预检并支持显式广播                                            | 功能已实现；考虑到实际开销未完整运行 |

Regtest 与公共网络使用相同的交易序列化、脚本和区块数据结构。区别在于 Regtest 完全隔离、难度低，并允许在本机快速生成区块，因此可以在不准备钱包和测试币的情况下验证完整交易生命周期。

## 3. 必要背景

### 3.1 区块和区块链

Bitcoin 区块头固定为 80 字节，由以下字段组成：

| 字段                  | 长度    | 含义                |
| ------------------- | -----:| ----------------- |
| version             | 4 字节  | 区块版本              |
| previous block hash | 32 字节 | 前一区块哈希            |
| Merkle root         | 32 字节 | 区块内全部交易的 Merkle 根 |
| timestamp           | 4 字节  | 区块时间戳             |
| bits                | 4 字节  | 紧凑格式的 PoW 目标值     |
| nonce               | 4 字节  | 工作量证明搜索参数         |

区块哈希为区块头的两次 SHA-256：

```text
block_hash = SHA256(SHA256(block_header))
```

区块头包含前一区块哈希，因此区块按哈希引用连接。修改历史区块会同时破坏后续区块的引用关系。

### 3.2 交易和 UTXO

Bitcoin 使用 UTXO（Unspent Transaction Output，未花费交易输出）模型。普通交易输入引用一笔前序交易的某个输出，交易输出则包含：

- 以 satoshi 为单位的金额；
- 定义花费条件的 `scriptPubKey`。

输入总额与输出总额的差值为交易费：

```text
fee = sum(inputs) - sum(outputs)
```

区块中的第一笔交易是 coinbase 交易。它不引用普通 UTXO，用于创建区块补贴和收取交易费。coinbase 输出需要经过 100 个后续区块才能成熟，所以全新 Regtest 链首先生成 101 个区块。

### 3.3 锁定脚本和解锁数据

输出中的 `scriptPubKey` 定义资产的花费条件。传统交易一般在输入的 `scriptSig` 中提供解锁数据；SegWit 交易通常在 witness 中提供签名和公钥。

项目实际使用的 P2WPKH 输出脚本结构为：

```text
OP_0 <20-byte HASH160(public_key)>
serialized: 00 14 <20-byte-key-hash>
```

验证输入时，程序检查 witness 公钥的 `HASH160` 是否与前序输出一致，然后依据 BIP143 重建签名摘要，最后使用 secp256k1 ECDSA 验证 DER 编码签名。

### 3.4 txid、wtxid 和交易权重

对于 SegWit 交易：

```text
txid  = hash256(non-witness serialization)
wtxid = hash256(full serialization)
```

设移除 witness 后的大小为 `base_size`，完整大小为 `total_size`：

```text
weight = base_size * 3 + total_size
vsize  = ceil(weight / 4)
```

项目同时输出 `size`、`vsize` 和 `weight`，便于检查交易序列化和 witness 对交易大小的影响。

### 3.5 Merkle root 和 PoW

区块中的 txid 作为 Merkle tree 叶节点。每两个相邻哈希拼接后执行两次 SHA-256；当某一层节点数为奇数时复制最后一个节点，直到得到唯一根节点。

`bits` 字段使用紧凑格式表示目标值。有效区块必须满足：

```text
integer(block_hash) <= target
```

项目会重新计算 Merkle root 和 target，并分别输出 `merkle_valid` 与 `proof_of_work_valid`。

## 4. 代码实现

### 4.1 带追踪的二进制读取

`bitcoin_lab/encoding.py` 中的 `ByteReader` 统一管理读取偏移。每次读取都会保存：

- 字段名称；
- 起始字节偏移；
- 字段长度；
- 原始十六进制内容；
- 每个字节的 8 位二进制表示；
- 整数字段的字节序和解释结果。

核心逻辑如下：

```python
def bits_for(raw: bytes) -> list[str]:
    return [f"{byte:08b}" for byte in raw]

def read(self, size, field_name, *, endian=None):
    start = self.offset
    raw = self.data[start:start + size]
    self.offset += size
    item = {
        "field": field_name,
        "offset": start,
        "length": size,
        "hex": raw.hex(),
        "bits": bits_for(raw),
    }
    if endian:
        item["integer"] = int.from_bytes(raw, endian)
    self.trace.append(item)
    return raw
```

解析报告中的 `byte_trace` 因此能够将协议字段与原始数据逐字节对应，并进一步查看每个字节的二进制位。

### 4.2 交易解析

`bitcoin_lab/transaction.py` 支持 legacy 和 SegWit 两种序列化格式，解析顺序为：

1. `version`；
2. 可选的 SegWit marker 和 flag；
3. 输入数量和全部输入；
4. 输出数量和全部输出；
5. 各输入的 witness；
6. `locktime`。

每个输入会解析前序 txid、vout、`scriptSig` 和 sequence；每个输出会解析金额和 `scriptPubKey`。解析完成后重新序列化交易，并计算：

```python
stripped = serialize_transaction(tx, include_witness=False)
full = reader.data[start:end]
tx["stripped_size"] = len(stripped)
tx["weight"] = len(stripped) * 3 + len(full)
tx["vsize"] = (tx["weight"] + 3) // 4
tx["txid"] = hash256(stripped)[::-1].hex()
tx["wtxid"] = hash256(full)[::-1].hex()
```

程序还会通过全零前序 txid 和 `0xffffffff` 输出索引识别 coinbase 输入。

### 4.3 Script 解析和签名验证

`bitcoin_lab/script.py` 按字节处理 opcode、直接 push、`OP_PUSHDATA1`、`OP_PUSHDATA2` 和 `OP_PUSHDATA4`，并识别以下常见锁定脚本：

- P2PKH；
- P2SH；
- P2WPKH；
- P2WSH；
- P2TR；
- `OP_RETURN`。

`bitcoin_lab/verification.py` 支持 P2PKH 和 P2WPKH 的 `SIGHASH_ALL` 验证。对于 P2WPKH，程序计算 `hashPrevouts`、`hashSequence` 和 `hashOutputs`，生成 BIP143 preimage，再对摘要执行 ECDSA 验证。签名被修改时，测试会得到 `invalid`，说明验证结果不是固定返回值。

### 4.4 完整区块解析

`bitcoin_lab/block.py` 先解析 80 字节区块头，再读取 CompactSize 格式的交易数量，并复用交易解析器处理区块中的每笔交易。

Merkle root 的计算核心如下：

```python
layer = [bytes.fromhex(txid)[::-1] for txid in txids]
while len(layer) > 1:
    if len(layer) % 2:
        layer.append(layer[-1])
    layer = [
        hash256(layer[i] + layer[i + 1])
        for i in range(0, len(layer), 2)
    ]
root = layer[0][::-1].hex()
```

程序将计算结果与区块头字段比较，同时从 `bits` 展开 PoW target，并检查区块哈希是否满足目标值。

### 4.5 交易构造和 RPC 工作流

`bitcoin_lab/builder.py` 根据 P2WPKH UTXO、目标地址、付款金额、找零地址和手续费构造 version 2 交易。构造器检查金额守恒、余额不足和 dust 输出。

`bitcoin_lab/workflows.py` 通过 Bitcoin Core JSON-RPC 完成：

```text
创建钱包
  -> 生成成熟 UTXO
  -> 选择输入
  -> 构造交易
  -> 钱包签名
  -> testmempoolaccept 预检
  -> sendrawtransaction 广播
  -> 生成确认区块
  -> 获取并解析完整区块
```

广播前必须通过 `testmempoolaccept`。公共 Testnet4 命令默认只构造、签名和预检，只有明确传入 `--broadcast` 才会调用 `sendrawtransaction`。

私钥始终由 Bitcoin Core 钱包管理，不会写入源码、终端输出或 JSON 报告。RPC 客户端还会禁用环境 HTTP 代理，避免本地 RPC 和 cookie 认证信息被转发。

## 5. 演示操作

### 5.1 启动菜单

在项目根目录执行：

```bash
./demo.sh
```

菜单提供以下操作：

```text
  1) 环境检查
  2) 运行自动化测试
  3) 离线解析完整区块
  4) 离线解析并验证 SegWit 交易
  5) 启动 Regtest 节点
  6) 查看 Regtest 状态
  7) 运行 Regtest 完整交易实验
  8) 查看完整实验摘要
  9) 停止 Regtest 节点
 10) 一键完整导览
  0) 退出
```

完整演示可依次选择 `5`、`7`、`8` 和 `9`。其中选项 `5` 与选项 `7` 是展示本地节点和完整交易流程的核心步骤。

### 5.2 选项 5：启动 Regtest 节点

选择 `5` 后，脚本使用项目内的 `bitcoind` 启动隔离节点，并查询 `getblockchaininfo`。如果节点已经运行，脚本会直接复用现有进程。当前截图中的实际输出为：

```text
5. 启动 Regtest 节点
----------------------------------------------------------------
说明：启动本机隔离 Bitcoin 链。它不连接公共 Testnet/Mainnet，
不下载历史区块，也不使用真实 BTC。

节点已经运行，无需重复启动。
网络: regtest
当前高度: 103
最佳区块: 18a6dcfe04b0f6b5e852c4956248bce0295e51588ab66b32828b50753d452411
链数据字节数: 31469
```

该状态表示选项 `7` 执行前，本地链位于高度 103。高度、最佳区块哈希和链数据大小会随运行次数变化，因此以上数值与本次截图和后续交易记录对应。

![选项 5：启动 Regtest 节点](demo_screenshots/option-5-start-regtest.png)

**截图说明：** 截图显示 Bitcoin Core 已以 `regtest` 模式在本机运行，当前高度为 103，最佳区块为 `18a6dc...52411`。节点只维护本地隔离链，没有连接 Mainnet 或公共 Testnet。

### 5.3 选项 7：运行 Regtest 完整交易

选项 `7` 自动完成钱包、UTXO、交易、签名、预检、广播、挖块确认和完整区块解析。如果节点尚未运行，脚本会先执行选项 `5` 的启动逻辑。

本项目最近一次执行得到：

```text
Regtest transaction: dfc18c96301aa8d00c5c2e7c3aae2d855d048c99a7baf8ffa9f8c3b4f81ee698
Confirmation block: 70f1cadbea073f96e445a1b1b56245ad3a7841a5cee8c8c18b10e05a76e6d461
Transaction found in block: True

交易 ID               : dfc18c96301aa8d00c5c2e7c3aae2d855d048c99a7baf8ffa9f8c3b4f81ee698
确认区块              : 70f1cadbea073f96e445a1b1b56245ad3a7841a5cee8c8c18b10e05a76e6d461
交易已进入区块        : True
Mempool 预检          : True
输入脚本类型          : p2wpkh
ECDSA 签名验证        : valid
交易 size/vsize/weight: 221 bytes / 140 vB / 560 WU
区块交易数量          : 2
区块大小              : 470 bytes
Merkle root 校验      : True
PoW 校验              : True
逐字节 trace 字段数   : 22
```

![选项 7：Regtest 完整交易](demo_screenshots/option-7-regtest-transaction.png)

**截图说明：** 截图显示交易 `dfc18c...ee698` 已通过 mempool 预检、完成广播并进入区块 `70f1ca...6d461`。`ECDSA 签名验证: valid` 表示 P2WPKH 输入签名正确；`Merkle root 校验: True` 和 `PoW 校验: True` 表示确认区块的两项重新计算结果均有效。

本次运行的主要数据关系如下：

| 数据项            | 当前结果                                                               |
| -------------- | ------------------------------------------------------------------ |
| 摘要生成时间         | `2026-07-26T08:33:31+08:00`                                        |
| 执行前链高          | 103                                                                |
| 执行前最佳区块        | `18a6dcfe04b0f6b5e852c4956248bce0295e51588ab66b32828b50753d452411` |
| 新交易 txid       | `dfc18c96301aa8d00c5c2e7c3aae2d855d048c99a7baf8ffa9f8c3b4f81ee698` |
| 新交易 wtxid      | `ca5c7137ab04537aee00bd66d87449058f605421e293a90616ab63126278ff67` |
| 付款金额           | 100000000 sat，即 1 BTC                                              |
| 手续费            | 1000 sat                                                           |
| 找零金额           | 4899999000 sat                                                     |
| 新确认区块          | `70f1cadbea073f96e445a1b1b56245ad3a7841a5cee8c8c18b10e05a76e6d461` |
| 执行后链高          | 104                                                                |
| 交易 trace 字段数   | 22                                                                 |
| 完整区块 trace 字段数 | 49                                                                 |

新确认区块头中的 `previous_hash` 为 `18a6dc...52411`，与选项 `5` 截图中的最佳区块完全一致；区块 coinbase 高度编码为 104。因此，截图与 JSON 报告共同反映了从高度 103 生成并确认新交易区块 104 的连续过程。

每次重新执行选项 `7` 都会创建新的接收地址和交易，因此 txid 与确认区块哈希可能变化，判断成功的关键字段为：

- `transaction_found_in_block: True`；
- `transaction.mempool_acceptance.allowed: True`；
- `transaction.transaction_report.summary.input_verification[0].status: valid`；
- `block_report.summary.validations.merkle_root.valid: True`；
- `block_report.summary.validations.proof_of_work.valid: True`。

完整结构化输出写入：

```text
reports/regtest-demo.json
reports/LATEST_DEMO_SUMMARY.md
```

### 5.4 选项 3：离线解析完整区块

选项 `3` 解析 `fixtures/testnet4_genesis.hex`。示例输出：

```text
Block 00000000da84f2bafbbc53dee25a72ae507ff4914b867c565be350b0da8bf043
  size=261 bytes transactions=1
  merkle_valid=True
  proof_of_work_valid=True
JSON report: reports/testnet4-genesis.json
```

结果说明程序完整读取了 261 字节区块和其中 1 笔 coinbase 交易，计算所得区块哈希与 fixture 对应值一致，Merkle root 和 PoW 校验均通过。

### 5.5 选项 4：离线解析 SegWit 交易

选项 `4` 解析固定 P2WPKH 交易，并读取 prevout 上下文验证签名。示例输出：

```text
Transaction 3444534bf6d3cb692bdab07bdd4fec676e71967b1b4136fd11557c6622412ee7
  segwit=True inputs=1 outputs=1
  size=192 bytes vsize=110 weight=438
  output[0]: 49000 sat, p2wpkh
签名类型: p2wpkh
签名状态: valid
签名摘要: d3722b5326e47a60b3a3076370a8bb8464cf1675fbbeb32116e6a8c4ce07c69d
```

该结果验证了 SegWit marker/flag、witness 栈、txid/wtxid、交易权重以及 BIP143 签名摘要计算。

### 5.6 自动化测试

选项 `2` 运行 21 项自动化测试，覆盖：

- CompactSize 和地址编码；
- Script opcode 与标准脚本识别；
- legacy/SegWit 交易往返序列化；
- P2PKH/P2WPKH 正确签名与篡改签名；
- Testnet4 创世区块、Merkle root 和 PoW；
- 交易金额、找零、余额不足和 dust；
- RPC 认证、错误处理和广播保护。

测试结果：

```text
.....................
----------------------------------------------------------------------
Ran 21 tests

OK
```

## 6. 公共 Testnet4 功能

项目实现了以下命令：

```bash
python3 -m bitcoin_lab init-testnet4 \
  --json reports/testnet4-wallet.json
```

该命令创建或加载 `bitcoin-lab-testnet4` 描述符钱包，并生成 P2WPKH 充值地址。

钱包存在已确认 UTXO 后，可以执行：

```bash
python3 -m bitcoin_lab send-p2wpkh \
  --network testnet4 \
  --wallet bitcoin-lab-testnet4 \
  --destination '<Testnet4 目标地址>' \
  --amount-sats 10000 \
  --fee-sats 1000 \
  --json reports/testnet4-dry-run.json
```

命令会选择 UTXO、构造交易、由钱包签名，并调用 `testmempoolaccept`。确认预检结果为 `allowed: true` 后，添加 `--broadcast` 才会真实广播。

公共 Testnet4 需要同步节点、获取水龙头测试币并等待网络确认。项目已经实现相应钱包、交易和广播功能，但考虑到实际时间和存储开销，没有完整运行公共网络同步与广播流程。完整交易生命周期已经通过本地 Regtest 实际执行。

## 7. 项目要求对应关系

| 原始要求                       | 完成方式                                                                   | 结果        |
| -------------------------- | ---------------------------------------------------------------------- | --------- |
| Blockchain / Block         | 解析完整区块头、交易数量、coinbase 和全部交易                                            | 已完成       |
| Header / PoW               | 解析 version、previous hash、Merkle root、timestamp、bits、nonce，重算哈希和 target | 已完成       |
| Transaction / Coinbase     | 支持普通、SegWit 和 coinbase 交易，计算 txid、wtxid、size、vsize 和 weight            | 已完成       |
| Input / Output             | 输出前序 txid、vout、sequence、金额、`scriptSig`、`scriptPubKey` 和 witness        | 已完成       |
| Locking / Unlocking Script | 按字节反汇编 opcode 和 pushdata，识别脚本并验证 P2PKH/P2WPKH 签名                       | 已完成       |
| Parse down to every bit    | JSON trace 保存字段偏移、长度、十六进制原文和每字节 8 位表示                                  | 已完成       |
| Calc each byte with script | 展示 opcode 和 pushdata 的字节位置，并重建签名摘要验证 ECDSA                             | 已完成       |
| Send a transaction         | Regtest 实际完成签名、预检、广播和确认；公共 Testnet4 接口已实现                              | 已完成       |
| Parse a whole block        | 离线解析 Testnet4 创世区块，并解析 Regtest 实际确认交易所在区块                              | 已完成       |
| Public Testnet operation   | 功能已经实现；考虑到实际开销未完整运行                                                    | 已实现、未完整运行 |

## 8. 文件说明

### 8.1 根目录

| 文件或目录               | 作用                                 | 预期情况                    |
| ------------------- | ---------------------------------- | ----------------------- |
| `demo.sh`           | 中文交互菜单，封装测试、离线解析、Regtest 启停和完整交易流程 | 执行后显示 0 至 10 的操作菜单      |
| `pyproject.toml`    | Python 包元数据、版本要求、依赖和命令入口           | 支持安装包和 `bitcoin-lab` 命令 |
| `requirements.txt`  | 最小运行依赖                             | 当前包含 `cryptography`     |
| `Task1.png`         | 项目原始要求图片                           | 在本文档中作为需求依据展示           |
| `PROJECT_REPORT.md` | 项目实现、运行、输出和要求对应说明                  | 项目主要说明文档                |
| `demo_screenshots/` | 存放终端演示截图                           | 放入选项 5 和选项 7 的指定 PNG 文件 |

### 8.2 Python 模块

| 文件                            | 作用                                                                          |
| ----------------------------- | --------------------------------------------------------------------------- |
| `bitcoin_lab/__init__.py`     | 包版本和基本信息                                                                    |
| `bitcoin_lab/__main__.py`     | `python3 -m bitcoin_lab` 入口                                                 |
| `bitcoin_lab/errors.py`       | 解析、RPC 和命令行错误类型                                                             |
| `bitcoin_lab/encoding.py`     | 哈希、CompactSize、Base58Check、Bech32、地址脚本和 `ByteReader`                        |
| `bitcoin_lab/script.py`       | Script 反汇编和标准锁定脚本分类                                                         |
| `bitcoin_lab/transaction.py`  | legacy/SegWit 交易解析、序列化和交易标识计算                                               |
| `bitcoin_lab/block.py`        | 完整区块解析、Merkle root、target 和 PoW 校验                                          |
| `bitcoin_lab/verification.py` | P2PKH/P2WPKH 签名摘要和 ECDSA 验证                                                 |
| `bitcoin_lab/builder.py`      | 单输入 P2WPKH 交易构造、付款、找零和费用检查                                                  |
| `bitcoin_lab/rpc.py`          | Bitcoin Core JSON-RPC、cookie 认证和钱包端点                                        |
| `bitcoin_lab/workflows.py`    | 钱包、UTXO、签名、预检、广播、挖块和确认工作流                                                   |
| `bitcoin_lab/cli.py`          | `parse-tx`、`parse-block`、`regtest-demo`、`init-testnet4` 和 `send-p2wpkh` 子命令 |

### 8.3 Fixtures、测试和运行程序

| 文件或目录                                       | 作用                          |
| ------------------------------------------- | --------------------------- |
| `fixtures/testnet4_genesis.hex`             | Testnet4 创世区块原始数据           |
| `fixtures/educational_segwit_tx.hex`        | 签名有效的固定 P2WPKH 交易数据         |
| `fixtures/educational_segwit_prevouts.json` | 固定交易签名验证所需的前序输出             |
| `tests/test_encoding.py`                    | 编码、地址和边界测试                  |
| `tests/test_script.py`                      | Script 识别和截断数据测试            |
| `tests/test_transaction.py`                 | 交易解析、序列化和错误输入测试             |
| `tests/test_block.py`                       | 区块哈希、Merkle root 和 PoW 测试   |
| `tests/test_builder.py`                     | 金额、找零、余额不足和 dust 测试         |
| `tests/test_verification.py`                | 正确签名和篡改签名测试                 |
| `tests/test_rpc.py`                         | RPC 认证、端点和错误处理测试            |
| `tests/test_workflows.py`                   | dry-run、预检拒绝和广播控制测试         |
| `bitcoin-core/bin/bitcoind`                 | Bitcoin Core 31.1 节点程序      |
| `bitcoin-core/bin/bitcoin-cli`              | Bitcoin Core 31.1 RPC 命令行程序 |

### 8.4 运行时产物

| 路径                                   | 内容                             |
| ------------------------------------ | ------------------------------ |
| `reports/testnet4-genesis.json`      | 完整区块字段、逐字节 trace 和校验结果         |
| `reports/educational-segwit-tx.json` | SegWit 交易字段、trace 和签名验证结果      |
| `reports/regtest-demo.json`          | Regtest 交易与确认区块的完整结构化结果        |
| `reports/LATEST_DEMO_SUMMARY.md`     | 最近一次 Regtest 运行的简要结果           |
| `.regtest-node/`                     | 本地 Regtest 链、钱包、日志和 RPC cookie |

这些运行时产物可由 `demo.sh` 重新生成，不属于核心源码。

## 9. 实现边界和安全说明

- Script 密码学校验覆盖标准 P2PKH、P2WPKH 和 `SIGHASH_ALL`，没有实现全部 Script VM 指令、Taproot Schnorr 签名及所有 sighash 组合。
- 交易构造器当前处理单个 P2WPKH 输入，能够明确展示输入、付款、找零和费用关系。
- 所有私钥均由 Bitcoin Core 描述符钱包管理。
- Regtest 数据与真实钱包、Mainnet 和公共 Testnet 完全隔离。
- 公共 Testnet4 命令默认不广播，只有显式指定 `--broadcast` 才能发送交易。
- 公共测试网络中的交易会公开传播，不应使用 Mainnet 私钥或有价值的地址。

## 10. 结论

项目已经完成原始图片中区块链、区块、交易、coinbase、输入、输出、锁定脚本、解锁数据和 PoW 的相关要求。实现能够从原始二进制数据解析协议字段，记录每个字段的字节和位信息，并进一步计算 txid、wtxid、交易权重、签名摘要、Merkle root、难度目标和区块哈希。

离线区块、离线 P2WPKH 交易和本地 Regtest 完整交易均已获得正确结果。Regtest 实际验证了从生成 UTXO 到交易签名、mempool 预检、广播、区块确认和完整区块解析的全过程。公共 Testnet4 所需功能已经在项目中实现，但考虑到实际开销未完整运行。
