#!/usr/bin/env bash

set -uo pipefail

ROOT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
PYTHON_BIN="${PYTHON_BIN:-python3}"
BITCOIND="$ROOT_DIR/bitcoin-core/bin/bitcoind"
BITCOIN_CLI="$ROOT_DIR/bitcoin-core/bin/bitcoin-cli"
DATA_DIR="$ROOT_DIR/.regtest-node"
COOKIE_FILE="$DATA_DIR/regtest/.cookie"
REPORT_DIR="$ROOT_DIR/reports"
REGTEST_REPORT="$REPORT_DIR/regtest-demo.json"
LATEST_SUMMARY="$REPORT_DIR/LATEST_DEMO_SUMMARY.md"

if [[ -t 1 ]]; then
    BOLD=$'\033[1m'
    BLUE=$'\033[34m'
    GREEN=$'\033[32m'
    YELLOW=$'\033[33m'
    RED=$'\033[31m'
    RESET=$'\033[0m'
else
    BOLD=""
    BLUE=""
    GREEN=""
    YELLOW=""
    RED=""
    RESET=""
fi

cd "$ROOT_DIR"
mkdir -p "$REPORT_DIR"

title() {
    printf '\n%s%s%s\n' "$BOLD$BLUE" "$1" "$RESET"
    printf '%s\n' '----------------------------------------------------------------'
}

explain() {
    printf '%s说明：%s %s\n\n' "$YELLOW" "$RESET" "$1"
}

success() {
    printf '\n%s完成：%s %s\n' "$GREEN" "$RESET" "$1"
}

failure() {
    printf '\n%s失败：%s %s\n' "$RED" "$RESET" "$1" >&2
}

pause_menu() {
    if [[ -t 0 ]]; then
        printf '\n按 Enter 返回菜单...'
        read -r _
    fi
}

require_file() {
    if [[ ! -e "$1" ]]; then
        failure "缺少 $1"
        return 1
    fi
}

node_running() {
    [[ -x "$BITCOIN_CLI" ]] || return 1
    "$BITCOIN_CLI" -regtest -datadir="$DATA_DIR" getblockcount >/dev/null 2>&1
}

environment_check() {
    title "1. 环境检查"
    explain "确认 Python、密码学依赖和项目内 Bitcoin Core 均可运行；此步骤不启动节点。"

    local failed=0
    printf '项目目录：%s\n' "$ROOT_DIR"
    "$PYTHON_BIN" --version || failed=1
    "$PYTHON_BIN" -c 'import cryptography; print("cryptography", cryptography.__version__)' || failed=1

    if require_file "$BITCOIND" && require_file "$BITCOIN_CLI"; then
        mkdir -p /tmp/bitcoin-lab-version-check
        "$BITCOIND" -datadir=/tmp/bitcoin-lab-version-check --version | sed -n '1p' || failed=1
        "$BITCOIN_CLI" --version | sed -n '1p' || failed=1
    else
        failed=1
    fi

    printf 'Regtest 节点：'
    if node_running; then
        printf '%s运行中%s\n' "$GREEN" "$RESET"
    else
        printf '未运行\n'
    fi

    if (( failed == 0 )); then
        success "环境检查通过"
    else
        failure "环境检查存在问题，请根据上方信息处理"
        return 1
    fi
}

run_tests() {
    title "2. 自动化测试"
    explain "运行 21 项测试，验证编码、交易、脚本、签名、区块、RPC 和广播保护逻辑。"
    if "$PYTHON_BIN" -m unittest discover -v; then
        success "全部自动化测试通过"
    else
        failure "自动化测试未全部通过"
        return 1
    fi
}

offline_block_demo() {
    title "3. 离线完整区块解析"
    explain "解析 Bitcoin Testnet4 创世区块的每个字段和字节，并重新计算区块哈希、Merkle root 与 PoW。"
    if "$PYTHON_BIN" -m bitcoin_lab parse-block \
        --file fixtures/testnet4_genesis.hex \
        --json reports/testnet4-genesis.json; then
        success "区块报告已写入 reports/testnet4-genesis.json"
        printf '观察重点：merkle_valid=True，proof_of_work_valid=True。\n'
    else
        failure "离线区块解析失败"
        return 1
    fi
}

offline_transaction_demo() {
    title "4. 离线 SegWit 交易解析"
    explain "解析固定 P2WPKH 交易的 input、output、witness 和脚本，并利用 prevout 重建 BIP143 摘要验证签名。"
    if "$PYTHON_BIN" -m bitcoin_lab parse-tx \
        --file fixtures/educational_segwit_tx.hex \
        --prevouts fixtures/educational_segwit_prevouts.json \
        --json reports/educational-segwit-tx.json; then
        "$PYTHON_BIN" - <<'PY'
import json
from pathlib import Path

report = json.loads(Path("reports/educational-segwit-tx.json").read_text())
verification = report["summary"]["input_verification"][0]
print("签名类型:", verification["script_type"])
print("签名状态:", verification["status"])
print("签名摘要:", verification["signature_hash"])
PY
        success "交易报告已写入 reports/educational-segwit-tx.json"
    else
        failure "离线交易解析失败"
        return 1
    fi
}

start_regtest() {
    title "5. 启动 Regtest 节点"
    explain "启动本机隔离 Bitcoin 链。它不连接公共 Testnet/Mainnet，不下载历史区块，也不使用真实 BTC。"
    require_file "$BITCOIND" || return 1
    require_file "$BITCOIN_CLI" || return 1

    if node_running; then
        printf '节点已经运行，无需重复启动。\n'
    else
        mkdir -p "$DATA_DIR"
        if ! "$BITCOIND" \
            -regtest \
            -server=1 \
            -daemonwait \
            -listen=0 \
            -dbcache=64 \
            -maxmempool=20 \
            -datadir="$DATA_DIR"; then
            failure "Regtest 节点启动失败，请查看 $DATA_DIR/regtest/debug.log"
            return 1
        fi
    fi

    local info
    info="$($BITCOIN_CLI -regtest -datadir="$DATA_DIR" getblockchaininfo)" || return 1
    "$PYTHON_BIN" -c '
import json, sys
d=json.load(sys.stdin)
print("网络:", d["chain"])
print("当前高度:", d["blocks"])
print("最佳区块:", d["bestblockhash"])
print("链数据字节数:", d["size_on_disk"])
' <<<"$info"
    success "Regtest RPC 已在本机 127.0.0.1:18443 就绪"
}

regtest_status() {
    title "6. Regtest 状态"
    explain "查看当前本地链高度、最佳区块、磁盘链数据和已加载教学钱包，不改变链状态。"
    if ! node_running; then
        failure "Regtest 节点未运行，请先选择 5"
        return 1
    fi
    "$BITCOIN_CLI" -regtest -datadir="$DATA_DIR" getblockchaininfo
    printf '\n已加载钱包：\n'
    "$BITCOIN_CLI" -regtest -datadir="$DATA_DIR" listwallets
}

show_regtest_summary() {
    title "8. 查看完整实验摘要"
    explain "从结构化 JSON 中提取适合演示的交易、区块、脚本和验证结论。"
    if [[ ! -f "$REGTEST_REPORT" ]]; then
        failure "尚无 reports/regtest-demo.json，请先选择 7"
        return 1
    fi

    "$PYTHON_BIN" - <<'PY'
import json
from pathlib import Path

r = json.loads(Path("reports/regtest-demo.json").read_text())
p = r["transaction"]
t = p["transaction_report"]["summary"]
b = r["block_report"]["summary"]
v = b["validations"]
verification = t["input_verification"][0]

print("交易 ID              :", p["broadcast_txid"])
print("确认区块             :", r["confirmation_block_hash"])
print("交易已进入区块       :", r["transaction_found_in_block"])
print("Mempool 预检         :", p["mempool_acceptance"]["allowed"])
print("输入脚本类型         :", verification["script_type"])
print("ECDSA 签名验证       :", verification["status"])
print("交易 size/vsize/weight:", t["size"], "bytes /", t["vsize"], "vB /", t["weight"], "WU")
print("区块交易数量         :", b["transaction_count"])
print("区块大小             :", b["size"], "bytes")
print("Merkle root 校验     :", v["merkle_root"]["valid"])
print("PoW 校验             :", v["proof_of_work"]["valid"])
print("逐字节 trace 字段数  :", len(p["transaction_report"]["byte_trace"]))
PY

    printf '\n详细 JSON：%s\n' "$REGTEST_REPORT"
    printf '最新可读摘要：%s\n' "$LATEST_SUMMARY"
}

write_latest_summary() {
    "$PYTHON_BIN" - <<'PY'
import json
from datetime import datetime
from pathlib import Path

report_path = Path("reports/regtest-demo.json")
output_path = Path("reports/LATEST_DEMO_SUMMARY.md")
r = json.loads(report_path.read_text())
p = r["transaction"]
t = p["transaction_report"]["summary"]
b = r["block_report"]["summary"]
v = b["validations"]
verification = t["input_verification"][0]

output_path.write_text(f"""# 最新 Regtest 演示摘要

- 生成时间：{datetime.now().astimezone().isoformat(timespec="seconds")}
- 交易 ID：`{p["broadcast_txid"]}`
- 确认区块：`{r["confirmation_block_hash"]}`
- 交易已进入区块：`{r["transaction_found_in_block"]}`
- Mempool 预检：`{p["mempool_acceptance"]["allowed"]}`
- 输入脚本类型：`{verification["script_type"]}`
- ECDSA 签名验证：`{verification["status"]}`
- 交易大小：`{t["size"]} bytes / {t["vsize"]} vB / {t["weight"]} WU`
- 区块交易数量：`{b["transaction_count"]}`
- 区块大小：`{b["size"]} bytes`
- Merkle root 校验：`{v["merkle_root"]["valid"]}`
- PoW 校验：`{v["proof_of_work"]["valid"]}`

完整结构化结果见 `reports/regtest-demo.json`。本文件会在每次菜单选项 7 或 10 成功运行后更新。
""", encoding="utf-8")
PY
}

run_regtest_demo() {
    title "7. Regtest 完整交易实验"
    explain "自动创建钱包、挖出成熟模拟币、构造并签名 P2WPKH 交易、预检、广播、挖块确认并解析完整区块。"
    if ! node_running; then
        printf '节点尚未运行，将先自动启动。\n'
        start_regtest || return 1
        title "7. Regtest 完整交易实验（继续）"
    fi

    if "$PYTHON_BIN" -m bitcoin_lab regtest-demo \
        --rpc-cookie "$COOKIE_FILE" \
        --json "$REGTEST_REPORT"; then
        write_latest_summary
        success "端到端交易已完成"
        show_regtest_summary
    else
        failure "Regtest 完整交易实验失败"
        return 1
    fi
}

stop_regtest() {
    title "9. 停止 Regtest 节点"
    explain "通过 RPC 正常刷新钱包、链状态和 mempool 后关闭节点；本地实验数据会保留供下次继续。"
    if ! node_running; then
        printf '节点当前未运行。\n'
        return 0
    fi
    "$BITCOIN_CLI" -regtest -datadir="$DATA_DIR" stop
    for _ in {1..30}; do
        [[ ! -e "$COOKIE_FILE" ]] && break
        sleep 0.2
    done
    if [[ -e "$COOKIE_FILE" ]]; then
        failure "节点仍在停止中，请稍后检查"
        return 1
    fi
    success "Regtest 节点已正常停止"
}

full_guided_demo() {
    title "10. 一键完整导览"
    explain "依次执行环境、测试、两个离线解析和 Regtest 端到端实验，最后正常关闭节点。"
    environment_check || return 1
    run_tests || return 1
    offline_block_demo || return 1
    offline_transaction_demo || return 1
    start_regtest || return 1
    run_regtest_demo || return 1
    stop_regtest || return 1
    title "完整导览结束"
    printf '%s所有阶段均已完成。%s\n' "$GREEN" "$RESET"
    printf '推荐展示 reports/LATEST_DEMO_SUMMARY.md 和 reports/regtest-demo.json。\n'
}

show_menu() {
    clear 2>/dev/null || true
    printf '%s%sBitcoin 区块链教学实验%s\n' "$BOLD" "$BLUE" "$RESET"
    printf '项目目录：%s\n\n' "$ROOT_DIR"
    printf '  1) 环境检查\n'
    printf '  2) 运行自动化测试\n'
    printf '  3) 离线解析完整区块\n'
    printf '  4) 离线解析并验证 SegWit 交易\n'
    printf '  5) 启动 Regtest 节点\n'
    printf '  6) 查看 Regtest 状态\n'
    printf '  7) 运行 Regtest 完整交易实验\n'
    printf '  8) 查看完整实验摘要\n'
    printf '  9) 停止 Regtest 节点\n'
    printf ' 10) 一键完整导览\n'
    printf '  0) 退出\n\n'
}

main() {
    while true; do
        show_menu
        read -rp '请选择操作 [0-10]: ' choice || break
        case "$choice" in
            1) environment_check; pause_menu ;;
            2) run_tests; pause_menu ;;
            3) offline_block_demo; pause_menu ;;
            4) offline_transaction_demo; pause_menu ;;
            5) start_regtest; pause_menu ;;
            6) regtest_status; pause_menu ;;
            7) run_regtest_demo; pause_menu ;;
            8) show_regtest_summary; pause_menu ;;
            9) stop_regtest; pause_menu ;;
            10) full_guided_demo; pause_menu ;;
            0)
                if node_running; then
                    printf '\n提示：Regtest 节点仍在运行，可选择 9 正常停止。\n'
                fi
                printf '退出演示菜单。\n'
                break
                ;;
            *)
                failure "无效选项：$choice"
                pause_menu
                ;;
        esac
    done
}

main "$@"
