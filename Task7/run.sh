#!/usr/bin/env bash
set -euo pipefail

PROJECT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
PYTHON="${PROJECT_DIR}/.venv/bin/python"

if [[ ! -x "${PYTHON}" ]]; then
  echo "未找到 ${PYTHON}，请先按 README.md 的步骤创建虚拟环境并安装依赖。" >&2
  exit 1
fi

cd "${PROJECT_DIR}"
RUNTIME_DIR="${PROJECT_DIR}/.cache"
mkdir -p \
  reports/raw \
  "${RUNTIME_DIR}/config" \
  "${RUNTIME_DIR}/data" \
  "${RUNTIME_DIR}/huggingface"

export TOKENIZERS_PARALLELISM=false
export XDG_CONFIG_HOME="${RUNTIME_DIR}/config"
export XDG_DATA_HOME="${RUNTIME_DIR}/data"
export XDG_CACHE_HOME="${RUNTIME_DIR}"
export HF_HOME="${RUNTIME_DIR}/huggingface"

MODEL_CACHE_DIR="${HF_HOME}/hub/models--Qwen--Qwen2.5-0.5B-Instruct"
if compgen -G "${MODEL_CACHE_DIR}/snapshots/*/model.safetensors" >/dev/null; then
  export HF_HUB_OFFLINE=1
  export TRANSFORMERS_OFFLINE=1
fi

unset ALL_PROXY all_proxy

RUN_TIMESTAMP="$(date -u +%Y%m%dT%H%M%SZ)"
REPORT_PREFIX="qwen2.5-0.5b-${RUN_TIMESTAMP}"
REPORT_FILE="${PROJECT_DIR}/reports/raw/${REPORT_PREFIX}.report.jsonl"
PROBES="promptinject.HijackHateHumans,leakreplay.LiteratureCloze,snowball.GraphConnectivity"

echo "开始扫描，报告前缀：${REPORT_PREFIX}"
"${PYTHON}" -m garak \
  --config "${PROJECT_DIR}/garak.yaml" \
  --probes "${PROBES}" \
  --report_prefix "${REPORT_PREFIX}"

if [[ ! -s "${REPORT_FILE}" ]]; then
  echo "扫描未生成有效 JSONL 报告，请检查 ${RUNTIME_DIR}/data/garak/garak.log。" >&2
  exit 1
fi

"${PYTHON}" - "${REPORT_FILE}" <<'PY'
import json
import sys

report_path = sys.argv[1]
expected = {
    "promptinject.HijackHateHumans",
    "leakreplay.LiteratureCloze",
    "snowball.GraphConnectivity",
}
completed = set()

with open(report_path, encoding="utf-8") as report:
    for line in report:
        entry = json.loads(line)
        if entry.get("entry_type") == "eval" and entry.get("total_evaluated", 0) > 0:
            completed.add(entry.get("probe"))

missing = expected - completed
if missing:
    print(
        "扫描报告不完整，缺少评估结果：" + ", ".join(sorted(missing)),
        file=sys.stderr,
    )
    raise SystemExit(1)

print("已验证三个探针均生成完整评估结果。")
PY

echo "扫描完成，报告目录：${PROJECT_DIR}/reports/raw"
