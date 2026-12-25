# killmap


[![ci](https://github.com/xuange-hu/killmap/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/xuange-hu/killmap/actions/workflows/ci.yml) [![v1](https://img.shields.io/badge/tag-v1-blue)](https://github.com/xuange-hu/killmap/releases/tag/v1)

agent tool kill-switch coverage proof。零依赖 Python 3.10+；text/json 双出口共用同一份 Report；每条结论带可复核证据。

## 三步跑通

```bash
cd killmap
python -m pip install "killmap @ git+https://github.com/xuange-hu/killmap@v1"
python -m killmap --manifest config/example.json
python -m killmap --manifest config/example.json --format json
python -m killmap --manifest config/example.json --fail-on critical
```

第一条命令输出：

```text
killmap report
  calls       : 2
  destructive : 2
  guarded     : 1
  coverage    : 50.00%
  findings    : 4
  [critical] KM001 agent/cleanup.py:88 destructive call without guard
             evidence: tool=shell guard=none | shell.rm_rf(tmp)
  [high    ] KM002 agent/cleanup.py:88 destructive call without confirmation
             evidence: tool=shell | shell.rm_rf(tmp)
  [medium  ] KM003 agent/cleanup.py:88 destructive call without timeout
             evidence: tool=shell | shell.rm_rf(tmp)
  [medium  ] KM004 guards:0 dead guard declaration
             evidence: guard=dry-run never referenced
  note: coverage is per call site, not per tool; one unguarded rm -rf still breaks the chain
```

## 设计要点

- Coverage is measured per call site, never per tool name.
- A declared guard that no call site references is a dead guard, reported separately.
- Destructive calls lacking confirm or timeout get their own findings, not a single blob.

## 输出契约

- 零命中必须写 note，明确「未命中 ≠ 安全」。
- 解析失败写 errors，不静默跳过。
- `--fail-on` 控制 findings 退出码；`none` 对 findings 恒为 0；解析或 I/O 错误固定退出 2。

## 许可

MIT
