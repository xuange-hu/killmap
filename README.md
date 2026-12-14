# killmap

agent tool kill-switch coverage proof。零依赖 Python 3.10+；text/json 双出口共用同一份 Report；每条结论带可复核证据。

## 三步跑通

```bash
cd killmap
python -m pip install -e .
python -m killmap --manifest config/example.json
python -m killmap --manifest config/example.json --format json
python -m killmap --manifest config/example.json --fail-on critical
```

## 设计要点

- Coverage is measured per call site, never per tool name.
- A declared guard that no call site references is a dead guard, reported separately.
- Destructive calls lacking confirm or timeout get their own findings, not a single blob.

## 输出契约

- 零命中必须写 note，明确「未命中 ≠ 安全」。
- 解析失败写 errors，不静默跳过。
- `--fail-on` 控制退出码；`none` 恒为 0。

## 许可

MIT
