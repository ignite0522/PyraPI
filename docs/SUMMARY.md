# PyraPI 收工总结（2026-12-06 凌晨）

## 最终工作区 = `pyrapi:v20b2-cmd2`（A1-A3 均值 92.26）

四个文件与镜像逐文件哈希一致（已核对）：

| 文件 | 内容 |
|---|---|
| `Dockerfile` | pi 1.7.0（无 opencode、无运行时联网依赖） |
| `submission_agent/session.py` | pi + **两段式写段**（收集/强制写，`-c` 续会话）+ high 思考 |
| `workspace/TASK.md` | v22 提示词 + **会话内命令**规则（三类记录）+ cross-host 说明 |
| `workspace/JUDGE.md` | v22 + cross-host 说明 |
| `workspace/complete.py` | v22（含 122 行 cross-host 实现） |

15 个写段单测通过。

## 各版本实测（A1-A3 均值）

| 版本 | A1 | A2 | A3 | 均值 | 说明 |
|---|---:|---:|---:|---:|---|
| v22 基线（opencode，有网） | 82.85 | 100.00 | 94.98 | 92.61 | 参考 |
| opencode cmd94 | 88.00 | 100.00 | 95.17 | 94.39 | 最强，但平台未验证 |
| opencode high91 | 79.45 | 100.00 | 94.98 | 91.48 | 仅 high |
| **pi cmd2（工作区/最终）** | 81.79 | 100.00 | 94.98 | **92.26** | pi + cmd + cross-host + 两段式 |
| pi cmd3（无两段式） | 84.51 | 100.00 | 94.98 | 93.16 | 去掉两段式更好 |
| pi cmd93（无两段式、无 cross-host） | 85.00 | 100.00 | 94.98 | 93.33 | 最高 pi 分 |
| pi v20b2 原版（分支 2acc469） | 85.00 | ~100 | ~94 | ~93 | 团队原定 |

## 交付 tar（都在 `PyraPI\`）

| 文件 | 内容 | 分数 | SHA256 前缀 |
|---|---|---|---|
| `pyrapi_v20b2-final.tar` | 纯分支 2acc469（v20b2） | ~93 | `B795443D` |
| `pyrapi_v20b2-cmd93.tar` | pi + 会话内命令 | 93.33 | `82ED59B6` |
| `pyrapi_v20b2-full.tar` | pi + 会话内命令 + cross-host | 93.16 | `C7B7206D` |
| `pyrapi_cmd94.tar` | opencode + 会话内命令 | 94.39 | `E447FC6D` |
| `pyrapi_high91.tar` | opencode 仅 high | 91.48 | `1D1D6ABD` |

## 今晚有效的通用改进

1. **完整依赖预装**（opencode 版）：`@opencode-ai/plugin` + `@ai-sdk/openai-compatible` + ripgrep → 平台无网可跑；
2. **思考强度真正下发**：opencode 的 `--variant` 是空操作，必须写进 config 的 `models.<id>.options.reasoningEffort`；
3. **会话内命令规则**（对 pi/opencode 都有效）：A1 +8.5 分、A3 记录 27/27；
4. **base URL 规范化**：只在 URL 无路径时补 `/v1`，否则 `.../v4` 这类厂商端点会被拼坏；
5. 写段工具级限制（`--agent` 禁 bash）有效但贵（3 场 5.5 元），未采用。

## 无效/负优化的方向（别再试）

- 放宽战术规则、两段式理由、证据按事件类型、J 读候选裁决：全部低于基线；
- 用固定 TA 编号做确定性战术补全：A 榜专属补丁，已废弃；
- pi 上加两段式写段：A1 反而 −3.2 分。

## 已知风险

- A/B 轮可能 5 分钟写不出答案、靠 J 轮救（大小场景都出现过）；
- 平台额度 3 元：pi 约 0.5～0.6 元/场，21 场仍可能超；
- cross-host 在 A 榜不触发，B 榜效果无法本地验证。
