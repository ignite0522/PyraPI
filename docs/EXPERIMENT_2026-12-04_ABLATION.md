# 2026-12-04 消融实验：早发布 / 战术清单 / 裁决补报 / 战术工具

本文件记录 v20b2 之上的四项候选改动（"臂 A–D"）的设计思路、实测结果与结论。
所有分数均为官方评分器 `scoring/score_predictions_v2.py` 的计算值。

## 0. 结论

1. **只保留"早发布"（臂 B）**：平台 A 榜 88 → 96/93；其余三项在平台上为 91/92。
2. **①战术清单 + ②裁决补报（臂 C）、③`tactics.py`（臂 D）应撤回**：它们诱导 Agent 多报战术，
   在"金标只有 2 个战术"的场景里每多报一个扣约 6 分，收益补不回来。
3. 本机（Windows + Docker Desktop）的 3 场回归**不能用于判断时间/发布相关改动的优劣**：
   本机探索轮经常吃满 330 秒被 kill，平台同样的任务 60～186 秒就自然结束。

## 1. 四个臂的定义

基线是仓库 `2acc469`（v20b2）。所有臂都包含同一项解析优化（见 1.1）。

| 臂 | 内容 | 相对上一臂只多了 |
|---|---|---|
| A | 基线 + 解析优化 | — |
| B | A + 早发布 | 提示词（TASK.md、session.py） |
| C | B + ①战术清单 + ②裁决补报 | 提示词（TASK.md 第四节、JUDGE.md） |
| D | C + ③`tactics.py` | 新工具 + 工作区复制 + 工具清单一行 |

### 1.1 解析优化（四个臂都有，与提示词无关）

- `hunt.py`：`_load_rule` 返回 `(label, f)`；命中记录的 `ts` 直接取 `f.get("ts")`，签名用已解析字段；
- `logkit.py`：`brief(raw, width, parsed=None)` 接受已解析的 `f["_"]`。

A1 实测：宽规则 49s → 42s，窄规则 24s → 22s。命中文件和屏幕摘要**逐字节一致**（新旧 `hunt.py`
在同一条规则上对跑验证）。

### 1.2 早发布（臂 B）

`TASK.md` 把"锁定攻击链后再写第一版答案"改为"拿到第一批候选就写，之后每收齐一类证据覆盖写一次"；
`session.py::_prompt` 的探索员指令同步修改。理由：控制器只认**最后一次合法写入**，空答案在有攻击的
场景恒为 0 分。

## 2. 臂 C 的思路

### 2.1 要解决的问题

A1 的典型失分：物理记录 21/21 全对、6 个步骤全覆盖，但 `ta_physical_ids` 只报了 2～3 个战术，
`F1_TA` 只有 0.44～0.5，单场丢 10～17 分。而 TA0003/0005/0006/0011/TA0112 的证据记录**已经全部**
在它提交的 `physical_id_set` 里——是"没有标注"，不是"没有找到"。

### 2.2 ① 战术清单（`TASK.md` 第四节）

- 新增一张"阶段 ↔ 什么记录直接体现它"的表（执行 / 持久化 / 防御规避 / 凭据访问 / 发现 / C2 /
  收集外泄 / 横向）；
- 明确"同一条记录可以同时支撑多个阶段"，允许复用记录；
- 把原来的"宁缺毋滥"改为"有直接证据的阶段先报全"，并给出代价对比
  （多报一个约 −2～6，漏报一个约 −3～10）。

### 2.3 ② 裁决补报（`JUDGE.md` 第五节）

新增一条：物理证据确定后按清单自检，某阶段在最终 `physical_id_set` 里有记录直接支撑、而两份 draft
都没报时，**必须补报**（3 条不同 ID），依据写进 `work/verdict.md`。

修改前 J 只能在 A/B 已报的战术里做取舍——`union_answer` 只对 `set(ta_a) | set(ta_b)` 求并集，
两个探索员都没报的战术，结构上不可能出现在最终答案里。

## 3. 臂 D 的思路

在 ① 的基础上加一个只读工具 `submission_agent/workspace/tactics.py`：

```
python3 tactics.py <scene> [--answer answers/<scene>.json] [--top 3]
```

- 读答案文件的 `physical_id_set`，逐条按行为分类到阶段：
  - TA0002：进程创建（eCAR `PROCESS/CREATE`、Sysmon 1、4688）；
  - TA0003：4698/7045、Run 键、`\Startup\`、`/etc/cron`、`/etc/systemd`、`*.service`；
  - TA0004：4672；
  - TA0005：`MODULE/LOAD`、Sysmon 7/8/10、文件删除、`wevtutil cl`/`timestomp`；
  - TA0006：lsass、`procdump`/`mimikatz`/`sekurlsa` 等；
  - TA0007：whoami/net/nltest/ipconfig 一类枚举命令；
  - TA0008：内网 445/3389/5985/22；
  - TA0009：压缩打包；TA0010：外连大流量；TA0011：外连地址；TA0040：破坏类命令。
- 额外输出"非系统目录的可执行文件"清单（当初就是为了让 A1 的 `lina` / `crash_dump` 浮出来）；
- 输出每个阶段的候选数、示例 ID、一条 `brief`，并**列出没有候选的阶段**；
- 只读，不修改答案，也不判断记录是否属于攻击。

设计意图：让 Agent 不靠记忆做清点，同时避免"凭空推断"——表是候选，结论仍由 Agent 读原文决定。

## 4. 实测结果

### 4.1 平台 A 榜（权威口径，3 个训练场景）

| 臂 | A1 | A2 | A3 | 均值 | 平台分数 |
|---|---:|---:|---:|---:|---:|
| A 基线 | 72.05 | 99.62 | 94.98 | 88.88 | 88 |
| **B 早发布** | **89.51** | **100.00** | **100.00** | **96.50** | **96**（重跑 93） |
| C +①+② | 80.46 | 99.62 | 95.17 | 91.75 | 91 |
| D +③ | 81.51 | 100.00 | 94.98 | 92.16 | 92 |

平台运行特征：3 个场景、**没有一次超时**，所有会话 `stopped=finished`，单次 60～186 秒，
单次费用约 2.0～2.2 元（上限 3 元）。

各臂 A1 的差异最明显：

| 臂 | A1 记录 | TP/FP/FN | 步骤 | 报出的战术 |
|---|---|---:|---|---|
| A | 18 | 15 / **3** / 6 | 5/6 | TA0002、TA0006 |
| B | 20 | 20 / 0 / 1 | 6/6 | TA0002、TA0005、TA0011（全中） |
| C | 18 | 18 / 0 / 3 | 6/6 | TA0002、TA0006、TA0007、TA0011 |
| D | 20 | 20 / 0 / 1 | 6/6 | TA0002、TA0006、TA0007、TA0011 |

### 4.2 本机 A 榜（3 次/臂，同一批镜像）

| 臂 | 三次均值 | 标准差 | 三次原始分 |
|---|---:|---:|---|
| A | 94.00 | 0.60 | 94.19 / 93.33 / 94.48 |
| B | 91.33 | 4.13 | 86.59 / 94.16 / 93.23 |
| C | 92.31 | 0.26 | 92.58 / 92.30 / 92.06 |
| D | 92.51 | 2.53 | 94.84 / 89.81 / 92.88 |

本机排序与平台相反（A 最高），原因是本机经常超时、J 每场有完整 7 分钟兜底，
早发布保护的风险在本机几乎不会真正发生。**本机结果只能当冒烟，不能当结论。**

## 5. 为什么 C/D 是负优化

### 5.1 战术精确率被拉低

A1 的 TA F1（本机 3 次均值）：A 0.537、B 0.515、**C 0.463、D 0.467**——加了清单反而更低。
因为 Agent 开始多报：

- A1 多报 TA0007（把 `show configuration` 当发现；本机 D 的裁决书里写着
  "tactics.py 也无 TA0007 候选"，说明工具并没有提示，是清单本身诱导的）；
- A2/A3 多报 TA0003。

### 5.2 具体误报样本（A2，金标只有 TA0002/TA0005）

本机 D 第 2 次把 3 条文件创建记录报成 TA0003：

```
pr-887b3adbb4d5d582c4951029  C:\Users\priya.patel\AppData\Roaming\Microsoft\Windows\Templates\cache.vbs
pr-c4b9ed62e4545ba116a981b4  C:\Users\priya.patel\AppData\Roaming\Microsoft\Windows\Templates\headlace_loop.bat
pr-0749fc1f8ee347ec0dee4a85  对应 Sysmon 11 文件创建
```

这些是**落地文件**，不是持久化机制。诱因在 `TASK.md` 第二节的"文件落地与持久化"一行：它把
`Temp/AppData/ProgramData/Templates/Startup` 并列，Agent 自然把 Templates 映射到持久化。
结果：P = 2/3、R = 1 → F1_TA 0.8 → 该场 100 → 94（−6）。

### 5.3 代价不对称

- 金标 2 个战术的场景：多报 1 个 = −6；
- 金标 6 个战术的场景（A1）：补齐 3 个缺失战术才 +10，但很难补中（`lina`/`crash_dump` 的
  TA0003/TA0006/TA0112 属于"工具语义"，日志里没有记录级证据）。

所以"有证据就报"的通用规则在战术少的场景是纯亏损。

## 6. 复现

镜像（linux/amd64，均从对应源码构建，源码散列已逐一校验）：

| 臂 | 镜像 tag | 平台 tar |
|---|---|---|
| A | `pyrapi:v20b2-parsec` | `pyrapi_v20b2-parsec.tar` |
| B（实验时） | `pyrapi:v20c0-earlypub` | `pyrapi_v20c0-earlypub.tar` |
| C | `pyrapi:v20c1-tactic` | `pyrapi_v20c1-tactic.tar` |
| D | `pyrapi:v20c2-tactics` | `pyrapi_v20c2-tactics.tar` |
| **B（干净候选）** | **`pyrapi:v20d-clean`** | **`pyrapi_v20d-clean.tar`** |

`v20c0-earlypub` 与 `v20d-clean` 行为相同：前者构建时工作区里还留着一个未被引用的
`workspace/tactics.py`（不复制进 Agent 工作区），后者已删除。平台提交请用 `v20d-clean`。

本机运行（在对应源码副本目录执行）：

```powershell
$env:OPENAI_API_KEY = "<key>"
python scripts/run_baseline.py --image pyrapi:v20c0-earlypub --label b-r3 `
  --data-root E:\Work\datacon\APT_AGENT\train `
  --scorer E:\Work\datacon\APT_AGENT\参赛者初始Docker\scoring\score_predictions_v2.py
```

离线评分（平台下载的 zip 也可直接评）：

```powershell
python E:\Work\datacon\APT_AGENT\参赛者初始Docker\scoring\score_predictions_v2.py `
  --gold E:\Work\datacon\APT_AGENT\train\A1\Label.json `
  --prediction <run>\answers\A1\predict.json --result-format platform
```

## 7. 后续

1. 以臂 B 为候选，撤掉 ① ② ③——已完成，工作区即臂 B，候选镜像 `pyrapi:v20f-clean`；
2. 平台补跑 2 次臂 A，确认 88 不是低样本（本机 A 三次都在 93.3～94.5）；
3. 若继续做战术，必须满足两条：记录级直接证据、且只在"攻击链明显跨多阶段"的场景启用；
   `tactics.py` 可保留为诊断工具，但不要默认塞进工作区；
4. 任何涉及时间、发布、工作区行为的改动，**在平台上验证**，本机只做冒烟与格式校验。

## 8. v20f：三处不影响判断的改动

1. **中间写入不再跑 `check.py`**。`answer.py` 本身会校验 ID、战术前三并原子写入，`check.py` 只在收尾跑一次；
   实测每轮只写 1～2 次答案（`published/<role>/*.json` 计数），每次写入由 2 个工具调用降为 1 个。
2. **本地对话轨迹落盘**。`session.py` 在设置了 `PYRAPI_TRACE_ROOT` 时，把 Pi 的原始 JSON 事件流写到
   `<run>/diagnostics/transcripts/<场景>-<角色>.jsonl`，可用于复盘"第几步跑了哪条规则、看到什么输出"。
   平台直接跑 `python3 -m submission_agent.runner` 时不启用（该变量不存在），不影响提交。
3. **每轮结束记录答案状态**。`[agent]` 日志行新增 `answer: ok|warn|invalid|missing`（以及 `answer_notes`），
   在会话结束后（含超时被杀）检查工作区最终答案的 schema、战术条数与一致性；不重读索引，ID 合法性仍由
   `answer.py` 写入校验与 `AnswerSync` 发布校验保证。

镜像：`pyrapi:v20f-clean`（默认温度）与 `pyrapi:v20f-temp0`（`--build-arg PI_TEMPERATURE=0`）。
温度通过 `PI_TEMPERATURE` 环境变量注入 models.json 的 `samplingParams`；未设置时保持网关默认（OpenAI 兼容默认 1.0）。
抓包确认配置后请求体出现 `"temperature": 0`，未配置时不带该字段。
