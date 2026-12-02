# PyraPI 架构说明

**PyraPI = Pyramid + Pi**，指一个倒金字塔流程。第一层用宽规则捞尽量多的候选，提高命中攻击记录的数量；后面每一轮收窄范围、剔除误报，提高精度；最后由确定性引擎生成答案。

![PyraPI 系统架构图](docs/architecture.png)

## 一、为什么要设计成金字塔

预算是硬约束。3 元大约能买 deepseek 150 万个输入 token，相当于约 5MB 文本，而一个场景的原始日志就有 200–350MB。让模型把日志读一遍，费用会超出预算几十倍。

所以分工是：
- **读全量日志、执行规则**：交给确定性引擎，不花模型费；
- **判断、写规则、核对记录**：交给 Pi，它只看压缩后的小样本和命中结果。

## 二、四个组成部分

### 1. 确定性引擎（`agent.py`）：执行器和保底

- **解析**：按 `Label_Index.json` 逐条定位记录。eCAR 和 Zeek 取第 N 行，XML 取第 N 个 `<Event>`，syslog 和 Web 日志按行解析，bash_history 按 `#时间戳` 分组。
- **进程图**：用 eCAR 的 `PROCESS/CREATE` 建立 `(host, pid) → ppid` 父子关系，再对每棵子树打可疑分。加分特征包括：可写目录下的可执行文件、`copy /y` 到系统目录、脚本落地、非系统目录的 DLL 旁加载、稀有 Linux 二进制、指向 `CN=IP` 自签证书的外联，以及多个日志源相互印证。
- **选证据**：按进程生命周期窗口、登录锚点（关联 4624 和 syslog）、Zeek `uid→conn_uids→fuid` 链，在各个日志源里收集同一个攻击动作的记录。
- **TA 映射**：每个战术选 3 个证据。
- **规则接口**：可以接收 Pi 写的 `rules.json`，字段包括可疑和正常模式、易劫持 DLL、稀有阈值、战术提示，以及 `record_patterns`（直接匹配 web/dns/conn/file/cmd 记录，用来覆盖没有进程树的攻击）。

### 2. Pi 智能体（`pi_agent.py`）：规则作者兼检查员

每个场景有一个独立的 [Pi](https://pi.dev) 会话。工作区内容如下：

| 文件或工具 | 作用 |
|---|---|
| `data/` | 原始日志，只读软链 |
| `digest.txt` | 引擎预筛的可疑子树、正常样本，以及外联、落地、稀有进程、Web/DNS 等异常样本 |
| `candidates.txt` | 候选池（见第三节） |
| `GUIDE.md` / `FIELDS.md` / `LAYOUT.md` | 规则写法、字段速查、本场景的文件布局 |
| `./apply rules.json` | 用规则跑全量日志，列出每条命中记录，带 `[filepath:linenumber]` |
| `./apply_all rules.json` | 显示"内置 ∪ Pi 规则 ∪ keep − drops"的并集，并标注每条的来源 |
| `./show <ID>` | 读某条记录的原文 |
| `./overview` / `./timeline` / `./pidtree` | 场景概览、单主机时间线、进程子树 |

Pi 用 `read / grep / bash / write / edit` 自己探索，产出三样东西：
- `rules.json`：规则；
- `keep.json`：确认是攻击的记录 ID；
- `drops.json`：确认是正常活动的记录 ID。

Pi 不直接写答案。最终 ID 全部由引擎生成，所以不会出现编造的 ID。

### 3. 编排层（`runner.py`）：多轮流程和安全阀

负责基线先行、场景并行、多轮会话调度、规则银行与跨场复核、合并与各类回退（见第四到第七节）。

### 4. 降级后端（`llm.py`）

如果 Pi 二进制不可用，改用直接调 API 的方式写规则、自检并修订。如果这一路也不可用，就只用纯规则。

## 三、候选池（第一轮的召回入口）

`build_candidates` 独立扫描全量日志，**不经过内置规则的子树筛选**：
- **70% 是信号排序**：可写目录的可执行文件、payload 落地、非系统模块、外联、可疑 Web 请求（SQLi/路径穿越/webshell）、长子域名 DNS、LSASS 访问、登录等，按可疑度累加打分；
- **30% 是长尾样本**：从没命中任何信号的记录里，按主机和事件类型轮转抽样，让没见过的攻击形态也有机会进候选；
- 排序池最多 600 条，第一轮展示 220 条（glm）或 160 条（deepseek）。后续轮次从池里继续取还没核实的，所以候选数量不是固定死的。

## 四、单场景的执行过程

```
第1轮 recall     候选 220 条 → 写宽规则；攻击写 keep，正常写 drops
第2–3轮 refine   只给"未核实"的前 60 条（已在 keep/drops 中的不再看）
                 收紧规则、补充正常模式；某一轮没有新判定就提前结束
第4轮 precision  ./apply_all 查看最终并集 → 逐条 ./show 核对 → 误报写进 drops
第5轮 cross      复核其他场景规则在本场的命中（见下一节）
```

- **同一会话**：每轮都起一个新的 `pi` 进程，但用同一个 `--session-id` 和同一个工作区，所以上下文是连续的。
- **轮次**：glm-5.3-flash 跑 4 轮（加 cross 共 5 轮），deepseek 跑 3 轮（加 cross 共 4 轮）。
- **计费**：Pi 返回的 usage 是会话累计值，按差值计费，避免重复计算。

## 五、跨场景规则银行

1. 所有场景第一遍跑完后，收集各场的 `rules.json`，只保留可迁移的字段：可疑镜像/命令行模式、易劫持 DLL、`record_patterns`。**正常模式不共享**，避免把别的场景的"正常"套到本场，误删攻击记录。
2. 跨场匹配：把其他场景的规则套到本场执行，每场最多 50 条命中。这一步只花 CPU，没有模型费用。
3. 跨场复核：在本场原来的 Pi 会话里追加一轮，由 Pi 对这些命中逐条核对，再写入 keep 或 drops。

## 六、`runner` 主流程

![PyraPI 执行流程图](docs/execution.png)

```
① 基线阶段   每场用确定性引擎几秒内写好 predict.json  ← 超时也不会 0 分
② Pi 阶段    6 个场景并行，跑多轮 + 规则银行 + 跨场复核
③ 合并阶段   只处理有 Pi 产出的场景：
             最终 = (内置 ∪ Pi 规则命中 ∪ keep) − drops
             · 规模上限 max(150, 4×内置)
             · TA 采用内置结果（实证 Pi 额外加的 TA 不可靠）
             · drops 不能删结构性证据，最多删 30%，删后不少于原来的 60%
             · 合并失败就保留基线，不会写成空答案
④ done.txt
```

## 七、健壮性和成本控制

| 机制 | 默认值 |
|---|---|
| 单场 Pi 超时 | 420 秒，超时会杀整个进程组，但保留已经写好的规则 |
| Pi 阶段总截止 | 46 分钟，给基线和合并留出缓冲 |
| 费用熔断 | 2.6 元 |
| 并发 | 6 个场景 |
| 不泄露路径 | Pi 子进程环境里删掉 `ANSWER_PATH` 和 `DATA_PATH` |
| 最坏情况 | Pi 完全失效时，每场仍有确定性基线答案 |

## 运行

容器入口：`python3 -m submission_agent.runner`，由平台注入 `DATA_PATH`、`ANSWER_PATH`、`OPENAI_BASE_URL`、`OPENAI_API_KEY`、`OPENAI_MODEL`（JSON 数组）。

```bash
docker build --platform linux/amd64 -t pyrapi:latest .
```

镜像基于 `node:24-bookworm-slim`，构建期安装 Python 3 与 `@earendil-works/pi-coding-agent`；运行期不安装依赖，仅访问注入的模型网关。

可调参数：`USE_PI`、`PI_WORKERS`、`PI_ROUNDS`、`PI_SCENE_TIMEOUT`、`PI_DEADLINE_MIN`、`LLM_BUDGET_YUAN`、`CAND_LIMIT`、`CAND_POOL_LIMIT`、`CROSS_CAP`。

本仓库不包含比赛数据、标签或主办方提供的评分脚本与文档。
