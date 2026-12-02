# PyraPI

**PyraPI = Pyramid + Pi**：给每个场景放一个 [Pi](https://pi.dev) 编码智能体，用提示词、工具脚本和一块共享黑板约束它，按"倒三角"从几十万条多源日志里找出 APT 攻击链的原始记录。

![PyraPI 架构图](docs/architecture.png)

DataCon2026 APT 日志分析赛道：输入是每个场景的 `Label_Index.json` 和 `data/`，输出 `predict.json`（`ta_physical_ids`、`physical_id_set`）。限制：60 分钟，3 元模型费用，运行时不能联网（只能访问注入的模型网关）。

## 一、为什么是倒三角

一个场景有 20 万到 40 万条日志（几百 MB），模型不可能读一遍。所以**原始日志永远不进模型上下文**，进上下文的只有脚本算出来的统计摘要，每一层都比上一层窄：

```
第 1 层  全量       ~30 万条     Pi 一条都不直接看
           │  hunt.py novel / 宽规则：脚本扫全量，只返回统计和长尾
第 2 层  宽召回     万级          按聚合键分组（主机|父>子、目的IP:端口…）
           │  看长尾 label、短时突发 label，peek 抽读一小部分
第 3 层  收窄       百级          围绕可疑点按 主机 + 时间窗 + 进程树 追溯
           │
第 4 层  精确       几十条        逐条核对，收齐同一动作的多源重复记录
           │
第 5 层  答案       由 Pi 自己决定交多少条（不知道标准答案有多少）
```

每次工具调用都会把整段上下文重新发给模型计费，所以输出越小越便宜：`hunt.py` 的输出被强制截断到约 4000 字符，规则写得再宽也不会多花钱。

## 二、整体流程

```
runner.py
 ├─ 每个场景先写空的 predict.json
 ├─ BlackboardAgents（session.py）：每个场景一个全新的 Pi，默认 4 个并行
 │    工作区：scenes/<场景>/（只读软链）、TASK.md、hunt.py、logkit.py、check.py、FIELDS.md
 │            shared/BLACKBOARD.md、shared/tools/（所有场景共享）
 │    监控（每秒）：答案同步、单场超时、卡死命令看门狗、花费记账
 │    结束：notes.md 前 400 字追加到黑板
 └─ 全部结束或到时间安全线后写 done.txt
```

### 1. Pi 在一个场景里做什么（`workspace/TASK.md`）

1. 读黑板：前面场景留下的攻击手法、有效规则、诱饵。
2. 跑 `hunt.py novel` 拿线索："攻击者带进环境的新东西"。
3. 自己写规则（`match(fp, raw, f)`，`f` 是已解析的规范字段），label 用聚合键，用 `hunt.py run` 看统计、长尾和时间跨度。
4. 用判别表区分真攻击和"像攻击的诱饵"：

   | 判据 | 真攻击 | 诱饵/背景 |
   |---|---|---|
   | 新东西 | 引入新文件/新程序/新外部地址 | 只用系统自带工具 |
   | 时间分布 | 一次性短时突发 | 跨多天、多个小时段反复出现 |
   | 因果链 | 落地 → 执行/加载 → 外联/持久化 | 零散独立的命令 |
   | 普遍性 | 一两台主机、一个账号 | 多台主机、多个账号 |

5. 锁定攻击链后收齐两类记录：同一次登录的各源记录（4624、eCAR USER_SESSION、syslog），以及每个动作在 eCAR / Sysmon / Security / Zeek 里的重复记录；立刻写第一版答案并用 `check.py` 校验。
6. 用剩余时间查漏，每次改完覆盖写答案（最后一次合法写入为准）。
7. 写 4 行黑板摘要 `notes.md`（攻击 / 有效 / 诱饵 / 教训），好用的规则复制到 `shared/tools/`。

### 2. 工具（`workspace/`）

| 工具 | 作用 |
|---|---|
| `hunt.py novel <场景>` | 线索：新建后被执行/加载的文件、全场景只执行 1~2 次且只在一台主机出现的程序、无 DNS/SNI 的直连外部 IP、自签名 `CN=<IP>` 证书 |
| `hunt.py run <场景> <rule.py>` | 跑规则：命中落盘，屏幕只显示最多的 label、长尾 label、短时突发 label、时间跨度，并对太粗的 label / 解析失败 / 规则异常给出警告 |
| `hunt.py peek / ids / seed` | 抽读命中集的一部分 / 导出记录 ID / 把答案文件变成命中集复查 |
| `logkit.py` | 按评分器的编号规则定位记录；`fields()` 把 eCAR、Security、Sysmon、Zeek、syslog、Web、bash_history 解析成统一字段；`brief()` 一行精简视图 |
| `check.py` | 校验答案格式和 ID 是否都在索引里 |
| `FIELDS.md` | 各日志源字段速查 |

### 3. 黑板

每个场景用全新的 Pi（上下文小、便宜），经验只通过文件在场景间流动：
- `shared/BLACKBOARD.md`：每个场景结束后追加 4 行摘要（每场最多 400 字，总长 6000 字滚动）；
- `shared/tools/`：可直接复用的规则，后面的场景用 `hunt.py run <场景> shared/tools/xxx.py` 跑。

摘要的"诱饵"一行很重要：数据里有专门设计的运维诱饵链，前面场景踩过的坑可以让后面的场景少走弯路。

### 4. 编排层的保护

| 机制 | 默认 |
|---|---|
| 并行 | `PI_WORKERS=4` |
| 单场时间 | 剩余时间按待跑场景平分，最多 15 分钟，超时杀进程组，已写答案保留 |
| 总时间安全线 | `PI_DEADLINE_MIN=52` 分钟 |
| 卡死命令 | Pi 的单条工具命令超过 150 秒即被杀 |
| 答案同步 | 只同步合法答案：ID 全在索引里、非空、不超过 400 条 |
| 花费 | 只记账（缓存命中按 `CACHE_PRICE_RATIO=0.1` 计），不设金额上限；提示词告诉 Pi 全部场景共用 3 元 |
| 路径隔离 | Pi 子进程环境里删掉 `ANSWER_PATH`、`DATA_PATH` |
| 模型 | 优先 DeepSeek V4.1-Flash（thinking=medium），其次 glm-5.3-flash 等 |

## 三、运行

容器入口：`python3 -m submission_agent.runner`，由平台注入 `DATA_PATH`、`ANSWER_PATH`、`OPENAI_BASE_URL`、`OPENAI_API_KEY`、`OPENAI_MODEL`（JSON 数组）。

```bash
docker build --platform linux/amd64 -t pyrapi:latest .
```

镜像基于 `node:24-bookworm-slim`，构建期安装 Python 3 与 `@earendil-works/pi-coding-agent@1.7.0`；运行期不安装任何依赖。

可调参数：`USE_PI`、`PI_WORKERS`、`PI_DEADLINE_MIN`、`LLM_BUDGET_YUAN`、`CACHE_PRICE_RATIO`、`PI_BIN`。

本仓库不包含比赛数据、标签或主办方提供的评分脚本与文档。
