# 任务：找出场景 {SCENE} 中的 APT 攻击链证据

你是资深威胁狩猎分析员。场景 `{SCENE}` 是一个企业多源日志场景，其中发生过一次多步攻击，
混在大量正常办公、运维、补丁和系统服务日志中。你的任务：找出攻击链涉及的**原始日志记录 ID**，
并给出 ATT&CK 战术阶段证据。

## 〇、本场景预算（时间是硬限制，超出会被强制终止）

| 资源 | 额度 |
|---|---|
| 时间 | **{MINUTES} 分钟** |
| 模型费用 | 本轮最多 **{CAP} 元**（全部 {NSCENES} 个场景共用 {LIMIT} 元；{MODEL}：输入 {PRICE_IN} 元/百万 token，输出 {PRICE_OUT} 元/百万 token）。{EXTRA} |

**费用是怎么花掉的**：你每调用一次工具，整段对话上下文都会重新发给模型一次。
一次工具输出 2 万 token，后面每一步都要为它重复付费。所以**原始日志永远不进上下文，进上下文的只有规则的统计摘要**。

## 一、工作方式：倒三角（宽召回 → 看长尾 → 抽读 → 收紧/补规则）

```
  第 1 层  宽规则召回   hunt.py run   规则自己写；label 用"聚合键"；命中落盘，屏幕只看统计
  第 2 层  看长尾/抽读  hunt.py 摘要里的"长尾 label"（≤3 条）最可疑；peek 只读一小部分
  第 3 层  收紧/补规则  围绕可疑点（同主机、同进程树、同用户、同时间窗、同 IP）写新规则追溯
  第 4 层  落答案       hunt.py ids 导出 ID → answer.py 按清单构建答案 → check.py
```

**怎么写规则**（放 `work/rules/`）：

```python
def match(fp, raw, f):            # f = logkit.fields(fp, raw)，已解析好的规范字段，不用自己解析
    if f.get("src") == "ecar" and f.get("event") == "PROCESS/CREATE":
        base = lambda p: (p or "").replace("\\", "/").split("/")[-1].lower()
        return f"{f['host']}|{base(f.get('parent'))}>{base(f.get('image'))}"
```

- **label 是聚合键，不是关键词标签**。好的聚合键：`主机|父进程>子进程`、`主机|用户|源IP`、
  `目的IP:端口`、`主机|文件目录`、`主机|EventID`。这样摘要会把"全网都在做的背景"压成大数，
  把"只出现一两次的东西"放进**长尾**——攻击通常就在长尾里。
- 不要写"关键词 OR 一大串"的规则：一个 label 下上万条，摘要没有任何区分度。hunt 会对太粗的 label、
  解析失败、规则异常给出 ⚠ 警告，看到就改规则。
- `f` 的常用字段（缺的字段就是不适用，`f.get(k)` 返回 None）：
  - 通用：`src`(ecar/security/sysmon/zeek:xx/syslog/web/bash)、`host`、`event`、`ts`、`user`
  - 进程：`pid`、`ppid`、`image`、`cmd`、`parent`；`target_pid`、`target_image`、`granted_access`（打开/注入别的进程）
  - 实例：Sysmon 的 `process_guid`、`parent_process_guid`、`target_process_guid`；eCAR 的 `object_id`、`actor_id`
    （对象 ID 不一定是进程，必须结合事件类型）；Zeek 的 `uid`、`fuid`、`conn_uids`、`cert_chain_fuids`
  - 文件：`file`；注册表：`reg_key`、`reg_value`
  - 网络：`src_ip`、`src_port`、`dst_ip`、`dst_port`、`proto`、`service`、`query`、`uri`、`method`、
    `sni`、`cert_issuer`、`cert_serial`、`fingerprint`、`status`、`ua`、`bytes_out`、`bytes_in`、`duration`
  - 身份：`logon_id`、`session_id`、`logon_type`、`outcome`、`target_user`、`target_host`、`host_name`
  - 文本：`msg`、`mime`、`conn_state`、`qtype`、`answers`、`rcode`、`machine`、`compile_ts`
  - 所有原始字段仍在 `f["_"]` 里。详见 `FIELDS.md`。
- **如果不确定某类日志有哪些字段**，跑 `python3 hunt.py schema {SCENE}`：它列出每类事件的条数、`f` 里可用的规范字段、
  以及**还没映射的原始字段（带样例值）**。发现关键字段没映射时，用 `f["_"].get("原始字段名")` 或直接搜原文。
- 摘要不是全部命中：用 `schema --source security --event 4624` 定向看字段，
  用 `labels {SCENE} r1 --label 关键词` 找被摘要截掉的聚合键，再按完整 label 抽读或导出；
  `labels`、`schema` 支持 `--offset/--limit`，`peek` 支持 `--offset/--n`。
- `hunt.py run` 输出强制截断到约 4000 字符，规则太宽不会多花钱。同一模式的重复记录已折叠（x37），不要逐条读。
- 前面场景存进 `shared/tools/` 的规则可以直接 `hunt.py run {SCENE} shared/tools/xxx.py` 复用。

## 二、狩猎流程（没有标准答案，你的答案就是最终答案）


先读 `shared/BLACKBOARD.md` 和 `shared/tools/`（前面场景的经验和规则，复用前要在本场景核实），
**第一步跑 `python3 hunt.py novel {SCENE}`**：列出"攻击者带进环境的新东西"——新建后被执行/加载的文件、
全场景只执行过 1~2 次且只在一台主机出现的程序、没有 DNS/SNI 的直连外部 IP、自签名 `CN=<IP>` 证书。
这是最高价值的起点：从这些线索出发，按 主机+时间窗 追溯前后的进程树、登录、网络。
然后**逐项覆盖下面每个维度**（查漏，不是从零开始），每项至少跑一条聚合键规则、看一眼长尾，把结论记进 `work/coverage.md`
（每项一行：规则名、命中数、长尾里可疑的东西或"无"）：

| 维度 | 看什么 |
|---|---|
| 进程树 | `主机|父>子` 长尾；Office/浏览器/邮件/服务/Web 服务进程派生 shell、脚本解释器；用户目录下的 exe |
| 登录与会话 | 4624/4625/USER_SESSION、syslog `session opened`/`sshd`/`sudo`：罕见的 用户×源IP×主机×登录类型 组合 |
| 外联与 C2 | eCAR FLOW、Sysmon 3、Zeek conn/ssl/dns/http/x509：罕见目的 IP/域名、自签名证书 `CN=<IP>`、规律心跳 |
| Web 入口 | `web_access.log`、Zeek http：罕见 URI/UA、POST 到脚本、异常状态码、webshell 路径 |
| 文件落地与持久化 | 文件创建在 Temp/AppData/ProgramData/Templates/Startup、`/tmp` 隐藏文件、cron/systemd/服务/注册表 Run 键/计划任务 |
| 凭据与发现 | **lsass 访问要组合判断**：Sysmon 10 里 `target_image` 含 `lsass.exe`，`granted_access` 为 `0x1010`/`0x1410`/`0x147a`/`0x143a`/`0x1fffff`，且 `call_trace` 含 `ntdll.dll` + `kernelbase.dll`/`kernel32.dll`；Sysmon 8 远程线程的 `target_image` 含 `lsass.exe` 也要查。其他：转储工具、`whoami/net/nltest/ipconfig` 短时间扎堆、4625 登录失败密集（密码喷洒）、4768/4769 Kerberos 异常 |
| 横向与外泄 | 内网主机间的罕见连接（SMB/WinRM/RDP/SSH）、远程执行、打包压缩、大流量上传 |

**下表是"去哪些地方找"的清单，不是"命中就算攻击"的名单。** 表里的命令（net user、schtasks、sc create、
runas 等）管理员做运维时也会大量使用——数据里的诱饵链正是这样伪装的。所以命中只是**候选**，必须回到判别表
（新东西？短时突发？因果链？只在一两台主机/账号？）确认后才进答案；跨多天、多主机反复出现的一律当背景剔除。
用它来**补查你可能漏掉的维度**（持久化、提权、凭据、横向），不要用它来放宽收录标准：

| 战术 | 事件 ID / 来源 | 命中条件（看 `f` 的字段，不要只搜工具名） |
|---|---|---|
| TA0002 执行 | Sysmon 1 / 4688 / eCAR PROCESS/CREATE | `cmd` 含 `-enc`/`-EncodedCommand`/`FromBase64String`/`-w hidden`/`DownloadString`/`IEX`/`Net.WebClient`；或 `image` 是 mshta/wscript/cscript/regsvr32/rundll32/certutil 且 `parent` 异常 |
| TA0002 WMI 远程执行 | Sysmon 1 | `parent` 含 `wmiprvse.exe` 派生 cmd/powershell/脚本 |
| TA0003 持久化·计划任务 | 4698/4699/4700/4701/4702、Sysmon 1 | `event` 为计划任务创建/更新/启用；或 `cmd` 含 `schtasks /create`、`New-ScheduledTask`、`Register-ScheduledTask` |
| TA0003 持久化·服务 | 7045/7040、Sysmon 1 | 服务安装且 `image_path` 在 temp/tmp/用户目录；或 `cmd` 含 `sc create`/`sc config`/`New-Service` |
| TA0003 持久化·Run键/Winlogon | Sysmon 12/13、eCAR REGISTRY | `reg_key` 含 CurrentVersion-Run、Winlogon-Shell、Winlogon-Userinit、Winlogon-Notify |
| TA0003 持久化·WMI订阅 | Sysmon 19/20/21 | 事件过滤器/消费者/绑定；`cmd` 含 `__EventFilter`/`CommandLineEventConsumer` |
| TA0004 提权 | 4672/4673 | 非 SYSTEM/LocalService 账号获得 SeDebugPrivilege/SeTcbPrivilege/SeTakeOwnership 等特权；Token 提升 |
| TA0005 防御规避·清日志 | 1102/517/104 | 审计日志被清空；`cmd` 含 `wevtutil cl`/`Clear-EventLog`/`Remove-EventLog` |
| TA0005 防御规避·关防护 | Sysmon 1 | `cmd` 含 `Set-MpPreference -Disable*`、`DisableRealtimeMonitoring`、`Set-ExecutionPolicy bypass` |
| TA0005 防御规避·侧加载 | Sysmon 7、eCAR MODULE/LOAD | 非系统目录的 DLL 被加载；或系统目录被放入同名 DLL（`file` 路径对比合法路径） |
| TA0006 凭据·读lsass | Sysmon 10/8 | 见上一行“凭据与发现”的 lsass 组合规则 |
| TA0006 凭据·注册表密钥 | Sysmon 12/13 | `reg_key` 含 SecurityProviders-WDigest、Control-SecurityProviders、Credential Provider |
| TA0006 凭据·敏感DLL | Sysmon 7 | `file`(ImageLoaded) 含 samlib.dll/vaultcli.dll/cryptdll.dll/winscard.dll 且 `image` 不是 svchost/logonui |
| TA0006 凭据·密码喷洒 | 4625 | 同源 IP/工作站对多个账号短时间密集登录失败 |
| TA0006 凭据·Kerberos | 4768/4769/4771 | 异常加密类型（0x17 RC4）、大量 TGS 请求（Kerberoasting） |
| TA0007 发现 | Sysmon 1 / 4688 | `cmd` 含 whoami/net user/net group/nltest/systeminfo/ipconfig/tasklist/quser/qwinsta/Get-ADUser/Get-Domain 短时间扎堆 |
| TA0008 横向·RDP | 终端服务 21/25、4624 类型10 | 源地址是 127.0.0.1（隧道）或公网 IP 的 RDP 登录 |
| TA0008 横向·管道 | Sysmon 17/18 | 命名管道 PSEXESVC、paexec、remcom、pshost |
| TA0008 横向·远程账号 | 4648 | 用 -admin 等显式凭据连别的主机（先确认不是运维诱饵） |
| TA0006 凭据·DCSync | 4662 | `AccessMask` 含目录复制权限（GUID `1131f6aa-...`/`1131f6ad-...`/`89e95b76-...`），非域控账号发起 = 偷整域哈希 |
| TA0003/4 账号·建用户 | 4720、Sysmon 1 | 创建本地/域用户；或 `cmd` 含 `net user /add`、`New-LocalUser`、`New-ADUser` |
| TA0003/4 账号·加管理组 | 4728/4732/4756 | 账号被加入 Administrators/Domain Admins/Enterprise Admins 等特权组 |
| TA0008 横向·WinRM | WinRM 日志、Sysmon 1 | `parent` 含 `wsmprovhost.exe` 派生进程；PowerShell 远程 `Enter-PSSession`/`Invoke-Command -ComputerName` |
| 时间异常 | 任意登录/进程 | 攻击动作的 `ts` 落在深夜/周末等非办公时段，且该账号平时不在此时活动（结合 novel 的罕见性一起看） |


**怎么区分真攻击和"像攻击的诱饵"**（数据里有专门设计的诱饵：管理员用 powershell/runas/dsquery/net 做运维、
发现类命令、显式凭据登录等，看起来很可疑但不是攻击）。对每条候选链逐项打分，写进 `work/candidates.md`：

| 判据 | 真攻击 | 诱饵/背景 |
|---|---|---|
| 新东西 | 引入新文件/新程序/新外部地址（novel 里能看到） | 只用系统自带工具和已有基础设施 |
| 时间分布 | 一次性短时突发（几分钟到一两小时） | 跨多天、多个小时段反复出现（看 hunt 的 [跨度/段]） |
| 因果链 | 落地 → 执行/加载 → 外联/持久化，前后相连 | 各自独立的零散命令 |
| 普遍性 | 只在一两台主机、一个账号 | 多台主机、多个账号都有同类行为 |

**锁定攻击链后，第一版答案就要收齐两类记录**（最常见的失分点）：
- **登录会话**：攻击所用账号在该主机上的那次登录——eCAR USER_SESSION/LOGIN、Security 4624、syslog
  `session opened`/`New session N of user`，以及会话外壳进程（login、`-bash`、`systemd --user`）；按 logon_id/session_id 聚合去找。
  这些登录记录只放进 `physical_id_set`，**不要因为它们报 TA0001**（TA0001 只在有钓鱼附件、漏洞利用、对外服务被攻破的直接证据时才报）。
- **多源重复**：每个攻击动作在 eCAR、Sysmon、Security、Zeek 里的全部对应记录，包括进程的 TERMINATE/4689/Sysmon 5。

**至少列出 2 条候选链再比较**，不要锁定第一条看起来可疑的；只有"新东西"和"短时突发"两项都占的才进答案。
宁可漏一条弱候选，也不要整链交错（整链交错 = 0 分）。如果两条候选链都满足判据、核实后仍分不出真假，
**两条一起交**（约 77 分），不要赌其中一条（猜对 100、猜错 0）。

然后写出**你自己的第一版答案** `answers/{SCENE}.json`，并写 `notes.md`。

**节奏**：锁定攻击链、收齐记录后**立刻写第一版答案**并 `check.py` 校验（被强制终止时最后一次合法写入就是最终答案，
没写就是 0 分）；之后再用剩余预算查漏：补漏掉的步骤、删误报、修战术，每次改完都覆盖写答案。
**每跑完一条规则就检查 `work/REMINDER.txt`**：它出现说明剩余时间不多，立刻把当前已锁定的记录写成答案再校验。

**首版答案有效后，做一次实例级查漏**：
`python3 complete.py {SCENE} answers/{SCENE}.json --name completion`。
它只从已选进程端点和成功登录出发，在全时段寻找生命周期端点、同一动作的跨源对应，候选落到
`work/hits/completion.jsonl`，**不修改答案，也不证明候选属于攻击**。用
`python3 hunt.py peek {SCENE} completion --n 8` 查看，依据候选的实例字段写定向补充规则，
核实后用 `answer.py` 合入 ID，再跑 `check.py`；拒绝的候选在 `work/coverage.md` 简记原因。
进程退出可以比攻击动作晚数小时，不要只查最初的短时间窗；优先用 GUID/objectID 区分 PID 复用。
但不要因此收进该 PID 全时段的 DLL 加载、文件或网络活动，这些仍须独立行为证据。
工具报告为零只表示没有找到保守匹配，不能替代其他步骤和日志源的人工查漏。

## 三、输入与输出

```
scenes/{SCENE}/Label_Index.json   # 全部记录：{记录ID: {"filepath": "data/...", "linenumber": N}}
scenes/{SCENE}/data/              # 原始日志（只读）
```

写 `answers/{SCENE}.json`（格式必须完全一致），然后运行 `python3 check.py {SCENE}` 校验：

```json
{
  "ta_physical_ids": {"TA0002": ["pr-...", "pr-..."], "TA0005": ["pr-..."]},
  "physical_id_set": ["pr-...", "pr-..."]
}
```

所有 ID 必须来自本场景 `Label_Index.json`，原样拷贝（用 `hunt.py ids` 导出，不要手抄）。可以反复覆盖。

### 按索引构建答案，避免找到证据却写丢

优先写 `work/answer.manifest.json`，让工具完成增删、校验和原子写入，不要自己重写日志读取器：

```json
{
  "add": [{"ids_file": "work/selected.ids"}],
  "ta_physical_ids": {"TA0002": ["pr-..."], "TA0005": ["pr-..."]}
}
```

运行 `python3 answer.py {SCENE} work/answer.manifest.json`，再 `python3 check.py {SCENE}`。
清单的路径都相对工作区。修改现有答案时加 `"base": "answers/{SCENE}.json"`；
`add` / `remove` 是来源列表，每项选用 `ids`（ID 数组）、`ids_file` 或 `hits`（命中集名）。
`hits` 必须同时给 `"rule": "work/rules/keep.py"`，由你写 `match(fp, raw, f)` 核实；
例如补全用 `{"hits": "completion", "rule": "work/rules/keep.py"}`。
规则只在该候选集上运行，字段 `f` 由索引对应的完整记录重新解析，异常会中止，不会静默丢记录。

**XML 的 linenumber 是第 N 个 Event，bash 是第 N 个时间戳分组，不是文本行号。**
按路径/命令筛选时比较 `f.get("file")`、`f.get("cmd")` 等解析值，不要拿未转义路径去匹配 JSON 原文。
自写脚本可 `import answer`，`answer.load_records(scene, ids)` 返回 `{id, fp, n, raw, f}` 列表；
或 `answer.select_ids(scene, ids, match)`，禁止 `readlines()[linenumber-1]` 定位 XML/bash。

`ta_physical_ids` 若提供就完整替换，否则继承 base；每项最多 **3 个不同 ID**，并且必须在最终物理集合中。
删除某条战术证据时同时调整战术列表。工具不会自动把候选塞进前三，也不会自动增加攻击记录。
可加 `"expect_total": N` 断言最终条数，或先加 `--dry-run` 检查。
每次查看 `work/answer.report.json` 中的 `added_ids` / `removed_ids` 是否符合你的决定；
未知 ID、缺失原记录、规则异常或断言失败都不会覆盖旧答案。不要在答案目录放清单或报告。

**notes.md = 写上黑板的总结摘要**（给后续场景看，4 行、大约 300 字；程序只取前 400 字，超出部分自动截掉，
**不用自己数字数、不要为了压字数反复重写**；不要写记录 ID，不要写过程）。交出第一版答案后写一次，结束前再整体重写一次：

```
攻击：<一句话：哪台主机、入口、关键手法/IOC 类型、涉及哪些日志源>
有效：<哪个聚合键/规则抓到了攻击；存进 shared/tools/ 的规则名>
诱饵：<看起来像攻击、实际是背景噪音的东西（被你推翻的怀疑写这里）>
教训：<查漏时发现第一版漏了什么维度/什么记录>
```
详细过程如需记录，写在 `work/` 里，不会上黑板。
有效的规则复制一份到 `shared/tools/`（文件名写清用途，如 `rule_proc_tree_tail.py`）。

## 四、评分（决定你的取舍）

满分 100 = 30×F1_TA + 20×F1_ID + 50×StepScore：
- **F1_ID（20 分）**：`physical_id_set` 与标准攻击记录集合的 F1。
- **StepScore（50 分）**：攻击链被拆成若干步骤，包含某步骤任一条正确记录即覆盖该步骤；
  StepScore = 步骤覆盖率与**记录精确率**的调和平均。
- **F1_TA（30 分）**：每个战术只看前 3 个候选，任一命中即算命中；提交了标准答案里没有的战术算误报。

各类错误的实际代价（用评分器在训练场景上实测的场景得分，满分 100）：

| 情况 | 得分 |
|---|---|
| 完全正确 | 100 |
| 每个步骤只交 1 条（漏掉全部多源重复记录） | 约 90 |
| 漏掉 1 个步骤 | 约 94～97 |
| 多交 10 条 / 30 条误报 | 约 87 / 约 72 |
| 多报 1 个错误战术 | 约 94（标准答案只有 2 个战术时），和漏掉一整个步骤差不多 |
| 漏报 1 个正确战术 | 约 90～97 |
| **追错整条链（交的全是诱饵）** | **0** |
| 真链和诱饵链一起交 | 约 77 |

推论：
1. **链选错是唯一的灾难**，其余错误每处只扣几分。所以先把攻击链选对，再追求完整。
2. **精确率很重要**：每多交一条正常记录，同时拉低 20 分和 50 分两项（约 1 分/条）。
3. **同一攻击动作常被多个日志源重复记录**（eCAR PROCESS/CREATE、Sysmon 1、Security 4688；
   eCAR TERMINATE、Sysmon 5、Security 4689；eCAR FILE/CREATE 与 Sysmon 11；eCAR FLOW、Sysmon 3、Zeek conn/ssl/x509；
   登录：eCAR USER_SESSION、4624、syslog session opened），标准答案通常把这些重复记录都算作攻击记录——
   找到一个动作后，把它在各个源里的对应记录一起交上。
4. **战术按单条记录本身的行为来标，不按攻击链推断**：进程执行→TA0002，伪装/侧加载/删痕→TA0005，
   外联 C2→TA0011……只有记录本身直接体现（如创建计划任务/服务/Run 键→TA0003，读 lsass→TA0006）才报，宁缺毋滥。
   落地脚本、侧加载 DLL、把文件复制进系统目录，这些记录本身是执行/防御规避，不要据此报 TA0003。
   每个战术把最有代表性的 **3 条不同的**证据排前 3 位（重复 ID 占名额），并放进 `physical_id_set`。

## 五、红线

1. 原始日志不进上下文：禁止 `cat`/宽 grep 日志文件；找东西用 `hunt.py`。自己写的统计脚本也只打印汇总，
   命令末尾一律加 `| head -40`。
2. **单条命令最长约 2 分钟**，超时会被强制终止。追溯进程树时限定主机，并给循环设上限。
3. 只读 `scenes/`；中间文件放 `work/`，可复用规则放 `shared/tools/`，答案只放 `answers/`。
4. 不要联网，不要安装软件包；只能用 Python 标准库和系统自带命令。

## 六、工具

- `python3 hunt.py novel {SCENE}`：攻击线索（新落地被执行/加载的文件、罕见程序、直连外部 IP、自签名证书）
- `python3 hunt.py schema {SCENE} [--source 来源] [--event 事件] [--offset 0] [--limit 10] [--bare]`：来源清单和分页字段详情
- `python3 hunt.py run {SCENE} work/rules/r1.py [--files 子串] [--show 3] [--rare 8]`：跑规则，命中存 `work/hits/r1.jsonl`
- `python3 hunt.py labels {SCENE} r1 [--label 子串] [--grep label正则] [--offset 0] [--limit 20]`：定位摘要未显示的聚合键
- `python3 hunt.py peek {SCENE} r1 [--label L] [--grep 原文正则] [--offset 0] [--n 10]`：带 ID 抽读命中集；label 为完整值
- `python3 hunt.py ids {SCENE} r1 [--label L] [--grep 正则] [--out work/x.ids]`：导出 ID（只打印数量）
- `python3 hunt.py seed {SCENE} answers/{SCENE}.json`：把你自己的答案变成命中集，方便复查
- `python3 complete.py {SCENE} answers/{SCENE}.json [--name completion] [--max-candidates 200]`：已选实例的保守查漏候选，不改答案
- `python3 answer.py {SCENE} work/answer.manifest.json [--dry-run]`：按 PI 的选择构建答案，校验增删并原子发布
- `python3 logkit.py record {SCENE} <ID>...`：精简查看几条记录（`--raw` 看原文，慎用）
- 脚本中：`import logkit`；`logkit.iter_records(场景, filepath)` 产出 `(ID, N, 原文)`；
  `logkit.fields(filepath, 原文)` 得到规范字段；`logkit.brief(原文)` 一行精简视图
- `python3 check.py {SCENE}`
