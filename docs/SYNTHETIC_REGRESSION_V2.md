# 黑盒泛化回归数据 v2

数据根目录：`E:\Work\datacon\APT_AGENT\synthetic_train_v2`。使用入口为 `train\A4`–`A15`，继续沿用 `data/`、`Label_Index.json`、`Label.json`。旧A4–A15移到train外备份，A1–A3不修改。

v1 的约240万条背景均来自 A1–A3。v2 从独立编写的多日业务活动生成全部背景，不读取 A 榜日志正文，也不把 v1 换 seed 当成新数据。每场约20万条背景，保留完整活动链而不截断凑数；每场都有 eCAR、Sysmon、Security、Zeek、syslog、Web、bash。

攻击覆盖延迟任务、文件内容替换/PID复用、远程服务、目录复制、Web子进程、SSH跨机、cron/systemd、缺失进程遥测的DNS片段、两条攻击链和跨平台导出；一个全正常场单独检查误报。多个攻击场跨日反复使用既有程序、账号与内网设施。正常对照也有新程序、隐藏暂存、短时完整执行链、公网下载上传、高权限和敏感进程访问。攻击账号也参与正常背景，不能只把罕见账号当成攻击。

正负与背景共用渲染代码及采集策略：统一XML精度、按顺序生成亚秒时间、内容哈希不使用重复字节占位、文件READ不冒充Sysmon创建。任务定义补命名空间、触发时间及主体；未解密TLS1.3不杜撰HTTP正文或证书可见性。部分场景缺Security命令行或有采集源时钟差。

## 隔离与评估

`scenes/`含标准标签；`blind/`只有日志和索引，给Agent只读访问。`metadata/`、manifest和报告只供离线审计，禁止暴露给Agent。scenes/blind优先硬链接，均视为只读；train下为独立复制。

S01–S08（A4–A11）供开发，S09–S12（A12–A15）供冻结后评估。两组使用不同业务模板组、组织/日期/活动实例及序列化配置，不共享A背景或完整日志文件。正常与攻击采用相同采集配置。

固定Agent版本、模型和预算，分别汇报攻击场均分、最低分、TA/ID/步骤指标和全正常场误报。不能用正常场空预测满分抬高检测结论。查看留出结果反复调到满分会消耗它的独立价值；应换机制与业务模板再评估。不要根据场景名、命令名、固定地址、路径或哈希写专属补丁。

## 重现与验收

在PyraPI根目录执行，输出目录必须不存在：

```powershell
python scripts/generate_synthetic_v2.py --output-root E:/Work/datacon/APT_AGENT/synthetic_train_v2_rebuild --background-records 200000 --seed 20261206
python scripts/validate_synthetic.py --root E:/Work/datacon/APT_AGENT/synthetic_train_v2_rebuild --scorer E:/Work/datacon/APT_AGENT/参赛者初始Docker/scoring/score_predictions_v2.py --output E:/Work/datacon/APT_AGENT/synthetic_train_v2_rebuild/validation.json
python scripts/audit_synthetic_quality.py --root E:/Work/datacon/APT_AGENT/synthetic_train_v2_rebuild
python scripts/check_synthetic_logkit.py --root E:/Work/datacon/APT_AGENT/synthetic_train_v2_rebuild
python -m unittest discover -s tests -p 'test_synthetic*.py'
```

小规模检查可用`--background-records 500`，不会压缩攻击时间轴。生成器只写离线日志，不执行日志里的命令、不调用模型API、不修改参赛Agent。

`validation.json`检查全部物理位置、标签、跨源身份和官方评分投影。`quality_audit.json`检查来源、七源覆盖、对照与已知格式捷径。`logkit_compatibility.json`检查实际PyraPI解析。验收通过后，`scripts/install_synthetic.ps1`暂存并逐文件SHA256核对，再备份替换A4–A15，并校验A1–A3全部文件未变。

## 质量边界

格式/评分投影满分不是Agent分数，质量审计也不保证找到全部偏差。所有遥测仍是人工编写机制、程序模拟，没有在真实靶场执行采集。开发/留出共享基础渲染器及schema，作者也看过当前Agent，存在设计者偏差。无法知道B分布，不能承诺B榜成绩。此集用于暴露通用缺陷，提供比重复A榜更丰富的压力条件。
