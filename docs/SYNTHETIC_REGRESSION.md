# 半合成通用回归集

> 此页描述旧版 v1。当前重做版本不复用 A 日志正文，见 [独立合成回归集 v2](SYNTHETIC_REGRESSION_V2.md)。不要使用本页 v1 命令重新生成 v2。

本工具为 APT 日志分析赛道构造可复现的离线回归数据。当前默认生成 12 个场景，每场约 200,000 条背景记录，加上独立编写的攻击链和正常维护对照。原始 `train` 始终只读，不修改 Agent 的提示词或执行代码，也不调用模型 API。

## 已生成数据

默认交付根目录为 `E:\Work\datacon\APT_AGENT\synthetic_train_v1`：

- `scenes/S01` 至 `scenes/S12`：每场含 `data/`、`Label_Index.json`、`Label.json`，供离线评分与已有基线脚本使用。
- `blind/S01` 至 `blind/S12`：仅含日志和无标签索引，供 Agent 读取或只读挂载。不能将交付根目录、`metadata/` 或配方文件暴露给 Agent。
- `metadata/`：逐事件设计依据、步骤、正常对照解释、物理证据 ID，仅供人工审计。
- `manifest.json`：场景规模、背景来源、源标签/索引及生成器/配方 SHA256、随机种子、时间缩放比例和建议划分。
- `validation.json`：独立解析和官方评分器格式自检结果。

`blind` 与 `scenes` 在文件系统支持时使用硬链接。两份目录都应视为只读；编辑其中一份的日志会同时影响另一份。

S01–S08 建议作为开发回归，S09–S12 保留到通用修复冻结后再评估。S11 是纯正常场景，其成绩应单独汇报，不能用空预测的满分抬高攻击场景均分。

场景覆盖延迟任务、DLL 侧载和 PID 复用、凭据访问与远程服务、目录复制、两条并行攻击链、Linux Web 子进程、SSH 密钥、cron、sudo/systemd、DNS 分块外传和跨平台数据库导出。正常对照与攻击共用同一个渲染器，包含罕见高权限维护和可疑外观的正常动作。

## 重新生成

在 PyraPI 根目录执行，输出路径必须不存在：

```powershell
python scripts/generate_synthetic.py `
  --data-root E:\Work\datacon\APT_AGENT\train `
  --output-root E:\Work\datacon\APT_AGENT\synthetic_train_v2 `
  --seed 20261205
```

默认 `--background-limit 200000`。截取的是跨日志源同时期的连续时间前缀，不是独立随机抽样；时间戳边界并列时可能略超限。`--full-background` 保留源场景全部未标记记录。`--only S01 S02` 可以只生成指定场景。相同输入、种子、生成器和配方产生相同日志、索引及标签。

调试可以追加 `--background-limit 3000`。若观测窗口不足，生成器等比例缩短配方时间，实际比例写在 `background.recipe_time_scale`；较小调试集不能用于测试原始小时级绝对延迟。正式默认规模下应以各场 `recipe_time_scale` 为准。

所有命令行只写入日志文本，生成器不会执行配方中的命令。它使用 Python 标准库，不需要网络。

## 验证

```powershell
python scripts/validate_synthetic.py `
  --root E:\Work\datacon\APT_AGENT\synthetic_train_v1 `
  --scorer E:\Work\datacon\APT_AGENT\参赛者初始Docker\scoring\score_predictions_v2.py `
  --output E:\Work\datacon\APT_AGENT\synthetic_train_v1\validation.json

python -m pytest -q tests/test_synthetic_generation.py tests/test_synthetic_validation.py
```

验证器独立解析 JSONL、Windows XML、Bash 历史、syslog 和 Web 日志，检查索引一一对应、标签成员和步骤覆盖、攻击/正常对照隔离、进程 GUID/PID/父子/用户/会话、跨源时间、Zeek 连接和证书/文件引用，以及盲测目录逐文件 SHA256 一致性。官方评分器检查标准答案投影为满分、空预测、误报和漏步骤的扣分关系。评分自检的 100 分仅证明格式和标签可正确计分，不能当作 Agent 实测成绩。

完整 Agent 回归需要另行执行现有基线流程。`scenes/` 可作为 `run_baseline.py` 与 `evaluate_run.py` 的 `--data-root`；执行隔离时仅允许 Agent 访问对应的 `blind/` 日志和索引。

## 数据质量边界

生成器先移除源 `Label.json` 中物理集合、战术证据和步骤证据的并集，再复用其余记录作为正常背景，统一映射主机、域名、IPv4 和时间。背景的正常性沿用 A 榜标签，并未对剩余近百万条记录重新人工认定。外部 IPv4 使用文档地址，普通软件版本与浏览器 UA 保持原样。

新攻击标签在运行 Agent 前由配方确定，不根据模型结果反向修订。攻击使用模拟遥测，既没有真实执行，也不是独立的真实采集。开发与留出场景共享变换后的 A 榜背景；它们能帮助发现解析、跨源关联、误报和覆盖缺陷，但不能提供独立分布上的泛化估计，也不能保证接近未知 B 榜。不能根据场景名、固定地址、命令名或配方分支给 Agent 写专属补丁。

本次完整仓库测试曾受到 Windows 符号链接权限（`WinError 1314`）和已有测试的 GBK/UTF-8 解码问题影响；这些不在离线数据工具的修改范围内。交付以新增测试和数据全量独立验证的实际结果为准。
