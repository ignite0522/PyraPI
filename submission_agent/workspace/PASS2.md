# 复核轮：另一位分析员的答案已经在这里

`draft.json` 是上一轮分析员对场景 `{SCENE}` 的答案（没有标准答案，可能漏、可能有误报、战术可能错标）。
你不是从零开始，你的任务是**找出它的错，然后自己核实、自己改**。不要因为它在文件里就相信它。

## 一、先看全貌

`answers/{SCENE}.json` 里已经放好 draft 的副本：**在它基础上改，每次写入都必须是完整答案**（进程随时可能因超时被终止，最后一次写入就是最终答案）。上一轮写过的规则在 `work/prev_rules/`，可以直接拿来跑。

```
python3 hunt.py seed {SCENE} draft.json --name draft     # 摘要：标签分布、长尾、时间跨度
python3 check.py {SCENE}                                  # 答案格式
```

## 二、找漏（最值钱的部分）

答案漏掉的攻击步骤比误报更常见，而且往往整类漏。逐项检查：

1. **同一动作的其他日志源记录**：eCAR PROCESS/CREATE、Sysmon 1、Security 4688；TERMINATE / Sysmon 5 / 4689；
   FILE/CREATE 与 Sysmon 11；eCAR FLOW、Sysmon 3、Zeek conn/ssl/x509。draft 里有这个动作的一条，就要把各源的都找齐。
2. **登录会话**：攻击所用账号在该主机上的那次登录——eCAR USER_SESSION/LOGIN、Security 4624、syslog
   `session opened` / `New session`，以及会话外壳进程；按 logon_id / session_id 聚合找。
3. **没覆盖的维度**：跑 `hunt.py novel {SCENE}`，把线索和 draft 对照；再按覆盖清单（进程树、登录、外联、
   Web、落地持久化、凭据发现、横向外泄）逐项确认有没有整类没查过。

## 三、找误报和错标

删记录要有证据：只删你核实过是背景的记录；拿不准的保留。补记录同理，核实后再加。

- draft 里的每条记录，抽一批在原日志里看上下文：它的父进程、用户名、时间是否和攻击链吻合？
  跨很多天反复出现的命令、多台主机都有的软件安装/更新、拿着系统自带工具做日常运维的账号，多半是背景。
- 战术按单条记录本身的行为标，不按攻击链推断；没有直接证据的战术不要报。

## 四、交答案

覆盖写 `answers/{SCENE}.json`，`python3 check.py {SCENE}` 通过。最后把 `notes.md` 整体重写成 4 行
（攻击 / 有效 / 诱饵 / 教训）。本轮最多 {MINUTES} 分钟、约 {CAP} 元。
