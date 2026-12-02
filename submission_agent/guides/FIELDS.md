# 原始日志字段速查（用于 grep 取证）

> 字段随日志类型/事件变化，不是每条都全。文本日志按原始格式解析。

## eCAR（`<host>/ecar.json`，JSONL，一行一条）
- 字段：`timestamp_ms`（毫秒时间戳）、`hostname`、`object`（PROCESS/FILE/MODULE/FLOW/USER_SESSION…）、
  `action`（CREATE/TERMINATE/LOAD/CONNECT/LOGIN…）、`pid`、`ppid`、`principal`（账号）、
  `properties.command_line`、`properties.image_path`、`properties.parent_image_path`、
  `properties.file_path`、`properties.dst_ip`、`properties.dst_port`、`properties.src_ip`。
- grep 例：`grep -F '"action":"CREATE"' data/<host>/ecar.json | grep -iE 'downloads|\\.cmd|appdata' | head`
- 进程链：用 `pid`/`ppid` 串父子；用 `image_path`/`parent_image_path` 看谁启动谁。

## Windows Security / Sysmon（`<host>/windows_event_security.xml`、`windows_event_sysmon.xml`，XML，多行，一个 `<Event>` 一条）
- `System/EventID`（事件类型）、`TimeCreated/@SystemTime`（时间）、`Computer`（主机）；
- `EventData/Data[@Name]`：业务字段，常见 Name：`Image`、`CommandLine`、`ParentImage`、
  `TargetFilename`、`ProcessId`、`NewProcessId`、`NewProcessName`、`SubjectUserName`、
  `TargetUserName`、`LogonType`、`DestinationIp`、`DestinationPort`、`QueryName`。
- Security 关键 EventID：4624 登录、4688 进程创建（镜像在 `NewProcessName`、pid 在 `NewProcessId`）、
  4689 进程退出、4672 特权登录、7045 服务安装。
- Sysmon 关键 EventID：1 进程创建、3 网络连接、7 镜像加载、11 文件创建、22 DNS。
- grep 例：`grep -iE 'CommandLine|NewProcessName' data/<host>/windows_event_security.xml | grep -iE 'copy /y|adfs|\\.vbs' | head`

## Zeek（`<sensor>/conn.json dns.json http.json ssl.json x509.json files.json …`，JSONL）
- `ts`（秒）、`uid`（连接标识）、`id.orig_h/id.orig_p`（源）、`id.resp_h/id.resp_p`（目的）；
- `query`（DNS 名）、`host`+`uri`（HTTP）、`server_name`（TLS SNI）；
- x509：`certificate.subject`（`CN=<IP>` 常是自签名 C2）、`certificate.issuer`；
- files：`fuid`、`conn_uids`（关联到 conn 的 uid）。
- grep 例：`grep -F '"id.resp_p":443' data/<sensor>/conn.json | head`；`grep -i 'CN=' data/<sensor>/x509.json | head`

## Linux Syslog（`<host>/syslog.log`，单行文本）
- 形如 `<pri>1 <时间> <主机> <程序名> <pid> - - <消息>`；
- 关注 `pam_unix(... session opened/closed`、`New session ... of user`、`sudo`、`useradd` 等。

## Web 访问日志（`<host>/web_access.log`，单行文本）
- 客户端 IP、时间、请求行（方法+路径）、状态码、字节数、Referer、User-Agent。

## Bash 命令历史（`<host>/bash_history/<user>.bash_history`）
- 一条记录 = `#<Unix 时间戳>` 标记行 + 其后若干命令行；时间戳以秒计。
