# 首次使用：在依赖它之前先检查

[English](first-use.md)

ClaudeGuard 目前只经过自动化 CI 测试，还没有在真实桌面上配合真实的 Claude 和代理客户端用过。本指南分两步，稳妥地完成第一次使用：

1. **观察**：短时间内关闭保护，ClaudeGuard 只报告它本来会怎么做。
2. **保护**：打开保护，确认它在该阻断时阻断、该放行时放行。

目标是**一轮就收集到后续开发需要的全部数据**，不需要再来第二轮。操作时间约 1 小时，分散在一天里；其余时间照常使用电脑。任何时候都可以停下，每一步都可以撤销。

整个过程中，ClaudeGuard 会把以下内容记进一条时间线：它的每次判断、触发判断的事件（网络变化、睡眠唤醒、代理核心启动等），以及 Claude 自己的连接实际走了哪条路（TUN、本地代理端口，还是其他网卡）。最后生成的报告会附上这条时间线和汇总结果，所以不需要你手动记录。

## 开始前：如何撤销

| 情况 | 操作 |
|---|---|
| 提前结束观察模式 | 托盘菜单 **End observe mode now**，或 `ClaudeGuard.exe --observe stop` |
| 紧急阻断后 Claude 被阻断 | 托盘菜单 **Release the emergency block**，或 `ClaudeGuard.exe --control release` |
| Claude 被阻断，想马上恢复 | 托盘菜单 **Turn protection off (Claude keeps running)...** |
| 完全移除 ClaudeGuard | Windows 设置 > 应用 > ClaudeGuard > 卸载。卸载程序会删除它的 WFP 过滤器，Claude 联网恢复原状。 |

ClaudeGuard 不会结束 Claude，不会修改你的代理设置，也不会改动 DNS。观察模式开启期间，Claude 和网络之间只有你的代理客户端，和没装 ClaudeGuard 时一样。

## 0. 安装

1. 从 Release 页面下载 `ClaudeGuardSetup-<版本>.exe` 和 `SHA256SUMS.txt`。
2. 在 PowerShell 中校验哈希，结果必须与 `SHA256SUMS.txt` 中对应的那一行一致：
   `(Get-FileHash .\ClaudeGuardSetup-<版本>.exe -Algorithm SHA256).Hash.ToLower()`
3. 如果没有 [.NET 10 桌面运行时](https://dotnet.microsoft.com/download/dotnet/10.0)，先安装它，再以管理员身份运行安装包。安装包尚未签名，SmartScreen 会提示警告。
4. 托盘图标出现。第一次会问你要求哪种网络形式（TUN、本地代理或两者皆可）。不确定的话，选你平时用的那种。

## 1. 观察（选 8 小时，保护关闭）

托盘菜单选 **First-use check: observe mode (protection off)...**，阅读提示后选 **8 小时（否）**，Windows 会请求管理员确认。命令行方式：`ClaudeGuard.exe --observe start 8`。

选 8 小时，是为了让操作之外的正常使用、一次睡眠或通宵也能被记录下来。想提前结束，随时可以结束。

观察期间托盘图标为**橙色**，提示文字显示 *NOT protected: observe mode*，后面是 *Would permit: ...*（会放行：……）或 *Would block: ...*（会阻断：……）。

### 1a. 逐项操作（约 40 分钟）

**每做一项之前**，先在托盘菜单 **First-use: mark the step I am doing now** 里点击对应的一项，再去操作。也可以用命令，例如 `ClaudeGuard.exe --observe mark "O4: TUN off - system proxy only"`。标记会写进时间线，报告据此列出每一步之后 3 分钟内发生了什么，你不需要抄写提示文字。

每项做完后等约 30 秒再做下一项。你平时不用的功能（比如从不开 TUN）可以跳过。

| 标记 | 操作 | 预期的“会怎么做” |
|---|---|---|
| O1 | 代理客户端开启 TUN，打开 Claude Desktop，正常问一个问题 | 会放行：TUN 网卡 |
| O2 | 在终端里使用 Claude Code（`claude`），让它做一件小事 | 同上 |
| O3 | 在代理客户端里切换节点 | 仍然会放行（可能短暂显示“正在确认”） |
| O4 | 关闭 TUN，只用系统代理，再用一下 Claude | 网络形式允许时，会放行本地代理端口；否则会阻断 |
| O5 | 客户端切到直连模式，或全局模式选 DIRECT | 会阻断：代理走 DIRECT |
| O6 | 退出代理客户端 | 会阻断：没有已验证的路径 |
| O7 | 再次启动代理客户端，恢复你常用的模式 | 几秒内恢复为会放行 |
| O8 | 电脑睡眠，1 分钟后唤醒 | 唤醒后恢复为会放行 |
| O9 | 切换网络（换 Wi-Fi，或拔插网线） | 切换后恢复为会放行 |
| O10 | 完全退出 Claude Desktop 再打开；有更新就顺便更新 | 仍然会放行；新版本会被自动保护 |
| O11 | 重启电脑（观察模式在重启后继续） | 开机、代理启动后恢复为会放行 |
| O12 | 回到你平时的设置 | 会放行 |

**看到任何不对劲的地方**（结果与预期不符、Claude 连不上、提示奇怪），马上点托盘菜单里的 **Something looked wrong just now**，然后继续即可。

### 1b. 剩余时间照常使用

做完 O12 后就不用再管它，照常使用电脑和 Claude，睡眠、通宵都可以。观察模式到时间会自动结束，然后进入第 2 节的保护阶段。

## 2. 保护（观察结束后，至少用一天）

观察模式到期后自动结束；想提前进入这一阶段，可以在托盘菜单选 **End observe mode now (protect Claude again)**。之后图标变为**绿色**（已验证路径）或**红色**（已阻断，并显示原因）。

同样，**每项操作前先点标记**：

| 标记 | 操作 | 预期 |
|---|---|---|
| P1 | 用你平时的设置使用 Claude | 正常使用，图标绿色 |
| P2 | 退出代理客户端 | 几秒内 Claude 无法联网，图标红色，显示“没有已验证的路径”；Claude 保持运行 |
| P3 | 再次启动代理客户端 | 几秒内恢复，不需要重启 Claude |
| P4 | 客户端切到 DIRECT | Claude 被阻断，图标红色，显示“代理走 DIRECT”；之后切回平时的模式 |
| P5 | 使用其他程序（浏览器、游戏） | 不受影响，只保护 Claude |

之后照常使用至少一天。被阻断或有误判时，点 **Something looked wrong just now**；急需恢复时，可以用开头撤销表里的方法。

## 3. 生成报告并发送（只需一次）

保护阶段用满一天后，在托盘菜单选 **Create a diagnostics report (to read, then share)**。Windows 会请求管理员确认：同意后报告会包含服务日志，不同意也能生成，只是不含日志。报告生成后会自动打开，先读一遍，再发给我。

命令行方式（管理员 PowerShell）：`ClaudeGuard.exe --feedback-report --out report.json`。

**报告包含：**
- 第 1、2 节全过程的时间线，以及汇总：
  - 各状态持续的时间；
  - 每个标记之后 3 分钟内发生了什么；
  - 每类事件发生后多久做出判断；
  - Claude 的连接在每种状态下实际走了哪条路；
  - 可疑情况，即放行期间 Claude 的连接出现在已验证路径之外。
- Windows 版本号、.NET 版本、Claude 程序的文件名和版本、代理客户端和核心的名称与版本、TUN 和模式信息、设置项（网段只给数量）。
- 服务日志中的警告和错误（已脱敏），以及内存、句柄、CPU 的长期汇总。

**报告不包含：**
- 完整路径、IP 地址和用户名：都已去除，路径只保留文件名。
- Claude 连接的对端地址：Claude 的连接只按本机这一端归类（哪块网卡或哪个本地端口），对端地址从不保存。
- 聊天内容、token、订阅、节点名称或节点配置：ClaudeGuard 从不读取这些，所以报告里不可能出现。

网卡在报告里显示为类型加名称，例如 “Wireless80211 'Intel(R) Wi-Fi 6 AX201'”，用来区分 TUN 网卡和物理网卡。介意的话，可以在发送前把名称改成“Wi-Fi”。

时间线最多保存约 2 MB，旧内容会被自动覆盖。时间线和日志只有管理员能读取，卸载后仍留在 `C:\ProgramData\ClaudeGuard`，不需要的话可以手动删除这个文件夹。
