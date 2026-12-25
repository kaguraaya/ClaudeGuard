# 首次使用：在依赖它之前先检查

[English](first-use.md)

ClaudeGuard 目前只经过自动化 CI 测试，还没有在真实桌面上配合真实的 Claude 和代理客户端用过。本指南分两步，稳妥地完成第一次使用：

1. **观察**：短时间内关闭保护，ClaudeGuard 只报告它本来会怎么做。
2. **保护**：打开保护，确认它在该阻断时阻断、该放行时放行。

需要的操作时间约 30 分钟。任何时候都可以停下，每一步都可以撤销。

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

## 1. 观察（约 2 小时，保护关闭）

托盘菜单选 **First-use check: observe mode (protection off)...**，阅读提示后选 2 小时（是）或 8 小时（否），Windows 会请求管理员确认。命令行方式：`ClaudeGuard.exe --observe start 2`。

观察期间托盘图标为**橙色**，提示文字显示 *NOT protected: observe mode*，后面是 *Would permit: ...*（会放行：……）或 *Would block: ...*（会阻断：……）。

照常使用 Claude 和代理客户端，然后逐项做下面的操作，记下每项的提示文字：

| # | 操作 | 预期的“会怎么做” |
|---|---|---|
| 1 | 代理客户端开启 TUN，打开 Claude Desktop | 会放行：TUN 网卡 |
| 2 | 同上，在终端里使用 Claude Code（`claude`） | 同上；**Open Status** 的受保护程序中有 Claude Code |
| 3 | 在代理客户端里切换节点 | 仍然会放行（可能短暂显示“正在确认”） |
| 4 | 在客户端关闭 TUN（只用系统代理） | 网络形式允许时，会放行本地代理端口；否则会阻断 |
| 5 | 客户端切到直连模式，或全局模式选 DIRECT | 会阻断：代理走 DIRECT |
| 6 | 退出代理客户端 | 会阻断：没有已验证的路径 |
| 7 | 再次启动代理客户端 | 几秒内恢复为会放行 |
| 8 | 电脑睡眠后唤醒 | 唤醒后恢复为会放行 |
| 9 | 切换网络（换 Wi-Fi，或拔插网线） | 切换后恢复为会放行 |

托盘的 **Open Status** 显示完整信息：哪些 Claude 程序受保护、识别到的代理客户端和核心、检查了什么和没检查什么。

某一项结果不对时，这一步就发挥作用了：先按第 3 节生成诊断报告，再做任何改动。

## 2. 保护（保护开启）

托盘菜单选 **End observe mode now (protect Claude again)**；到时间也会自动结束。之后图标变为**绿色**（已验证路径）或**红色**（已阻断，并显示原因）。

在保护开启的情况下检查几种关键情况：

| # | 操作 | 预期 |
|---|---|---|
| 1 | 代理和 TUN 开启，使用 Claude | 正常使用，图标绿色 |
| 2 | 退出代理客户端 | 几秒内 Claude 无法联网，图标红色，显示“没有已验证的路径”；Claude 保持运行 |
| 3 | 再次启动代理客户端 | 几秒内恢复，不需要重启 Claude |
| 4 | 客户端切到 DIRECT | Claude 被阻断，图标红色，显示“代理走 DIRECT” |
| 5 | 其他程序（浏览器、游戏） | 不受影响，只保护 Claude |

## 3. 生成诊断报告并发送

托盘菜单选 **Create a diagnostics report (to read, then share)**，会打开一个文件。先读一遍，再贴到反馈中。命令行方式：`ClaudeGuard.exe --feedback-report --out report.json`。

报告只包含白名单字段：
- ClaudeGuard 的状态和原因；
- 受保护 Claude 程序的文件名（不含所在文件夹）；
- 代理客户端、核心的名称和版本；
- TUN 和模式信息；
- 设置项，其中网段只给数量。

完整路径、IP 地址、用户名、控制器地址和节点名都已去除。ClaudeGuard 从不读取聊天内容、token、订阅或节点配置，所以报告里不可能出现这些内容。

有用的反馈包括：
- 第 1 节或第 2 节中哪一项与预期不符，你实际看到了什么；
- Windows 版本、代理客户端及其版本、当时是否开启了 TUN；
- 问题发生后马上生成的诊断报告。
