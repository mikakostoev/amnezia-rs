[English](README.md) · [Русский](README.ru.md) · [Español](README.es.md) · **中文**

# AmneziaRust

一个非官方的极简 macOS 菜单栏 VPN 客户端，用于 **Amnezia Premium `.conf`**
配置文件，使用 **AmneziaWG 3.1** 协议，以 Rust 编写。

不需要 Network Extension，不需要付费的 Apple Developer Program，不使用代理，
也不需要逐个应用设置：导入 `.conf`，点击 **Connect**，整台 Mac 的流量就会
通过 root helper 和 macOS `utun` 进入 VPN。

本项目与 AmneziaVPN 无关联，也未获其认可。

## 功能

- 导入从 [cp.amnezia.org](https://cp.amnezia.org/) 下载的官方 Amnezia
  Premium `.conf` 文件。
- 通过内置的 [AmneziaWG-RS](https://github.com/RunaRoo/AmneziaWG-RS) 引擎支持
  AmneziaWG 3.1 混淆参数（`Jc`、`Jmin`、`Jmax`、`S1`–`S4`、`H1`–`H4`、
  `I1`–`I5`、`HeaderProtectionKey`、`ContentPaddingAddition`、
  `RandomTrailers`、`DisableCookies`）。
- 严格的配置校验：未知键、不支持的值和格式错误的参数都会报错（绝不静默忽略）。
- 多个配置文件可在菜单中切换；配置文件保存在 macOS Keychain 中。
- 在菜单栏中 Connect / Disconnect，显示状态、握手状态和 RX/TX 流量统计。
- 分流（Split tunneling）：按配置走全隧道，或只走自己的 IPv4/IPv6 地址列表
  `.txt`（每行一个 IP 或 `IP/prefix`）。
- 支持 IPv4 和 IPv6：服务器地址、接口地址、路由和 DNS。
- macOS 睡眠/唤醒后自动恢复（最多重试 3 次）。
- 只有菜单栏图标：没有 Dock 图标，也没有窗口。

## 环境要求

- macOS 12+（已在 macOS 26.7.3、Apple Silicon arm64 上测试）。
- Xcode Command Line Tools（`xcode-select --install`）。
- 安装时需要联网；如果没有 Rust 会自动安装。
- 你自己的 Amnezia Premium `.conf` 文件。

不需要 Xcode 工程、Apple Developer Program、Network Extension entitlement，
也不需要公证。

## 一行命令安装

打开 Terminal 并运行：

```bash
curl -fsSL https://raw.githubusercontent.com/mikakostoev/amnezia-rs/23b6d44a926c5200bd360c9c6d95bcd6e67098f2/scripts/install.sh | bash
```

该脚本会：

1. 将源码下载到 `~/Applications/AmneziaRust`（可通过 `AMNEZIARS_INSTALL_DIR`
   修改；如果 GitHub 仓库路径不同，设置 `AMNEZIARS_REPO=user/repo`）。
2. 如果找不到 `cargo`，通过 rustup 安装 Rust。
3. 编译 `AmneziaRust.app` 和 root helper 二进制。
4. 请求一次 Mac 密码，用于安装 helper 的 LaunchDaemon
   （`dev.amneziars.helper`）。
5. 在菜单栏中打开应用。

如果 Mac 上没有 Apple Development 签名身份，构建会自动使用 ad-hoc 签名。
应用仍可使用，但更新后 macOS 可能再次询问 Keychain 访问权限（见
[docs/KEYCHAIN.md](docs/KEYCHAIN.md)）。

### 一行命令卸载

```bash
curl -fsSL https://raw.githubusercontent.com/mikakostoev/amnezia-rs/23b6d44a926c5200bd360c9c6d95bcd6e67098f2/scripts/install.sh | bash -s -- --uninstall
```

该命令会停止并移除 helper LaunchDaemon 及其固定文件，并删除
`~/Applications/AmneziaRust`。已导入的配置文件和偏好设置仍保留在 Keychain /
Application Support 中，可另行删除。

### 安装选项

```bash
curl -fsSL .../scripts/install.sh | bash -s -- --no-helper   # 跳过 root helper 安装
curl -fsSL .../scripts/install.sh | bash -s -- --dir ~/somewhere
```

或者从克隆的仓库运行：

```bash
git clone https://github.com/mikakostoev/amnezia-rs.git
cd amnezia-rs
./scripts/install.sh
```

## 使用方法

1. 点击菜单栏中的 `○ AWG` 图标。
2. **Import .conf...** → 选择你的 Amnezia Premium `.conf` 文件。
3. **Connect**。如果 helper 尚未安装，macOS 会请求一次密码并自动安装。
4. `◐ AWG` 表示正在连接，`● AWG` 表示已连接。菜单中会显示配置文件名、
   流量、握手时间和分流模式。
5. **Disconnect** 会恢复路由和 DNS；**Quit** 会断开连接并退出。

配置文件保存在 Keychain 服务 `dev.amneziars.menubar.profiles.v2` 中；
非敏感的偏好设置保存在
`~/Library/Application Support/AmneziaRust/prefs.json`。

### 验证隧道

```bash
curl --noproxy '*' https://ifconfig.me   # 应显示 VPN 服务器 IP
ping -c 3 1.1.1.1
scutil --dns | head -n 20
```

Disconnect 之后，`ifconfig.me` 会重新显示你平时的 IP。

在没有代理环境变量的情况下也测试一下：

```bash
curl --noproxy '*' https://ifconfig.me
curl https://ifconfig.me
```

## CLI（主要界面）

全部功能都可通过应用包内的 `amnezia` 二进制在终端中完成
（`AmneziaRust.app/Contents/MacOS/amnezia`）。菜单栏只是同一代码的薄前端
（CLI-first 架构）。完整参考（英文）：[docs/CLI.md](docs/CLI.md)。

```bash
amnezia profile add --file ~/vpn.conf
amnezia connect
amnezia --json status | jq '{state, iface}'
amnezia --json check ~/vpn.conf
amnezia doctor
```

自动化约定：`--json` 输出恰好一个 JSON 对象；退出码：`0` 成功 ·
`1` 失败 · `2` 用法错误 · `3` helper 不可用 · `4` 输入无效。
错误信息绝不包含秘密材料。

## 工作原理

```text
┌────────────────────────────┐
│  AmneziaRust.app (Rust)    │  菜单、配置文件、Keychain
│  无窗口、无 Dock 图标      │  不内嵌引擎、不使用代理
└─────────────┬──────────────┘
              │ Unix socket /var/run/amneziars-helper.sock
              │ 换行分隔 JSON，固定操作：ping/status/connect/disconnect/stats
              ▼
┌────────────────────────────┐
│  amneziars-helper (root)   │  LaunchDaemon，以 root 运行
│  Rust + utun + 引擎        │  通过 PF_SYSTEM 创建 UTUN、路由、DNS
└─────────────┬──────────────┘
              │ AmneziaWG 3.1 (UDP)
              ▼
        Amnezia Premium 服务器
```

- 应用只是 helper 的客户端；所有 VPN 工作都在 helper 中完成。
- `utun` 需要 root，所以 helper 使用传统 `launchd` LaunchDaemon
  （`/Library/LaunchDaemons/dev.amneziars.helper.plist`）。在 macOS 12+ 上
  无需 Developer ID 即可工作。
- 没有 `sudo NOPASSWD`，没有 shell 插值，UI 不能发送任意命令或路径；IPC 只有
  固定命令集，校验客户端 UID，socket 权限为 `0600`。
- 配置和密钥只在连接时通过已认证的 socket 传输，只保存在 helper 内存中，
  释放时清零，从不写入磁盘，也不记录到日志。`PrivateKey`、`PresharedKey`
  和 `HeaderProtectionKey` 绝不能出现在日志、issue 或提交中。
- 崩溃恢复日志（`/var/run/amneziars-helper/state.json`，不含密钥）会在
  helper 启动时清理残留路由/DNS；launchd 的 `KeepAlive` 会重启崩溃的 helper。
- `AllowedIPs` 的 `/0` 会拆成两条 `/1` 路由，因此不会覆盖系统默认路由；
  VPN 服务器地址会被固定到原始网关/接口，避免流量环路。

## 安全说明

- 绝不要把 `.conf` 内容粘贴到聊天、日志、issue 或提交中。
- helper 日志 `/var/log/amneziars-helper.log` 仅 root 可读（`0640`），只记录
  状态和错误类型，不包含密钥或配置文本。
- helper 安装到 `/usr/local/libexec/amneziars-helper`（root:wheel `0755`）；
  socket 属于你的用户，权限 `0600`。
- 完整安全模型与剩余风险：[docs/UTUN_PROTO.md](docs/UTUN_PROTO.md)。

## 故障排查

- **提示 `Helper not installed`**：点击 **Install Helper (admin)...** 或
  **Connect**；输入一次 Mac 密码。
- **Helper 已安装但无响应**：查看 `/var/log/amneziars-helper.log`（需要 root）
  以及 `launchctl print system/dev.amneziars.helper`。
- **更新后出现一次 Keychain 请求**：仅在使用 ad-hoc 签名或签名身份变化时发生，
  见 [docs/KEYCHAIN.md](docs/KEYCHAIN.md)。迁移到 `.v2` 后需重新导入
  `.conf` 一次。
- **VPN 已连接但 IP 没变**：先退出官方 AmneziaVPN，它可能安装冲突的 `utun`
  路由。也请检查网络服务是否启用了系统 SOCKS 代理。
- **睡眠/唤醒后**：helper 会自动重连（最多重试 3 次）。如果网络尚未就绪，
  请 **Disconnect** 再 **Connect**。
- **唤醒状态下切换 Wi-Fi/Ethernet** 目前不会自动恢复；流量中断时请
  Disconnect/Connect。
- **强制崩溃后的网络重置**：helper 启动时会根据日志清理残留路由/DNS。
  如果网络仍然异常，请重启 Mac，不要手动修改路由。

## 如实说明的限制

- 仅通过 GitHub 本地构建分发；暂无公证版本或 DMG。
- 有意放弃 Network Extension（需要付费 Apple Developer Program），改用
  `utun` + root helper。
- 同时只支持一个隧道；没有 Gateway API、订阅管理或自动更新。
- 分流仅基于地址/域名（不支持按应用路由）；custom 模式仅所列地址走隧道，exclude 模式全隧道但所列地址除外。
- 纯 IPv6 网络依赖该网络的 IPv6 路由/DNS 和可达的 IPv6 服务器；尚未在纯
  IPv6 网络上实测。
- 路由/DNS 通过固定参数的 `/sbin/route` 和 `/usr/sbin/networksetup`（无
  shell）；原生 `PF_ROUTE`/`SCDynamicStore` API 属于后续工作。
- 引擎缺口 P3/P4/P5（`KeepaliveTimeout`、按次重新采样范围、仅 AWG 准入检查）
  仍未完成；`KeepaliveTimeout` 会显示为警告。
- 尚未实现 IPC 客户端的代码签名固定（code-signature pinning）。
- 不能同时连接官方 AmneziaVPN。

## 仓库结构

```text
app/                  Rust 菜单栏应用（objc2 + AppKit）与 make-app.sh
utun-proto/           helper 库/二进制（utun-helper、utun-ctl）及测试
vendor/amneziawg-rs/  内置 AmneziaWG-RS 引擎（Apache-2.0，已打补丁）
helper/launchd/       LaunchDaemon plist 模板
scripts/              install.sh、install-helper.sh、check_no_secrets.sh 等
spike/                早期引擎 loopback 测试（开发用）
docs/                 架构、协议、引擎补丁、审计报告
```

各 crate 分别构建（没有顶层 workspace）：

```bash
cargo test --manifest-path utun-proto/Cargo.toml
cargo test --manifest-path vendor/amneziawg-rs/Cargo.toml --lib --no-default-features --features amnezia
cargo test --manifest-path app/Cargo.toml
./app/make-app.sh
bash scripts/check_no_secrets.sh
```

## 文档

- [docs/MENUBAR.md](docs/MENUBAR.md) — 应用使用与行为
- [docs/UTUN_PROTO.md](docs/UTUN_PROTO.md) — helper 协议与安全模型
- [docs/ARCHITECTURE_UTUN_REPORT.md](docs/ARCHITECTURE_UTUN_REPORT.md) — 架构与验证
- [docs/ENGINE_PATCHES.md](docs/ENGINE_PATCHES.md) — 内置引擎修改说明
- [docs/KEYCHAIN.md](docs/KEYCHAIN.md) — Keychain 存储与签名
- [docs/PUBLICATION_AUDIT.md](docs/PUBLICATION_AUDIT.md) — 发布前审计

## 许可证

Apache License 2.0 — 见 [LICENSE](LICENSE)。第三方和内置组件说明见
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)。
