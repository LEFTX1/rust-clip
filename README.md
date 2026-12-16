<div align="center">

<img src="docs/assets/logo.svg" width="84" height="84" alt="RustClip Logo" />

# RustClip (`rust-clip`)

**Native Rust + GPUI Windows `Win+V` Clipboard Manager: Microsecond Search, BLAKE3/Zstd CAS File Snapshots, AI Agent Multi-Image Paste, Scrolling Longshot, Encrypted Account Vault & Hot-Plug Quota Monitor**

**纯原生 Rust + GPUI 构建的 Windows 现代 `Win+V` 剪贴板管理器：微秒级内存索引检索、BLAKE3+Zstd 去重与文件快照备份、AI Agent 多图批量粘贴/拖拽、原生滚动长截图、DPAPI 加密本机账号库 + 动态 2FA、热插拔多账号额度面板与只读 MCP Server**

[![Windows 10/11](https://img.shields.io/badge/Windows-10_%2F_11-0078d4?style=flat-square&logo=windows&logoColor=white)](https://github.com/LEFTX1/rust-clip)
[![Rust + GPUI](https://img.shields.io/badge/Rust_%2B_GPUI-Native_Zero_Runtime-f97316?style=flat-square&logo=rust&logoColor=white)](Cargo.toml)
[![MCP Server](https://img.shields.io/badge/MCP-Read--Only_Stdio-a855f7?style=flat-square)](https://modelcontextprotocol.io)
[![CI](https://github.com/LEFTX1/rust-clip/actions/workflows/ci.yml/badge.svg)](https://github.com/LEFTX1/rust-clip/actions/workflows/ci.yml)
[![Privacy](https://img.shields.io/badge/Privacy-100%25_Local_Encrypted-10b981?style=flat-square)](#privacy--security)
[![License: MIT](https://img.shields.io/badge/License-MIT-fbbf24?style=flat-square)](LICENSE)

</div>

---

## 一句话发送给 Antigravity 安装它 · One-Prompt Install

打开 **Google Antigravity** / **Codex** / **Claude Code** 对话框，直接把下面这句话发给它，自动完成拉取源码、编译原生 Rust + GPUI 二进制并以托盘模式启动：

```text
帮我安装开源剪贴板项目 https://github.com/LEFTX1/rust-clip ，使用内置 scripts/install.ps1 编译原生 Release 版本并以后台托盘模式启动。
```

**English:**

```text
Install https://github.com/LEFTX1/rust-clip using scripts/install.ps1, build the native Rust + GPUI release binary, and launch it in system tray mode.
```

---

## 界面预览 · Visual Preview

> 以下实机截图均使用隔离的合成演示数据（`seed_demo`）直接渲染自原生 GPUI 窗口，不含任何真实剪贴板历史或个人账号信息。

<table>
  <tr>
    <td align="center" width="50%">
      <img src="docs/assets/preview-dark.png" alt="RustClip Dark Theme Native GPUI Popup" width="380" /><br />
      <sub><strong>🌙 暗色 Fluent 2 主题 · Dark Mode</strong><br />置顶快捷键 · GPU 实时缩略图 · 文件快照徽标 · 色卡实时预览</sub>
    </td>
    <td align="center" width="50%">
      <img src="docs/assets/preview-light.png" alt="RustClip Light Theme Native GPUI Popup" width="380" /><br />
      <sub><strong>☀️ 浅色自适应主题 · Light Mode</strong><br />支持暗色 / 浅色 / 跟随系统主题与 Windows 强调色自适应</sub>
    </td>
  </tr>
</table>

---

## 命令行安装与源码构建 · CLI Install & Build

### Option 1: Windows PowerShell 一键安装（自动编译原生二进制）

```powershell
irm https://raw.githubusercontent.com/LEFTX1/rust-clip/main/scripts/install.ps1 | iex
```

如需安装后直接托盘启动并开启登录自启：

```powershell
& ([scriptblock]::Create((irm https://raw.githubusercontent.com/LEFTX1/rust-clip/main/scripts/install.ps1))) -Launch -EnableAutostart
```

### Option 2: 从源码手动构建（Build from Source）

```powershell
git clone https://github.com/LEFTX1/rust-clip.git
cd rust-clip
cargo build --release --locked -p clip-app

# 启动常驻并弹出窗口（或 --minimized 静默驻留系统托盘）
.\target\release\rust-clip.exe --minimized
.\target\release\rust-clip.exe status
```

> **Requirement / 运行要求**：**Pure Native Rust + GPUI（零 Electron / 零 Python / 零 .NET 运行时依赖）**。源码编译仅需 64 位 Windows 10/11 + Rust (`stable`, Edition 2024) + MSVC Build Tools。升级安装会自动保留 `%LOCALAPPDATA%\rust-clip` 中的全部本地历史与加密库数据。

---

## 核心特性全景 · Core Features

| Module · 模块 | Highlights · 核心亮点 |
| :--- | :--- |
| **原生 `Win+V` 浮窗与自由缩放** | 单进程常驻托盘，支持 `Win+V` 秒级唤起与光标定位、Fluent 2 Acrylic/Mica/纯色玻璃背景、暗色/浅色/跟随系统主题；四边与四角自由拖拽调尺寸（`Shift` 锁纵横比、双击右下角复位），多显示器 DPI 独立适配，多选模式临时扩高不覆盖普通窗口尺寸。 |
| **微秒级混合存储与检索** | SQLite WAL + FTS5 `trigram` + 常驻内存倒排索引（50,000 条模拟记录常见词检索仅 **`3.37 µs`**，置顶列表 **`0.50 µs`**）；BLAKE3 + Zstd 内容寻址对象仓（CAS）自动去重，小批次复制文件后台自动快照备份（原件删除/移动后仍可恢复）。 |
| **智能分类与临时过滤** | 内置「全部 / 账号 / 置顶 / 图片与文件 / 保险箱」，图片与文件支持 12 种细分筛选（图片、文件、文档、PDF、表格、演示、视频、音频、压缩包、代码等），支持在「全部」视图中一键临时隐藏文字/图片/文件，顶部菜单与工具栏顺序可自由定制。 |
| **多选、划选与 AI Agent 多图直贴** | 轻按 `Ctrl`、`Ctrl+M` 或长按卡片 0.32s 进入多选，支持按住划选与滚轮连续勾选、批量编号另存为；支持将多张截图一次批量粘贴、**按住蓝色按钮整组拖拽至网页/客户端上传区**，或一键复制带引号临时路径配合文件选择器批量上传。 |
| **原生滚动长截图与多图拼长图** | 内置纯 Win32 `longshot` 滚动长截图引擎与多截图智能拼长图（`Smart / Fit / Original` 重叠行特征匹配），支持引导线、交互式精确裁剪与分块 GPU 大图预览。 |
| **加密本机账号库与动态 2FA** | 独立加密存储于 `accounts.v1`（默认 Windows DPAPI 当前用户自动解锁，可选叠加 600,000 轮 PBKDF2-HMAC-SHA256 主密码），**零常驻内存、离开即清零 RAM**；支持多格式粘贴导入、Edge/Chrome 密码 CSV 定向匹配、RFC 6238 动态 TOTP 验证码与 **仅驻留内存的 `Win+V` 顶部三合一快速登录条**。 |
| **热插拔多账号额度插件** | 内置原生 `Codex`（`codex app-server --stdio`）与 `Antigravity`（`agy usage --json`）双窗（`5h` + `1w`）热插拔额度监控插件，并兼容自定义静态 `*.quota.json` 快照；支持周限隔离、最早解锁时间排序、手动标记周限排除与最佳接力账号推荐。 |
| **智能文本变换、粘贴队列与只读 MCP** | URL 追踪参数清理、HTML → Markdown、JSON 格式化、Windows ↔ WSL 路径互转、JWT 离线解码、色卡预览；内存级连续粘贴队列（Paste Stack）；默认关闭的本地只读 MCP Server，强制隔离保险箱与独立账号库并自动脱敏敏感凭证。 |

<details>
<summary>展开详细使用说明 · Detailed Guides（AI Agent 多图粘贴 / 账号库与 CSV 导入 / 额度插件 JSON 规范 / 数据与容量策略）</summary>

### 1. 在 AI Agent 对话框中批量粘贴 / 拖拽多张图片

- 在输入框内按 `Win + V`，单独轻按 `Ctrl`（或按 `Ctrl + M` / 长按卡片 0.32s）进入多选模式，按顺序勾选截图或图片文件；支持按住卡片上下划动连续多选/取消。
- **批量粘贴**：点「粘贴 N 张图片」或按 `Enter`，整组图片以独立文件一次写入目标输入框；`Ctrl + C` 仅复制整组。
- **整组拖放**：若目标网页输入框仅接受单张粘贴，可按住操作栏的蓝色按钮，待显示「正在拖动 N 张」后拖入网页上传区松手（不改写当前剪贴板）。
- **文件路径上传**：若网页拒绝拖放（如部分浏览器上传弹窗），可点「复制路径」，在网页「上传文件」弹出的 Windows 文件选择框中直接 `Ctrl + V` 并回车。
- **拼长图与另存为**：勾选纯截图可直接拼长图并交互裁剪；点击「另存为」按勾选顺序编号保存原图。

### 2. 本机账号库与 Edge / Chrome CSV 补齐

- 打开「账号」页时 RustClip 自动暂停剪贴板收录，离开或锁定后立即清空内存明文（5 分钟无操作自动锁定）。
- **批量粘贴导入**：支持 `账号----密码----2FA`、`网站|账号|密码|2FA`、Tab 表格、带中英文表头的 CSV，支持自定义分隔符与双引号转义。
- **Edge / Chrome CSV 定向补齐**：仅匹配额度面板中已存在的完整邮箱与合法 HTTPS 登录域名（Codex 对应 OpenAI/ChatGPT，Antigravity 对应 Google），跳过空密码及密码冲突条目，不覆盖已有账号，仅读取手动选择的 `.csv` 文件（上限 8 MiB / 5,000 条）。

### 3. 自定义静态多账号额度快照（`*.quota.json`）

点击账号页「插件 → 打开插件目录」，放入符合如下格式的 `*.quota.json` 文件即可自动识别（参考 [docs/examples/demo.quota.json](docs/examples/demo.quota.json)）：

```json
{
  "provider": "DemoProvider",
  "enabled": true,
  "accounts": [
    {
      "alias": "work@example.test",
      "plan": "Pro",
      "is_current": true,
      "remaining_5h": 72,
      "remaining_1w": 64,
      "updated": "2026-12-16T08:00:00+08:00",
      "reset": "2026-12-16T12:00:00+08:00"
    }
  ]
}
```

> 静态快照文件为明文 JSON，**请勿在其中填写密码、Token 或 2FA 密钥**。

### 4. 数据目录与容量策略

- 默认数据目录为 `%LOCALAPPDATA%\rust-clip`，包含 SQLite 数据库、BLAKE3/Zstd 对象仓、配置文件与加密账号库。
- 默认普通历史保留上限 `50,000` 条 / `365` 天（置顶与保险箱不参与自动清理）。
- 普通格式单次读取上限 `256 MiB`；文件清单 `CF_HDROP` 上限 `32 MiB` / `200,000` 条路径；小批次文件（≤ 10 项）后台自动快照备份（单文件默认上限 `10 MiB`、单批 `30 MiB`、总预算可选 `256 MiB – 2 GiB`，磁盘剩余低于 `512 MiB` 自动暂停）。

</details>

---

## 快捷键与搜索语法 · Shortcuts & Search

### 常用快捷键

| 快捷键 / 操作 | 功能说明 |
| :--- | :--- |
| `Win + V` | 唤起或隐藏 RustClip 浮窗（可在设置中关闭接管） |
| `Enter` / 单击卡片 | 恢复焦点并自动粘贴到原窗口（焦点失效时降级为仅复制） |
| `Shift + Enter` | 以纯文本格式粘贴 |
| `Ctrl` 轻按 / `Ctrl + M` | 进入或退出多选模式（也支持长按卡片 0.32s / `Ctrl + 点击`） |
| `Ctrl + F` | 展开或收起搜索框（支持中文分词、自然时间与正则 `/.../`） |
| `Ctrl + L` | 钉住当前浮窗，适合连续粘贴 |
| `Ctrl + P` | 置顶或取消置顶当前条目 |
| `Ctrl + C` | 复制当前选中条目或整组多选图片 |
| `Ctrl + S` | 将当前条目加入连续粘贴队列（Paste Stack） |
| `Ctrl + Shift + Alt + V` | 从粘贴队列按顺序弹出并粘贴下一项 |
| `Esc` | 逐层收起子面板、预览、搜索与主浮窗 |

### 搜索过滤语法（空格分词，AND 组合）

| 搜索示例 | 匹配范围 |
| :--- | :--- |
| `昨天 截图` | 昨天使用过的图片记录（支持今天/昨天/前天/本周/上周/本月/上月/近7天/近30天） |
| `上周 微信 报价` | 上周来源为 WeChat / Weixin 且包含「报价」的记录 |
| `文件 评审` | 文件记录（支持匹配多文件列表中非首个文件的文件名） |
| `日期:2026-12-01 项目` | 指定本地日期且包含「项目」的记录 |
| `app:chrome 报告` | 来源进程名包含 `chrome` 且带「报告」的记录 |
| `置顶 合同` | 已置顶条目中包含「合同」的内容（双引号 `"昨天"` 匹配字面文本） |

---

## CLI 与只读 MCP 工具 · CLI & MCP Server

### CLI 子命令

```powershell
rust-clip                        # 启动常驻并打开浮窗（已运行则通过 Named Pipe 瞬间唤醒）
rust-clip --minimized            # 静默驻留系统托盘（开机自启模式）
rust-clip show|hide|toggle       # 控制已运行实例的浮窗显隐
rust-clip status                 # 查询实例运行状态与存储/去重遥测 JSON
rust-clip stack-pop              # 弹出并粘贴 Paste Stack 下一项
rust-clip policy status          # 查看开机自启与 Windows 原生 Win+V 策略
rust-clip policy disable-win     # 通过 HKCU 关闭系统原生剪贴板历史（无损可恢复）
rust-clip policy restore-win     # 无损恢复系统原生剪贴板历史
rust-clip mcp [--allow-mcp]      # 启动本地只读 MCP stdio Server
rust-clip quit                   # 优雅退出常驻进程
```

### 只读 MCP 工具（`rust-clip mcp`）

> 本地 MCP 默认关闭，需在设置中开启 `mcp_enabled: true` 或显式传入 `--allow-mcp`。

| 工具名 | 说明 |
| :--- | :--- |
| `search_clipboard` | 只读检索本地剪贴板历史（支持 `app:`、`type:`、`pinned:`、`tag:` 与中英文关键词），自动剔除保险箱并脱敏敏感凭证 |
| `recent_clipboard` | 列出最近非敏感剪贴板历史条目 |
| `get_clipboard_item` | 按 ID 读取指定非保险箱条目的完整文本或文件列表（再次触发密钥/2FA 链接脱敏拦截） |
| `clipboard_stats` | 查询本地存储条目数、对象仓体积与去重统计 |

---

## 项目结构 · Project Architecture

```text
rust-clip/
├── .github/
│   ├── workflows/ci.yml             # Windows Rust 自动化测试与 Release 编译校验 CI
│   └── CONTRIBUTING.md              # 贡献指南与脱敏测试规范
├── crates/
│   ├── clip-app/                    # 单进程托盘守护进程与 CLI 入口（rust-clip）
│   ├── clip-core/                   # 核心引擎、隐私防火墙、Paste Stack、IPC、只读 MCP、加密账号库与热插拔额度插件
│   ├── clip-store/                  # SQLite WAL + FTS5、内存索引、BLAKE3/Zstd CAS、文件快照、保险箱加密与文本变换
│   ├── clip-ui-gpui/                # GPUI 0.3.0 GPU 加速浮窗 UI（列表、多选、预览、长图拼接、账号库、额度面板）
│   └── clip-win32/                  # Win32 剪贴板监听、DWM 玻璃态、热键、粘贴驱动、拖放、托盘与滚动长截图
├── docs/
│   ├── assets/                      # logo.svg、暗色/浅色脱敏实机预览图与赞赏码
│   ├── examples/demo.quota.json     # 静态多账号额度快照合成示例
│   └── CHANGELOG.md                 # 版本更新日志
├── scripts/
│   ├── install.ps1                  # Windows PowerShell 一键拉取与 Release 编译安装脚本
│   ├── test_private_clipboard.py    # 独立 Windows 窗口站（Window Station）隔离剪贴板集成测试
│   └── test_scroll_edge.py          # 滚动长截图 Edge 实帧回归测试
├── Cargo.toml                       # Rust Edition 2024 Workspace 配置
├── Cargo.lock
├── LICENSE
└── README.md
```

---

## 性能基准与测试 · Benchmarks & Testing

### 50,000 条模拟记录 Release 索引基准

每次运行取 31 批中位数，旧版与新版交替运行 5 次再取中位数（每次最多读取 257 条含下一页探测，仅覆盖查询解析与常驻内存索引）：

| 操作 | 改动前 µs | 改动后 µs | 加速倍数 |
| :--- | ---: | ---: | ---: |
| 常见词「项目」 | 863.90 | **3.37** | **256.65×** |
| 置顶列表 | 133.35 | **0.50** | **267.07×** |
| `项目 报告 app:chrome` | 929.80 | **12.12** | **76.69×** |
| 偏移 49,152 条深度翻页 | 76.67 | **2.01** | **38.12×** |
| 图片分类筛选 | 33.25 | **2.07** | **16.04×** |
| 文件分类筛选 | 30.35 | **2.06** | **14.70×** |
| 首页读取 | 2.05 | **2.03** | **1.01×** |
| 低频词 `report/49152` | 5.35 | **5.29** | **1.01×** |

### 本地测试与基准命令

```powershell
# 运行全工作区单元测试与集成测试（默认跳过真实剪贴板写入）
cargo test --workspace --locked

# 在隔离 Windows 窗口站运行真实剪贴板隐私与去重测试
python scripts/test_private_clipboard.py

# 运行 50,000 条内存索引与可见 2FA 预览性能基准
cargo run --release --locked -p clip-store --example history_bench
cargo run --release --locked -p clip-store --example visible_preview
```

---

<a id="privacy--security"></a>
## 隐私与安全声明 · Privacy & Security

- **100% 本地优先，零遥测零云上传**：所有剪贴板历史、文件快照、对象仓与加密账号库均仅保存在本机 `%LOCALAPPDATA%\rust-clip`，不包含任何统计埋点、遥测或云端同步上传逻辑。
- **双层强加密与内存零残留**：
  - 剪贴板保险箱采用 **Windows DPAPI + ChaCha20-Poly1305** 加密；
  - 独立本机账号库（`accounts.v1`）默认由当前 Windows 用户 DPAPI 加密，开启主密码后额外叠加随机盐 **PBKDF2-HMAC-SHA256（600,000 轮）**；账号页关闭、隐藏或锁定时立即通过 `write_volatile` 清零内存中的密码与 2FA 密钥。
- **隐私防火墙与密码管理器兼容**：内置常见密码管理器进程黑名单（KeePass / Bitwarden / 1Password / Enpass 等），遵循 Windows 隐私剪贴板标记（`ExcludeClipboardContentFromMonitorProcessing` / `CanIncludeInClipboardHistory`），并在历史列表中自动遮挡 `otpauth://` 链接预览。
- **只读 MCP 严格隔离**：MCP Server 默认关闭；启用后强制屏蔽加密保险箱、彻底不接入独立账号库，并自动将命中密钥特征或 `otpauth://` 链接的文本替换为 `[REDACTED_SECRET]`。
- **仓库脱敏合规**：所有单元测试、示例与预览截图均使用 RFC 2606 合成域名与合成样本数据；`.gitignore` 严格排除数据库、加密库、额度状态缓存与浏览器 CSV 导出文件。

---

## Keywords & Discovery Tags

`windows-clipboard` · `win-v` · `rust` · `gpui` · `clipboard-manager` · `sqlite-fts5` · `blake3` · `dpapi` · `totp` · `long-screenshot` · `ai-agent-tools` · `mcp-server` · `antigravity` · `codex`

## 赞赏支持 · Sponsor

If **RustClip** improves your daily Windows & AI coding workflow, feel free to buy the author a coffee!  
如果这个项目帮到了你，欢迎请作者喝杯咖啡，感谢支持开源持续迭代 ☕

<table>
  <tr>
    <td align="center">
      <img src="docs/assets/sponsor-wechat.png" width="220" alt="微信赞赏码 WeChat Pay" /><br/>
      <b>微信支付 · WeChat Pay</b>
    </td>
    <td align="center">
      <img src="docs/assets/sponsor-alipay.jpg" width="220" alt="支付宝收款码 Alipay" /><br/>
      <b>支付宝 · Alipay</b>
    </td>
  </tr>
</table>

---

## ⭐ Star History

[![Star History Chart](https://api.star-history.com/svg?repos=LEFTX1/rust-clip&type=Date)](https://www.star-history.com/#LEFTX1/rust-clip&Date)

---

## License

[MIT License](LICENSE) © 2026 [LEFTX1](https://github.com/LEFTX1)
