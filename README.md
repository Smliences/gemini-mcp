# gemini-mcp

为 **Gemini 网页版（Custom Apps）** 打造的本地 **Streamable HTTP MCP** 服务器。通过 **Tailscale Funnel + OAuth 2.1（DCR + 静态客户端 + PKCE S256）** 安全暴露到公网 HTTPS，支持文件读写、Git 操作、受控命令行执行与修改前快照回滚。

> 遵循 Google 官方 Custom Apps 的 **Streamable HTTP + OAuth 2.1** 标准协议，不包含任何浏览器自动化、账号轮换或伪装 API 行为。

## 架构概览

```mermaid
flowchart LR
  G["Gemini Web (Custom Apps)"] -->|HTTPS + Bearer Token| TF["Tailscale Funnel (:8443)"]
  TF -->|http://127.0.0.1:3847| S["gemini-mcp HTTP Server"]
  S --> O["OAuth 2.1 (DCR / Static Client / PKCE S256)"]
  S --> M["MCP Streamable HTTP (/mcp)"]
  M --> T["16 Tools: Files / Git / Shell"]
  T --> G1["PathGuard + CommandGuard + UndoStore + AuditLog"]
```

- **默认使用 HTTPS `8443` 端口**：避免覆盖本机 Tailscale `443` 端口上已有的 `tailscale serve` 服务（可通过 `GEMINI_MCP_FUNNEL_PORT` 自定义）。
- **状态与代码完全分离**：配置文件、客户端凭据、Token 哈希、Undo 快照与审计日志统一保存在 `~/.gemini-mcp/`，不污染代码仓库。

## 功能特性

### 1. 标准 OAuth 2.1 鉴权
- `GET /.well-known/oauth-protected-resource`（RFC 9728）
- `GET /.well-known/oauth-authorization-server`（RFC 8414）
- `POST /oauth/register`（RFC 7591 动态客户端注册 / DCR）
- `GET/POST /oauth/authorize`（PKCE `S256` + CSRF 防护 + 终端一次性 **Owner Code** 校验）
- `POST /oauth/token`（授权码换 Token + Refresh Token 轮换；同时兼容 `none`、`client_secret_basic`、`client_secret_post`）
- `POST /oauth/revoke`（吊销指定 Token 族）
- **双模式兼容**：Gemini Web 若留空 Client ID/Secret，自动走 **DCR**；若表单要求必填，可直接使用启动时打印的预置 **Client ID / Client Secret**。

### 2. 16 个 MCP 工具

| 类别 | 工具名 | 说明 |
| --- | --- | --- |
| **文件** | `list_files` | 列出工作区目录树（默认跳过 `.git`、`node_modules`、`dist` 等） |
| | `read_file` | 按行读取 UTF-8 文本文件（自动检测二进制、限制大小并脱敏） |
| | `search_files` | 全文/正则搜索（优先调用 `rg`，无则自动回退纯 JS） |
| | `write_file` | 原子写入文件（临时文件 + rename，自动保存撤销快照） |
| | `edit_file` | 精确字符串替换（原子写入，自动保存撤销快照） |
| | `move_file` | 工作区内移动/重命名文件（记录撤销信息） |
| | `delete_file` | 删除单个文件（删除前自动保存快照） |
| | `undo_file` | 从最近快照回滚修改/删除/移动 |
| **Git** | `git_status` | 查看分支与工作区状态 |
| | `git_diff` | 查看 staged/unstaged/指定 ref 或路径的 diff |
| | `git_log` | 查看最近提交历史 |
| | `git_branch` | 列出、创建或切换分支 |
| | `git_commit` | 暂存指定文件（或全部）并提交 |
| | `git_exec` | 宽松模式下执行常规 git 子命令（仍拦截强推等高危参数） |
| **命令行/状态** | `run_command` | 工作区内执行 shell 命令（受 `CommandGuard` 与环境变量白名单约束） |
| | `local_info` | 查看允许的工作区根目录、运行环境与最近撤销记录 |

### 3. 安全防护边界（宽松模式 + 底线拦截）
- **路径边界（`PathGuard`）**：所有操作限制在 `workspaceRoots` 内，使用 `realpathSync.native` 防止软链逃逸与路径穿越。
- **敏感路径硬屏蔽**：即使把 `workspaceRoots` 设为用户主目录 `~`，也会硬拦截 `~/.ssh`、`~/.aws`、`~/.gnupg`、`~/.kube`、`~/.docker`、`~/.config/gcloud`、`~/.config/gh`、`~/Library/Keychains`、浏览器配置目录、`~/.gemini-mcp`、`.env` / `.env.*`、`*.pem` / `*.key` 等，以及直接读写 `.git/` 目录。
- **高危命令拦截（`CommandGuard`）**：允许正常开发与 Git 命令，但拦截 `rm -rf /`、`sudo`/`su`/`doas`、`mkfs`/`fdisk`、`curl | sh`、`git push --force`、`git clean -fdx` 以及直接访问 `~/.gemini-mcp` / `secrets.json`。
- **环境隔离与审计**：子进程仅透传安全环境变量白名单（剥离 `GEMINI_API_KEY`、`OPENAI_API_KEY` 等密钥）；审计日志 `~/.gemini-mcp/audit.jsonl` 自动脱敏。

## 环境要求

- **Node.js** `>= 22.12.0`
- **pnpm**
- **Tailscale** CLI（已登录并启用 Funnel 权限）
- 可选：`ripgrep` (`rg`)，用于加速 `search_files`

## 快速开始

### 1. 克隆、构建与验证

```bash
git clone https://github.com/Smliences/gemini-mcp.git
cd gemini-mcp
pnpm install
pnpm run check
```

### 2. 初始化配置

指定允许 Gemini 访问的工作区目录（支持多个）：

```bash
pnpm run init -- ~/IdeaProjects/my-project
```

也可以直接编辑 `~/.gemini-mcp/config.json` 中的 `workspaceRoots` 数组。

### 3. （推荐）链接为全局命令

```bash
npm link
```

链接后即可在**任意目录**直接执行：

```bash
gemini-mcp session                 # 开启 Tailscale Funnel (8443) + 启动服务（退出自动关 Funnel）
gemini-mcp start                   # 仅启动本地 HTTP 服务（不开 Funnel）
gemini-mcp init [目录...]          # 重新生成 ~/.gemini-mcp/config.json
gemini-mcp revoke                  # 吊销所有已签发的 OAuth Token
```

> 若不想全局链接，也可以在仓库目录运行 `pnpm run session`（调用 `scripts/session.sh`）。

### 4. 在 Gemini 网页版中接入 Custom App

启动 `gemini-mcp session` 后，终端会打印类似信息：

```text
Public MCP   : https://<your-machine>.ts.net:8443/mcp
Owner Code   : XXXX-XXXX
Client ID    : gmc_static_...
Client Secret: gms_...
```

1. 打开 Gemini 网页版 → **Settings / Connected Apps / Custom Apps**（需满足官方地区与账号准入条件）
2. 填入 **MCP URL**：`https://<your-machine>.ts.net:8443/mcp`
3. **OAuth Client ID / Secret**：
   - 若界面为选填：留空即可，Gemini 会自动走 **DCR**
   - 若界面为必填：填入终端打印的 `Client ID` 与 `Client Secret`
   - 若还需手动填端点：
     - Authorization URL：`https://<your-machine>.ts.net:8443/oauth/authorize`
     - Token URL：`https://<your-machine>.ts.net:8443/oauth/token`
     - Scope：`mcp:tools`
4. 浏览器弹出授权页时，输入终端打印的 **Owner Code** 完成绑定

## 配置与环境变量

### `~/.gemini-mcp/config.json` 主要字段

| 字段 | 说明 | 默认值 |
| --- | --- | --- |
| `host` | 本地监听地址 | `127.0.0.1` |
| `port` | 本地监听端口 | `3847` |
| `workspaceRoots` | 允许访问的工作区目录列表 | `[当前目录]` |
| `maxReadBytes` | `read_file` 最大返回字节数 | `262144` (256 KB) |
| `maxOutputChars` | shell/git 输出最大字符数 | `65536` |
| `commandTimeoutMs` | 命令默认超时（毫秒） | `60000` |
| `maxUndoSnapshots` | 内存中保留的最大撤销快照数 | `50` |
| `accessTokenTtlSec` | Access Token 有效期（秒） | `3600` |
| `refreshTokenTtlSec` | Refresh Token 有效期（秒） | `2592000` (30 天) |
| `extraDeniedPathPatterns` | 额外禁止访问的路径正则 | `[]` |
| `extraDeniedCommandPatterns` | 额外禁止执行的命令正则 | `[]` |

### 常用环境变量

| 变量 | 说明 | 默认值 |
| --- | --- | --- |
| `GEMINI_MCP_PORT` | 本地监听端口 | `3847` |
| `GEMINI_MCP_FUNNEL_PORT` | Tailscale Funnel 公网 HTTPS 端口 | `8443` |
| `GEMINI_MCP_HOST` | 本地监听地址 | `127.0.0.1` |
| `GEMINI_MCP_PUBLIC_URL` | 对外暴露的 HTTPS 根地址 | 自动从 Tailscale 获取 |
| `GEMINI_MCP_WORKSPACES` | 冒号分隔的工作区目录列表（覆盖配置文件） | 读取配置文件 |
| `GEMINI_MCP_STATE_DIR` | 配置/密钥/快照/审计目录 | `~/.gemini-mcp` |
| `GEMINI_MCP_CLIENT_ID` | 自定义静态 OAuth Client ID | 自动生成并持久化 |
| `GEMINI_MCP_CLIENT_SECRET` | 自定义静态 OAuth Client Secret | 自动生成并持久化 |

## 常见问题

**Q：两个 Gemini 账号可以共用同一个 Owner Code 和 Client ID 吗？**
可以。`Owner Code` 在单次服务运行期间可重复使用（每次授权会签发独立的授权码与 Token）；`Client ID` / `Client Secret` 持久化在 `~/.gemini-mcp/secrets.json` 中，重启不变。

**Q：授权页提示 Owner Code 错误怎么办？**
每次重启 `gemini-mcp session` 都会生成新的 `Owner Code`，请确认输入的是当前终端窗口最新打印的那一组。

**Q：怎么确认服务与公网入口是否正常？**
```bash
curl https://<your-machine>.ts.net:8443/health
tailscale funnel status
tail -n 20 ~/.gemini-mcp/audit.jsonl
```

**Q：如何立即撤销所有外部访问权限？**
1. 在运行 `gemini-mcp session` 的终端按 `Ctrl+C`（自动关闭 `8443` 端口 Funnel）
2. 执行 `gemini-mcp revoke` 吊销所有已签发的 Access / Refresh Token

## 开发脚本

```bash
pnpm run typecheck   # TypeScript 类型检查
pnpm run build       # 编译到 dist/ 并给 cli.js 添加可执行权限
pnpm run test        # 运行单元与 OAuth/MCP 集成测试
pnpm run check       # typecheck + build + test
pnpm run start       # 仅启动本地 HTTP 服务
pnpm run session     # 通过 scripts/session.sh 启动 Funnel + 服务
pnpm run revoke      # 吊销所有 Token
```

## 安全与合规提醒

- Tailscale Funnel 暴露的是**公网 HTTPS 地址**，建议仅在使用时开启，用完按 `Ctrl+C` 关闭。
- 宽松模式下请谨慎让模型在读取不可信仓库的 README/脚本后直接执行未知命令，以防范间接提示词注入。
- 请勿在仓库中提交 `.env`、`secrets.json`、`audit.jsonl` 等运行时文件（均已写入 `.gitignore`）。
