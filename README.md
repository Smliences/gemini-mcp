# gemini-mcp

为 **Gemini 网页版（Custom Apps）** 打造的本地 **Streamable HTTP MCP** 服务器。通过 **Tailscale Funnel + OAuth 2.1（DCR + PKCE S256）** 安全暴露到公网 HTTPS，支持文件读写、Git 操作、受控命令行执行与一键回滚。

## 特性

- **纯 Streamable HTTP + OAuth 2.1**：
  - `/.well-known/oauth-protected-resource`（RFC 9728）
  - `/.well-known/oauth-authorization-server`（RFC 8414）
  - `POST /oauth/register`（RFC 7591 动态客户端注册）
  - `GET/POST /oauth/authorize`（PKCE `S256` + 本地终端一次性 **Owner Code** 确认 + CSRF 防护）
  - `POST /oauth/token`（授权码换 Token + Refresh Token 轮换）
  - `POST /oauth/revoke`（吊销指定 Token 族）
- **16 个 MCP 工具**：
  - **文件**：`list_files`、`read_file`、`search_files`（优先 `rg`）、`write_file`、`edit_file`、`move_file`、`delete_file`、`undo_file`
  - **Git**：`git_status`、`git_diff`、`git_log`、`git_branch`、`git_commit`、`git_exec`
  - **命令行 / 状态**：`run_command`、`local_info`
- **宽松模式 + 底线防护**：
  - 所有操作限制在 `workspaceRoots` 内，`realpath` 防软链逃逸
  - 屏蔽敏感目录与文件（`~/.ssh`、`~/.aws`、`~/.gnupg`、钥匙串、浏览器配置、`.env`、`*.pem`、`*.key`、`~/.gemini-mcp`）
  - `write_file`/`edit_file`/`delete_file`/`move_file` 自动保存修改前快照，可用 `undo_file` 回滚
  - 拦截高危破坏性命令（`rm -rf /`、`sudo`、`mkfs`、`curl | sh`、`git push --force`、`git clean -fdx`、访问 `.gemini-mcp`/`secrets.json`）
  - 子进程环境变量白名单，防止泄露 `OPENAI_API_KEY`、`GEMINI_API_KEY` 等密钥
  - 审计日志（`~/.gemini-mcp/audit.jsonl`）自动打码敏感信息

## 快速开始

### 1. 安装与构建

```bash
pnpm install
pnpm run check
```

### 2. 初始化配置

指定允许 Gemini 访问的工作区目录（支持多个）：

```bash
node dist/src/cli.js init ~/IdeaProjects/my-project
```

配置文件位于 `~/.gemini-mcp/config.json`，可按需修改端口、工作区、超时时间与额外屏蔽规则。

### 3. 一键启动（Tailscale Funnel + MCP 服务）

```bash
pnpm run session
```

启动后终端会打印：
- `Public MCP`：`https://<你的机器>.ts.net/mcp`
- `Owner Code`：类似 `ABCD-EFGH`（每次启动随机生成）

按 `Ctrl+C` 会同时停止服务并自动关闭 Tailscale Funnel（避免长期暴露公网）。

### 4. 在 Gemini 网页版中添加 Custom App

1. 打开 Gemini 网页版 -> **Settings / Connected Apps / Custom Apps**（需满足官方地区与账号要求）
2. 填入终端打印的 `Public MCP` URL（`https://<你的机器>.ts.net/mcp`）
3. 浏览器弹出授权页后，输入终端打印的 `Owner Code` 完成绑定

### 5. 一键吊销所有 Token

```bash
pnpm run revoke
```

## 常用环境变量

| 变量 | 说明 | 默认值 |
| --- | --- | --- |
| `GEMINI_MCP_PORT` | 本地监听端口 | `3847` |
| `GEMINI_MCP_HOST` | 本地监听地址 | `127.0.0.1` |
| `GEMINI_MCP_PUBLIC_URL` | 对外暴露的 HTTPS 根地址 | 自动从 Tailscale 获取 |
| `GEMINI_MCP_WORKSPACES` | 冒号分隔的工作区目录列表 | 配置文件或当前目录 |
| `GEMINI_MCP_STATE_DIR` | 配置/密钥/快照/审计目录 | `~/.gemini-mcp` |

## 常用命令

```bash
pnpm run typecheck   # TypeScript 类型检查
pnpm run build       # 编译到 dist/
pnpm run test        # 运行测试
pnpm run check       # typecheck + build + test
pnpm run start       # 仅启动本地 HTTP 服务（不开启 Funnel）
pnpm run session     # 开启 Tailscale Funnel + 启动服务（退出自动关 Funnel）
pnpm run revoke      # 吊销所有已签发 Token
```

## 合规与安全提示

- 本项目走 Gemini 官方 Custom Apps 的 **Streamable HTTP + OAuth 2.1** 标准协议，不包含任何浏览器自动化、账号轮换或伪装 API 行为。
- Tailscale Funnel 暴露的是**公网 HTTPS 地址**，仅在需要时用 `pnpm run session` 开启，用完立即 `Ctrl+C` 关闭。
- 宽松模式下请勿让模型读取不可信仓库的 README/脚本后直接执行未知命令，以防范间接提示词注入。
