# Gofer 进程内 MCP 验证码扩展

本扩展随 Gofer 主进程（`RunShared`）启动，**直接调用 Gofer 内部的 storage / sync / handler 函数**，不经过任何 HTTP 请求访问 Gofer。MCP 客户端连接 Gofer 主监听端口上的 `/mcp` 路径。

## 架构

```
internal/mcpadapter/   零 HTTP 的 Gofer 内部适配层
  SearchUnread  -> DB.GetMailSearchPageForUser (models.EmailFilters{Unread:true,...})
  GetBody       -> DB.GetEmailBodyForUser
  MarkRead      -> DB.SetMessageReadAndQueueForUser + Handler.SignalMutationWake
  TriggerSync   -> SyncOrchestrator.SyncAccounts + Events() 订阅 manual-sync-complete
  ListAccounts  -> DB.GetAccounts

internal/mcpserver/    业务层与 MCP 端点（从原 extensions/mcp 搬迁）
  security.go    allow/deny × from/to/subject 规则引擎、原子写
  extraction.go  HTML→文本、code/URL 提取
  service.go     read_code 编排、5 秒节流、只标返回项
  tools.go       工具名/描述/参数的单一来源（tools/list 与 UI 文档共用）
  server.go      Bearer token 鉴权、Streamable HTTP /mcp
```

现有文件只做必要改动：`internal/server/shared_server.go`（启动扩展并接上设置存储）、`internal/handler/handler.go`（两个导出包装、设置 tab 白名单与路由）、`internal/handler/user_storage.go`（managed 模式路由）、`internal/auth/middleware.go`（管理员可访问 MCP 设置）、`internal/views/{settings,sidebar}.templ`（tab 与导航）、`internal/i18n/locales/*.json`（文案）。`main.go`、`go.mod`、`go.sum`、`Dockerfile`、`compose.yaml` 均未改；因此没有引入新的 MCP Go SDK，协议帧用标准库实现（`mcp-go` 会修改 `go.mod`）。

## 连接 MCP

MCP 端点与 Gofer 主进程**同端口**，路径为 `/mcp`，不再单独监听其他端口。若 Gofer 运行在 `http://<gofer-host>:<port>`，MCP 端点就是 `http://<gofer-host>:<port>/mcp`：

```
POST <GOFER_BASE_URL>/mcp
Authorization: Bearer <token>
Content-Type: application/json
```

客户端配置示例：

```json
{
  "mcpServers": {
    "gofer-codes": {
      "url": "<GOFER_BASE_URL>/mcp",
      "headers": { "Authorization": "Bearer <read-token>" }
    }
  }
}
```

支持 `initialize`、`tools/list`、`tools/call`、`ping`、`notifications/initialized`。`GET /mcp` 返回 405（不使用 SSE 监听通道），`DELETE /mcp` 返回 204。

公开的免登录说明端点（仍在 `ClientNetworkMiddleware` 内，无需 token，可直接丢给 LLM）：`GET /mcp/docs` 返回本文档的 Markdown，`GET /mcp/schema.json` 返回由 `ToolSpecs()` 生成的工具 schema JSON。

完整的人类可读 API 参考见 [`docs/mcp.md`](../../docs/mcp.md)（`/mcp/docs` 返回同一份内容）。

## 配置与 token

配置和 token 的**权威来源是数据库**：`app_settings` 表里实例所有者的 `mcp.settings` 一行（JSON：规则、启用状态、token 哈希、前缀、创建/最近使用时间）。Web UI 的 **Settings → MCP** 页面直接读写这一行，运行中的服务持有同一个 `SecurityConfig` 指针，所以规则、token 吊销和启用开关都立即生效，无需重启。没有新增表，也没有 schema 迁移。

默认目录是 Gofer 数据目录下 `mcp/`（即 `GOFER_DB_PATH` 所在目录，默认 `data/mcp/`），首次启动会以 0600 创建默认配置：

```
data/mcp/mcp.json     管理员安全配置（0600，数据库首次写入时作为种子，之后作为镜像保留）
data/mcp/mcp.token    只读 bearer token，每行一个（0600，仅首次迁移时作为种子）
```

token 只以 HMAC-SHA256（Gofer 的 `secret.key`）哈希保存，明文只在 UI 创建时显示一次；吊销会立即清除哈希。旧文件的 token 在首次加载时导入数据库，之后以数据库为准。`GOFER_MCP_ADMIN_TOKEN` 环境变量始终作为管理员 token 的额外来源保留。

`mcp.json` 格式：

```json
{
  "allow": [
    {"subject": "*code*"},
    {"from": "*@163.com", "subject": "*验证码*"}
  ],
  "deny": [
    {"from": "*@gmail.com"},
    {"subject": "*重置密码*"},
    {"subject": "*登录*"}
  ],
  "search_keywords": ["code", "otp", "pin", "verification", "验证码", "校验码", "一次性", "登录码", "动态码"],
  "admin_token": "可选"
}
```

规则是一条整体 `(from, to, subject)`：非空字段必须全部命中（AND），空字段表示不限；deny 优先；没有 allow 规则时放行，否则命中任一 allow 规则才放行。`from`/`to` 支持精确、`*@域名`、域名后缀（不区分大小写）；`subject` 支持精确与 `*关键词*`（不区分大小写）；不支持正则；`*`（`from`/`to` 也可写 `*@*`）表示匹配所有——放 deny 即全拦、放 allow 即全放行（仍受 deny 约束）。旧的 `{"from":[...],"to":[...],"subject":[...]}` 维度格式会自动迁移成单字段规则，持久化时写回数组格式。默认配置预置常用验证码 allow 规则，并内置一组 deny：Gmail/Outlook/Hotmail/Live/iCloud 发件人，以及密码重置、登录、证券类主题（deny 优先，`*登录*` 会覆盖 allow 的 `*登录码*`，这是有意为之）。管理员可在 UI 删除对应 deny 规则放行，已删除的规则不会在重启后自动加回。完整默认列表见 [`docs/mcp.md`](../../docs/mcp.md)。

**可见范围由规则决定，不再有关键词白名单。** `read_code` / `read_mail` 按时间倒序翻页扫描未读邮件，逐封套用 allow/deny 规则；因此加一条 `{"subject": "***"}` 就能看到所有未被 deny 挡住的邮件。`limit` 计的是通过规则的消息数，不是扫描条数。`search_keywords` 仍会被读写（兼容旧配置），但已不再影响工具搜索什么。

只读 token 可以调用 `read_code` / `read_mail` / `mark_read` / `list_accounts`；`add_rule` / `remove_rule` 需要管理员 token（`GOFER_MCP_ADMIN_TOKEN` 或 `mcp.json` 的 `admin_token`）。token 常量时间比较，只保留 SHA-256 前缀用于 5 秒节流，绝不回显或写日志。

## 环境变量

| 变量 | 默认 | 作用 |
| --- | --- | --- |
| `GOFER_MCP_DIR` | `<dataDir>/mcp` | 配置与 token 目录 |
| `GOFER_MCP_CONFIG_FILE` | `<dir>/mcp.json` | 安全配置路径 |
| `GOFER_MCP_TOKEN_FILE` | `<dir>/mcp.token` | 只读 token 路径 |
| `GOFER_MCP_ADMIN_TOKEN` | 空 | 管理员 token（优先于配置文件） |
| `GOFER_MCP_USER_ID` | 默认用户 | MCP 使用哪个 Gofer 用户身份（默认 `default`） |

## tools 与返回结构

`read_code(limit=20≤100, account_id?, service?, subject_contains?, since?, max_age_minutes?)`、`read_mail(同 read_code 参数)`、`mark_read(message_ids 1..100)`、`list_accounts()`、`add_rule(mode, from?, to?, subject?)`、`remove_rule(mode, from?, to?, subject?)`（一次一条三元组规则，至少一个字段非空）。

`read_code` 顺序：强制同步（180 秒等 `manual-sync-complete`，超时/失败置 `stale:true`，同 token 5 秒节流）→ 未读倒序翻页扫描 → 安全过滤（allow/deny）→ `service`/`subject_contains` 叠加收窄 → `since`/`max_age_minutes` 时间过滤（同时给取更严格；无法解析 `received_at` 时跳过）→ 读正文 → 提取 → 一次性返回全部命中项，**不改已读状态**。服务端不去重、不判有效期，由 AI 按 `received_at` 判断。

```json
{"stale":false,"items":[{"message_id":"1","account_id":"acc_x","from":"noreply@example.test",
  "subject":"Your verification code","received_at":"2026-11-27T08:26:00+08:00",
  "code":"254922","urls":["https://example.test/verify"],"marked_read":false}]}
```

`read_mail` 走同样的同步/规则/定位/时间过滤/正文读取流程，返回 `htmlToText` 截断到约 4000 字符的正文与 `urls`（仅 `http`/`https`），**不提取 code、不标已读**，用于 `read_code` 没命中时兜底查看邮件。

`mark_read(message_ids)` 对每个 id 调 `MarkRead`，返回 `{"marked":[...],"failed":[{"id","error"}]}`；服务端不判断验证是否成功，由 AI 在**成功使用**验证码或链接后主动调用。`read_code` / `read_mail` 都不会自动标已读。

code 优先 `(?<!\d)\d{6}(?!\d)`（Go 中用边界检查实现），其次 4–8 位字母数字；URL 只保留 `http`/`https`，丢弃 `javascript:` / `data:` / `file:`，其余原样交给 AI。

## 测试与验证

```bash
cd <repo>
go build ./...
go test ./internal/mcpadapter ./internal/mcpserver
go test ./...
go vet ./...
```

适配层测试用临时 SQLite 数据库，覆盖未读搜索、正文读取、账号列表、标已读即时唤醒、同步成功/超时/已在运行；业务层测试覆盖规则引擎、提取、节流、收窄、token 权限与 HTTP 鉴权。所有测试数据均为虚构，不连真实服务，不回显任何凭据。

手动验证：启动 Gofer 后，用只读 token 调用 `read_code`，确认 `marked_read` 仍为 `false`；再调用 `mark_read` 显式标记；立即再次调用确认 5 秒节流内只触发一次同步；用 admin token 增删规则，确认 `data/mcp/mcp.json` 被原子更新且权限仍为 0600；检查 Gofer 的 message mutation worker 在 `MarkRead` 后立即处理队列，而不是等周期性 ticker。

## 与调研符号的差异（以源码为准）

- 当前部署走 `RunShared`（personal/shared 模式），该模式**没有** `UserIMAP` 实例；手动同步实际入口是 `SyncOrchestrator.SyncAccounts(ctx, userID, accountIDs)`，事件来自 `syncer.Events()`。若将来在 managed 模式集成，才改用 `UserIMAP.StartManualSync`。
- `manual-sync-complete` 事件的 `run_id` / `status` 在 `Event.Payload` 中，而不是 `Event.Status` 字段。
- `handler.New` 已接收 `db`/`syncer`，因此适配层复用已打开的实例，不重新调用 `storage.New`，避免与运行时的独占锁冲突。
