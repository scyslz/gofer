# Gofer MCP endpoint

Gofer ships a built-in [MCP](https://modelcontextprotocol.io) endpoint that lets an
MCP client (for example, an AI assistant) read verification codes out of your
mailbox. It runs **inside the Gofer process**, on the **same address and port as
Gofer itself**, at the path `/mcp`. There is no separate listener and no extra
port to open.

The endpoint speaks JSON-RPC 2.0 over [Streamable HTTP](https://modelcontextprotocol.io/specification/2025-06-18/basic/transports#streamable-http).

```
POST <GOFER_BASE_URL>/mcp
```

If Gofer is running at `http://<gofer-host>:<port>`, the MCP endpoint is
`http://<gofer-host>:<port>/mcp`.

### Public documentation (no sign-in)

Two endpoints describe the API and need **no token and no sign-in**:

- `GET /mcp/docs` returns this document as Markdown
  (`Content-Type: text/markdown; charset=utf-8`).
- `GET /mcp/schema.json` returns the tool schema as JSON:
  `{"endpoint": "/mcp", "auth": "Authorization: Bearer <token>", "tools": [...]}`,
  generated from the same definitions as `tools/list`.

Hand these links to an LLM so it can learn the endpoint without you pasting the
whole API. They still sit behind Gofer's client-network allowlist, like `/mcp`.

## Authentication

Every request must carry a bearer token:

```
Authorization: Bearer <token>
```

There are two kinds of token:

| Kind | Can call | Created in |
| --- | --- | --- |
| Read-only | `read_code`, `read_mail`, `mark_read`, `list_accounts` | Settings → MCP → Access tokens |
| Administrator | the above, plus `add_rule`, `remove_rule` | Settings → MCP → Access tokens, or the `GOFER_MCP_ADMIN_TOKEN` environment variable |

`tools/list` only advertises the tools a token may call: a read-only token sees
`read_code`, `read_mail`, `mark_read` and `list_accounts`, while an
administrator token sees those plus `add_rule` and `remove_rule`. Calling an
admin tool with a read-only token still fails with
`this operation requires an administrator token`. The public `/mcp/schema.json`
always lists every tool as documentation.

After a token is created, Settings → MCP shows a **Copy config** button that
copies the whole client setup in one step: the endpoint URL, the
`Authorization: Bearer <token>` header, the docs and schema links, and a short
note about `read_code` and `mark_read`.

Tokens are stored only as an HMAC-SHA256 hash. The plaintext is shown **once**,
when the token is created, and is never written to the database or the logs.
The `GOFER_MCP_ADMIN_TOKEN` environment variable always counts as an
administrator token.

The endpoint is disabled by default only when you turn it off; the
Settings → MCP page has an on/off switch that applies immediately.

## Tools

The same tool definitions drive both the `tools/list` RPC and the
Settings → MCP → "Tools / API" card, so the two cannot drift apart.

### `read_code`

Sync the mailbox and return verification codes and safe links. It only reads:
`read_code` never changes the read state of a message. By default it looks at
unread mail; set `include_read` to search mail in every read state.

| Parameter | Type | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `limit` | number | no | `20` | Maximum items, 1–100. |
| `account_id` | string | no | — | Only this Gofer account. |
| `service` | string | no | — | Narrow to a string in the subject or body. |
| `subject_contains` | string | no | — | Narrow to a substring of the subject. |
| `since` | string | no | — | Only messages received at or after this RFC3339 time, e.g. `2026-11-27T08:00:00+08:00`. |
| `max_age_minutes` | number | no | — | Only messages from the last N minutes; `0` or omitted disables the filter. |
| `include_read` | boolean | no | `false` | Also return messages that are already read. |

When both time filters are given, the stricter (later) cutoff wins. Messages
whose `received_at` cannot be parsed are skipped while a time filter is active.
Results are ordered by `received_at`, newest first.

Result:

```json
{
  "stale": false,
  "items": [
    {
      "message_id": "1",
      "account_id": "acc_x",
      "from": "noreply@example.test",
      "subject": "Your verification code",
      "received_at": "2026-11-27T08:26:00+08:00",
      "code": "254922",
      "urls": ["https://example.test/verify"],
      "marked_read": false
    }
  ]
}
```

`stale` is `true` when the forced sync timed out or failed, so the caller knows
the result may be incomplete. Codes are extracted from the message body; URLs
are kept only when they use `http` or `https`. `marked_read` is always `false`
for `read_code`, because reading never changes state.

### `read_mail`

Read message bodies as plain text when `read_code` found no code. It syncs the
mailbox, applies the same security rules, locator filters and time filters as
`read_code`, then returns the text body (truncated to about 4000 characters)
and safe links. It never extracts codes and never marks messages read, so it is
a safe fallback for inspecting the mail. Like `read_code` it looks at unread
mail by default; `include_read` widens it to every read state.

| Parameter | Type | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `limit` | number | no | `20` | Maximum items, 1–100. |
| `account_id` | string | no | — | Only this Gofer account. |
| `service` | string | no | — | Narrow to a string in the subject or body. |
| `subject_contains` | string | no | — | Narrow to a substring of the subject. |
| `since` | string | no | — | Only messages received at or after this RFC3339 time. |
| `max_age_minutes` | number | no | — | Only messages from the last N minutes; `0` or omitted disables the filter. |
| `include_read` | boolean | no | `false` | Also return messages that are already read. |

Result:

```json
{
  "stale": false,
  "items": [
    {
      "message_id": "1",
      "account_id": "acc_x",
      "from": "noreply@example.test",
      "subject": "Your verification code",
      "received_at": "2026-11-27T08:26:00+08:00",
      "body": "Your verification code is 254922.",
      "urls": ["https://example.test/verify"]
    }
  ]
}
```

### `mark_read`

Mark messages read **after** a code or link has actually been used. The server
cannot verify whether a login succeeded, so the calling AI decides when to call
this tool. Requires only a read-only token, and marking an already-read message
is a no-op. `mark_read` only affects messages that pass the same security rules
as reads; ids blocked by a deny rule (or not otherwise allowed) are returned in
`failed` and are not marked.

| Parameter | Type | Required | Description |
| --- | --- | --- | --- |
| `message_ids` | string[] | yes | Message ids to mark read, 1–100. |

Result:

```json
{"marked": ["1"], "failed": [{"id": "2", "error": "message not found"}]}
```

### `list_accounts`

List the Gofer account ids and, when known, their addresses. Takes no
parameters.

```json
[{"id": "acc_x", "email": "alex@example.com"}]
```

### `add_rule`

Add **one** allow/deny rule. A rule is one tuple of `from`, `to` and `subject`;
the fields belong together and are not added as separate rules. At least one of
the three fields must be non-empty. Requires an administrator token.

| Parameter | Type | Required | Description |
| --- | --- | --- | --- |
| `mode` | string | yes | `allow` or `deny` |
| `from` | string | no | Sender address or pattern, e.g. `*@example.com`; comma-separated values are ORed. |
| `to` | string | no | Recipient address or pattern; comma-separated values are ORed. |
| `subject` | string | no | Subject pattern, e.g. `*code*`; comma-separated values are ORed. |

For compatibility, the old `dimension` + `value` pair is still accepted and is
converted to a single-field rule; new calls should use `from`/`to`/`subject`.

### `remove_rule`

Remove the one allow/deny rule whose `from`, `to` and `subject` match exactly.
Requires an administrator token. Same parameters as `add_rule`.

Both `add_rule` and `remove_rule` return rule counts:

```json
{"allow": 2, "deny": 1}
```

## Rule semantics

`allow` and `deny` are lists of rules. A rule has optional `from`, `to` and
`subject` fields; the fields in one rule belong together:

```json
{
  "allow": [
    {"from": "*@163.com", "subject": "*验证码*"},
    {"from": "*@example.com"}
  ],
  "deny": [
    {"from": "*@gmail.com", "subject": "*重置密码*"},
    {"subject": "*登录*"}
  ]
}
```

- Every **non-empty** field in a rule must match (AND); an empty field is
  unlimited.
- A field can hold several **comma-separated** values. Values inside one field
  are ORed (any one matches); fields are still ANDed. For example
  `{"from": "*@gmail.com, *@outlook.com", "subject": "*code*, *验证码*"}`
  matches mail from either sender whose subject contains either phrase.
- Rules in the **same mode** that share the same `from` and `to` (compared
  ignoring case and surrounding spaces) are stored as one rule whose `subject`
  lists every subject pattern, joined with commas. Adding `{"from": "*@a.com",
  "subject": "*code*"}` next to `{"from": "*@a.com", "subject": "*otp*"}`
  leaves the single rule `{"from": "*@a.com", "subject": "*code*, *otp*"}`.
  Allow and deny are merged separately, and repeating the merge changes
  nothing.
- `deny` is evaluated **first**; a deny match always rejects, even when an
  allow rule also matches.
- With **no allow rules**, everything is allowed (subject to `deny`).
- Otherwise a message is allowed only when it matches **at least one** allow
  rule.
- `from` and `to` match case-insensitively against the address:
  - an exact address, `alex@example.com`;
  - a whole domain, `*@example.com`;
  - a domain suffix, `example.com`, which also matches `mail.example.com`.
- `subject` matches case-insensitively against the subject:
  - an exact subject, or
  - a `*keyword*` pattern that matches part of the subject.
- A bare `*` (or `*@*` for `from`/`to`) matches **everything**: put it in
  `deny` to block all mail, or in `allow` to let all mail through (subject to
  `deny`, which still wins).
- Rules are **not** regular expressions.
- The legacy dimension-map config (`{"from": [...], "to": [...],
  "subject": [...]}`) is read and migrated automatically to one-field rules.

### Default rules

A fresh configuration ships with three compact rules:

```json
{
  "allow": [
    {"subject": "*code*, *otp*, *pin*, *verification*, *验证码*, *校验码*, *一次性*, *登录码*, *动态码*"}
  ],
  "deny": [
    {"from": "*@gmail.com, *@outlook.com, *@hotmail.com, *@live.com, *@icloud.com"},
    {"subject": "*重置密码*, *密码重置*, *reset password*, *password reset*, *change password*, *更改密码*, *登录*, *login*, *sign in*, *sign-in*, *证券*, *券商*, *securities*"}
  ]
}
```

- The allow rule admits verification mail whose subject contains any of its
  listed terms.
- The first deny rule blocks all mail from those account-heavy providers; the
  second blocks password resets, logins and securities mail.

Because `deny` is evaluated first, the default `*登录*` deny deliberately
overrides the `*登录码*` allow term, so login mail is blocked out of the box. A
message that matches any deny rule is skipped. To let such mail through,
**delete or edit the matching deny rule in Settings → MCP**; deleted rules are
not re-added on restart.

In Settings → MCP the Allow and Deny lists start collapsed: click a group to
expand it, then use **Edit** on a row to change its three fields or the `×`
button to delete it. Editing and deleting act on the whole rule, and the
settings page saves each change immediately.

## Examples

List the tools:

```sh
curl -s <GOFER_BASE_URL>/mcp \
  -H 'Authorization: Bearer <read-token>' \
  -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}'
```

Call `read_code`:

```sh
curl -s <GOFER_BASE_URL>/mcp \
  -H 'Authorization: Bearer <read-token>' \
  -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"read_code","arguments":{"limit":20}}}'
```

Add a rule (administrator token):

```sh
curl -s <GOFER_BASE_URL>/mcp \
  -H 'Authorization: Bearer <admin-token>' \
  -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"add_rule","arguments":{"mode":"allow","from":"*@example.com","subject":"*code*"}}}'
```

### Generic MCP client configuration

This is an HTTP endpoint, not a stdio server. Point a generic MCP client at it
with a `url` and an `Authorization` header:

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

## Security

- **Read-only vs. administrator.** Read-only tokens can read codes and mail,
  mark messages read and list accounts; only administrator tokens can change
  rules.
- **Read state is explicit.** `read_code` and `read_mail` never mark messages
  read. After a code or link is used successfully, the caller may call
  `mark_read(message_ids=[...])`. The server does not judge success.
- **Tokens are shown once.** Copy a new token immediately; only its hash is
  stored.
- **Mail bodies are untrusted.** The endpoint extracts codes and links, but the
  AI client decides which to trust. Codes can be phished; verify the sender.
- **Links are filtered.** Only `http` and `https` links are returned;
  `javascript:`, `data:` and `file:` are dropped.
- **Network boundary.** `/mcp` sits behind Gofer's client-network allowlist
  (`GOFER_ALLOWED_CIDRS`), like the rest of Gofer. By default, without
  authentication, it is reachable only from the loopback interface.

## Troubleshooting

**Requests return `401 unauthorized`.** The token is missing, wrong, revoked,
or the endpoint is disabled. Check the token against Settings → MCP, and
confirm the on/off switch is on.

**`add_rule` / `remove_rule` fails.** These require an administrator token.
Read-only tokens get an `isError` response saying an administrator token is
required.

**A rule does not seem to apply.** Each rule is one `from`/`to`/`subject`
tuple: every non-empty field must match, and a deny rule always wins. With
allow rules present, a message must match at least one of them. `from`/`to`
rules match the address, not the display name.

**`read_code` returns an empty `items` list.** The forced sync may have failed
(`stale: true`), there may be no matching unread messages, or the messages were
filtered out by the allow/deny rules, the `service`/`subject_contains` arguments
or the `since`/`max_age_minutes` time window. Use `read_mail` to inspect the
matching message bodies without code extraction.

**Messages stay unread after `read_code`.** This is expected. Call `mark_read`
only after you have successfully used a code or link.

## See also

- The in-process implementation notes live in
  [`internal/mcpserver/README.md`](../internal/mcpserver/README.md).
- Settings are configured in the Gofer UI under Settings → MCP.
