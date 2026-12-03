# Gofer MCP endpoint

Gofer ships a built-in [MCP](https://modelcontextprotocol.io) endpoint that lets an
MCP client (for example, an AI assistant) read verification codes out of your
mailbox. It runs **inside the Gofer process**, on the **same address and port as
Gofer itself**, at the path `/mcp`. There is no separate listener and no extra
port to open.

The endpoint speaks JSON-RPC 2.0 over [Streamable HTTP](https://modelcontextprotocol.io/specification/2025-06-18/basic/transports#streamable-http).

```
POST http://<GOFER_ADDR>/mcp
```

If Gofer is running at `http://127.0.0.1:18090`, the MCP endpoint is
`http://127.0.0.1:18090/mcp`.

## Authentication

Every request must carry a bearer token:

```
Authorization: Bearer <token>
```

There are two kinds of token:

| Kind | Can call | Created in |
| --- | --- | --- |
| Read-only | `read_code`, `list_accounts` | Settings → MCP → Access tokens |
| Administrator | the above, plus `add_rule`, `remove_rule` | Settings → MCP → Access tokens, or the `GOFER_MCP_ADMIN_TOKEN` environment variable |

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

Sync the mailbox and return unread verification codes and safe links.

| Parameter | Type | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `limit` | number | no | `20` | Maximum items, 1–100. |
| `account_id` | string | no | — | Only this Gofer account. |
| `service` | string | no | — | Narrow to a string in the subject or body. |
| `subject_contains` | string | no | — | Narrow to a substring of the subject. |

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
      "marked_read": true
    }
  ]
}
```

`stale` is `true` when the forced sync timed out or failed, so the caller knows
the result may be incomplete. Codes are extracted from the message body; URLs
are kept only when they use `http` or `https`.

### `list_accounts`

List the Gofer account ids and, when known, their addresses. Takes no
parameters.

```json
[{"id": "acc_x", "email": "alex@example.com"}]
```

### `add_rule`

Add an allow/deny rule. Requires an administrator token.

| Parameter | Type | Required | Values |
| --- | --- | --- | --- |
| `mode` | string | yes | `allow`, `deny` |
| `dimension` | string | yes | `from`, `to`, `subject` |
| `value` | string | yes | a rule value, e.g. `*@example.com` or `*code*` |

### `remove_rule`

Remove an allow/deny rule. Requires an administrator token. Same parameters as
`add_rule`.

Both `add_rule` and `remove_rule` return a summary of rule counts:

```json
{"allow": {"from": 0, "to": 0, "subject": 2}, "deny": {"from": 0, "to": 0, "subject": 0}}
```

## Rule semantics

Rules are three-dimensional: `from`, `to` and `subject`, each with an `allow`
list and a `deny` list.

- The three dimensions are **ANDed** together: a message must pass every
  dimension to be returned.
- `deny` is evaluated **first**; a deny match always rejects, even when an
  allow rule matches.
- `allow` **narrows**: when a dimension has at least one allow rule, a message
  must match one of them. An empty allow dimension is unrestricted.
- `from` and `to` match case-insensitively against the address:
  - an exact address, `alex@example.com`;
  - a whole domain, `*@example.com`;
  - a domain suffix, `example.com`, which also matches `mail.example.com`.
- `subject` matches case-insensitively against the subject:
  - an exact subject, or
  - a `*keyword*` pattern that matches part of the subject.
- Rules are **not** regular expressions.

The default configuration ships with common verification-subject allow rules
(`*code*`, `*otp*`, `*pin*`, `*verification*`, and their Chinese equivalents).

## Examples

List the tools:

```sh
curl -s http://127.0.0.1:18090/mcp \
  -H 'Authorization: Bearer <read-token>' \
  -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}'
```

Call `read_code`:

```sh
curl -s http://127.0.0.1:18090/mcp \
  -H 'Authorization: Bearer <read-token>' \
  -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"read_code","arguments":{"limit":20}}}'
```

Add a rule (administrator token):

```sh
curl -s http://127.0.0.1:18090/mcp \
  -H 'Authorization: Bearer <admin-token>' \
  -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"add_rule","arguments":{"mode":"allow","dimension":"from","value":"*@example.com"}}}'
```

### Generic MCP client configuration

This is an HTTP endpoint, not a stdio server. Point a generic MCP client at it
with a `url` and an `Authorization` header:

```json
{
  "mcpServers": {
    "gofer-codes": {
      "url": "http://127.0.0.1:18090/mcp",
      "headers": { "Authorization": "Bearer <read-token>" }
    }
  }
}
```

## Security

- **Read-only vs. administrator.** Read-only tokens can only read codes and
  list accounts; only administrator tokens can change rules.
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

**A rule does not seem to apply.** Rules are three-dimensional and ANDed. A
message must match every dimension that has an allow rule, and must not match
any deny rule. `from`/`to` rules match the address, not the display name.

**`read_code` returns an empty `items` list.** The forced sync may have failed
(`stale: true`), there may be no matching unread messages, or the messages were
filtered out by the allow/deny rules or the `service`/`subject_contains`
arguments.

## See also

- The in-process implementation notes live in
  [`internal/mcpserver/README.md`](../internal/mcpserver/README.md).
- Settings are configured in the Gofer UI under Settings → MCP.
