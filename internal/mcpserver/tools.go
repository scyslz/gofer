package mcpserver

import "fmt"

// ToolParam describes one input parameter of an MCP tool. It is the shared
// definition used by both the tools/list JSON-RPC schema and the settings
// page's API reference, so the two cannot drift apart.
type ToolParam struct {
	Name        string
	Type        string // "number", "string", "boolean" or "array"
	Items       string // element type for arrays (for example "string")
	Required    bool
	Default     any // nil means no default
	Description string
	Enum        []string
	Minimum     any // nil means no minimum (numbers only)
	Maximum     any // nil means no maximum (numbers only)
}

// DefaultText renders the default value for the API reference, or "" when the
// parameter has no default.
func (p ToolParam) DefaultText() string {
	if p.Default == nil {
		return ""
	}
	return fmt.Sprintf("%v", p.Default)
}

// ToolSpec describes one MCP tool. It is the single source of truth for the
// tool's name, description and parameters: both the tools/list RPC and the
// settings page read from this list.
type ToolSpec struct {
	Name        string
	Description string
	// ReadOnly tools may be called with a normal bearer token and are exposed
	// with a readOnlyHint. Non-read-only tools require an administrator token.
	ReadOnly   bool
	Parameters []ToolParam
}

// ToolSpecs returns the fixed catalog of MCP tools in presentation order.
func ToolSpecs() []ToolSpec {
	return []ToolSpec{
		{
			Name:        "read_code",
			Description: "Sync Gofer mail and return unread verification codes and safe links. Does not change read state.",
			ReadOnly:    true,
			Parameters: []ToolParam{
				{Name: "limit", Type: "number", Default: 20, Minimum: 1, Maximum: 100, Description: "Maximum items, 1-100 (default 20)."},
				{Name: "account_id", Type: "string", Description: "Only this Gofer account."},
				{Name: "service", Type: "string", Description: "Narrow to a string in the subject or body."},
				{Name: "subject_contains", Type: "string", Description: "Narrow to a substring of the subject."},
				{Name: "since", Type: "string", Description: "Only messages received at or after this RFC3339 time, e.g. 2026-11-27T08:00:00+08:00."},
				{Name: "max_age_minutes", Type: "number", Description: "Only messages from the last N minutes; 0 or omitted disables the filter."},
				{Name: "include_read", Type: "boolean", Default: false, Description: "Also return messages that are already read. Default false, unread only."},
			},
		},
		{
			Name:        "read_mail",
			Description: "Sync Gofer mail and return message bodies as plain text, for when read_code finds no code. Never marks messages read.",
			ReadOnly:    true,
			Parameters: []ToolParam{
				{Name: "limit", Type: "number", Default: 20, Minimum: 1, Maximum: 100, Description: "Maximum items, 1-100 (default 20)."},
				{Name: "account_id", Type: "string", Description: "Only this Gofer account."},
				{Name: "service", Type: "string", Description: "Narrow to a string in the subject or body."},
				{Name: "subject_contains", Type: "string", Description: "Narrow to a substring of the subject."},
				{Name: "since", Type: "string", Description: "Only messages received at or after this RFC3339 time, e.g. 2026-11-27T08:00:00+08:00."},
				{Name: "max_age_minutes", Type: "number", Description: "Only messages from the last N minutes; 0 or omitted disables the filter."},
				{Name: "include_read", Type: "boolean", Default: false, Description: "Also return messages that are already read. Default false, unread only."},
			},
		},
		{
			Name:        "mark_read",
			Description: "Mark the given messages read after a code or link has been used successfully. The server cannot verify success, so the caller decides.",
			ReadOnly:    true,
			Parameters: []ToolParam{
				{Name: "message_ids", Type: "array", Items: "string", Required: true, Description: "Message ids to mark read, 1-100."},
			},
		},
		{
			Name:        "list_accounts",
			Description: "List Gofer account ids and emails when known.",
			ReadOnly:    true,
		},
		{
			Name:        "add_rule",
			Description: "Add one allow/deny rule. All non-empty fields must match; at least one is required. Admin token only.",
			Parameters: []ToolParam{
				{Name: "mode", Type: "string", Required: true, Enum: []string{"allow", "deny"}, Description: "allow or deny"},
				{Name: "from", Type: "string", Description: "Sender address or pattern, e.g. *@example.com; comma-separated values are ORed."},
				{Name: "to", Type: "string", Description: "Recipient address or pattern; comma-separated values are ORed."},
				{Name: "subject", Type: "string", Description: "Subject pattern, e.g. *code*; comma-separated values are ORed."},
			},
		},
		{
			Name:        "remove_rule",
			Description: "Remove one allow/deny rule whose from/to/subject match exactly. Admin token only.",
			Parameters: []ToolParam{
				{Name: "mode", Type: "string", Required: true, Enum: []string{"allow", "deny"}, Description: "allow or deny"},
				{Name: "from", Type: "string", Description: "Sender address or pattern of the rule; comma-separated values are ORed."},
				{Name: "to", Type: "string", Description: "Recipient address or pattern of the rule; comma-separated values are ORed."},
				{Name: "subject", Type: "string", Description: "Subject pattern of the rule; comma-separated values are ORed."},
			},
		},
	}
}
