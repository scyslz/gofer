package views

import (
	"context"

	"github.com/cristianadrielbraun/gofer/internal/auth"
	"github.com/cristianadrielbraun/gofer/internal/mcpserver"
)

// MCPSettingsData is the safe view model for the MCP settings tab. Plaintext
// tokens live only in OneTimeToken for the single render after creation.
type MCPSettingsData struct {
	Available    bool
	Enabled      bool
	Allow        []mcpserver.Rule
	Deny         []mcpserver.Rule
	Tools        []mcpserver.ToolSpec
	Tokens       []mcpserver.TokenView
	OneTimeToken string
	// TokenSnippet is the copyable client configuration shown only in the
	// response that created the plaintext token.
	TokenSnippet string
	Error        string
}

type mcpSettingsDataKey struct{}

// WithMCPSettingsData attaches the MCP view model to a render context. The
// settings page signatures stay unchanged, and the data never leaves a render.
func WithMCPSettingsData(ctx context.Context, data MCPSettingsData) context.Context {
	return context.WithValue(ctx, mcpSettingsDataKey{}, data)
}

// MCPSettingsDataFrom returns the MCP view model, or an empty one when the
// page is rendered outside the MCP tab.
func MCPSettingsDataFrom(ctx context.Context) MCPSettingsData {
	data, _ := ctx.Value(mcpSettingsDataKey{}).(MCPSettingsData)
	return data
}

// CanManageMCPSettings reports who may see and change the instance-wide MCP
// settings: the owner in open/personal mode, an administrator in managed mode.
func CanManageMCPSettings(ctx context.Context) bool {
	if auth.OwnerInstance(ctx) {
		return true
	}
	user := auth.GetCurrentUser(ctx)
	return user != nil && user.IsManagement() && user.IsAdmin
}
