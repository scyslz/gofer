package views

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/cristianadrielbraun/gofer/internal/auth"
	"github.com/cristianadrielbraun/gofer/internal/mcpserver"
	"github.com/cristianadrielbraun/gofer/internal/models"
)

func TestMCPSettingsTabRendersInSettingsPage(t *testing.T) {
	ctx := auth.ContextWithMode(context.Background(), auth.ModePersonal)
	data := MCPSettingsData{
		Available: true, Enabled: true,
		Allow: []mcpserver.Rule{
			{From: "*@example.com", Subject: "*code*"},
			{Subject: "*verification*"},
		},
		Deny:   []mcpserver.Rule{{From: "noreply@example.test"}},
		Tokens: []mcpserver.TokenView{{ID: "abc", Name: "test token", Prefix: "gfm_ab12cd34…", CreatedAt: "2026-11-27T00:00:00Z"}},
	}
	ctx = WithMCPSettingsData(ctx, data)
	var out bytes.Buffer
	if err := SettingsPage(nil, models.SyncSettings{}, "mcp", nil, nil).Render(ctx, &out); err != nil {
		t.Fatal(err)
	}
	html := out.String()
	for _, want := range []string{"mcp-content", "*@example.com", "*code*", "*verification*", "noreply@example.test", "gfm_ab12cd34…", "/mcp/docs", "/mcp/schema.json"} {
		if !strings.Contains(html, want) {
			t.Fatalf("settings page missing %q", want)
		}
	}
	if got := strings.Count(html, "data-mcp-rule-row"); got != 3 {
		t.Fatalf("rule rows = %d, want 3 (two allow, one deny)", got)
	}
	// Empty rule fields render as a dash, not as a missing cell.
	if !strings.Contains(html, "—") {
		t.Fatal("empty rule fields were not rendered")
	}
}

func TestMCPSettingsTabCopiesFullConfig(t *testing.T) {
	ctx := auth.ContextWithMode(context.Background(), auth.ModePersonal)
	snippet := "Gofer MCP\nURL: http://<gofer-host>:<port>/mcp\nHeader: Authorization: Bearer gfm_example"
	ctx = WithMCPSettingsData(ctx, MCPSettingsData{
		Available: true, Enabled: true,
		OneTimeToken: "gfm_example",
		TokenSnippet: snippet,
	})
	var out bytes.Buffer
	if err := SettingsPage(nil, models.SyncSettings{}, "mcp", nil, nil).Render(ctx, &out); err != nil {
		t.Fatal(err)
	}
	html := out.String()
	if !strings.Contains(html, `id="mcp-one-time-snippet"`) {
		t.Fatal("snippet element missing")
	}
	if !strings.Contains(html, `data-target-id="mcp-one-time-snippet"`) {
		t.Fatal("copy button does not target the snippet")
	}
	if !strings.Contains(html, "Authorization: Bearer gfm_example") {
		t.Fatal("snippet content missing the header")
	}
	if !strings.Contains(html, "Copy config") {
		t.Fatal("copy config label missing")
	}
}

func TestMCPSidebarOnlyForAuthorizedPeople(t *testing.T) {
	for _, testCase := range []struct {
		mode auth.Mode
		user *auth.User
		want bool
	}{
		{auth.ModePersonal, nil, true},
		{auth.ModeOpen, nil, true},
		{auth.ModeManaged, nil, false},
		{auth.ModeManaged, &auth.User{UserType: auth.UserTypeManagement, IsAdmin: true}, true},
		{auth.ModeManaged, &auth.User{UserType: auth.UserTypeWebmail}, false},
	} {
		ctx := auth.ContextWithMode(context.Background(), testCase.mode)
		if testCase.user != nil {
			ctx = auth.ContextWithUser(ctx, testCase.user)
		}
		if got := CanManageMCPSettings(ctx); got != testCase.want {
			t.Fatalf("mode %s admin %v: got %v, want %v", testCase.mode, testCase.user != nil, got, testCase.want)
		}
	}
}
