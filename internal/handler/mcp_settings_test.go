package handler

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cristianadrielbraun/gofer/internal/auth"
	"github.com/cristianadrielbraun/gofer/internal/mcpserver"
	"github.com/cristianadrielbraun/gofer/internal/storage"
	"github.com/cristianadrielbraun/gofer/internal/views"
)

func mcpTestHandler(t *testing.T) *Handler {
	t.Helper()
	dataDir := t.TempDir()
	t.Setenv("GOFER_MCP_CONFIG_FILE", "")
	t.Setenv("GOFER_MCP_TOKEN_FILE", "")
	t.Setenv("GOFER_MCP_ADMIN_TOKEN", "")
	t.Setenv("GOFER_MCP_DIR", "")
	db, err := storage.New(filepath.Join(dataDir, "gofer.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if _, err := db.Write().Exec(`INSERT INTO users (id, username, username_normalized) VALUES ('default', 'local', 'local')`); err != nil {
		t.Fatal(err)
	}
	store, err := mcpserver.NewSettingsStore(context.Background(), db, []byte("unit-test-secret-key"), "default", dataDir)
	if err != nil {
		t.Fatal(err)
	}
	h := &Handler{db: db}
	h.SetMCPStore(store)
	return h
}

func mcpPost(t *testing.T, fn http.HandlerFunc, path string, values url.Values, mode auth.Mode) *httptest.ResponseRecorder {
	t.Helper()
	request := httptest.NewRequest(http.MethodPost, path, strings.NewReader(values.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	ctx := auth.ContextWithMode(request.Context(), mode)
	recorder := httptest.NewRecorder()
	fn(recorder, request.WithContext(ctx))
	return recorder
}

func TestMCPSettingsRequiresPermission(t *testing.T) {
	h := mcpTestHandler(t)
	recorder := mcpPost(t, h.handleMCPAddRule, "/api/settings/mcp/rules", url.Values{
		"mode": {"allow"}, "dimension": {"subject"}, "value": {"*code*"},
	}, auth.ModeManaged)
	if recorder.Code != http.StatusForbidden {
		t.Fatalf("managed non-admin status = %d, want 403", recorder.Code)
	}
}

func TestMCPSettingsRuleAndTokenFlows(t *testing.T) {
	h := mcpTestHandler(t)
	recorder := mcpPost(t, h.handleMCPAddRule, "/api/settings/mcp/rules", url.Values{
		"mode": {"deny"}, "dimension": {"from"}, "value": {"noreply@example.test"},
	}, auth.ModePersonal)
	if recorder.Code != http.StatusOK || !strings.Contains(recorder.Body.String(), "noreply@example.test") {
		t.Fatalf("add rule = %d %s", recorder.Code, recorder.Body.String())
	}
	if !mcpContains(h.mcpStore.Snapshot().Deny.From, "noreply@example.test") {
		t.Fatal("rule was not saved to the live store")
	}

	recorder = mcpPost(t, h.handleMCPCreateToken, "/api/settings/mcp/tokens", url.Values{
		"name": {"test token"}, "admin": {"true"},
	}, auth.ModePersonal)
	body := recorder.Body.String()
	index := strings.Index(body, "gfm_")
	if recorder.Code != http.StatusOK || index < 0 {
		t.Fatalf("create token = %d %s", recorder.Code, body)
	}
	plaintext := body[index:]
	if end := strings.IndexAny(plaintext, "<\""); end > 0 {
		plaintext = plaintext[:end]
	}
	if len(plaintext) < 20 {
		t.Fatalf("plaintext token not rendered: %q", plaintext)
	}
	if !strings.Contains(body, "Copy this token now") {
		t.Fatal("one-time notice missing")
	}
	if principal, ok := h.mcpStore.Verify(plaintext); !ok || !principal.IsAdmin {
		t.Fatalf("generated token does not work: %+v %v", principal, ok)
	}

	// A later render must never repeat the plaintext.
	ctx := views.WithMCPSettingsData(context.Background(), h.mcpSettingsData(
		httptest.NewRequest(http.MethodGet, "/settings/mcp", nil), "", ""))
	var out bytes.Buffer
	if err := views.MCPSettingsTab().Render(ctx, &out); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out.String(), plaintext) {
		t.Fatal("plaintext token was displayed twice")
	}
	if !strings.Contains(out.String(), "gfm_") {
		t.Fatal("masked prefix missing from token list")
	}
}

func TestMCPSettingsAddRuleMultipleFields(t *testing.T) {
	h := mcpTestHandler(t)
	recorder := mcpPost(t, h.handleMCPAddRule, "/api/settings/mcp/rules", url.Values{
		"mode":    {"allow"},
		"from":    {"*@example.com"},
		"subject": {"*reset*"},
	}, auth.ModePersonal)
	if recorder.Code != http.StatusOK {
		t.Fatalf("add rules = %d %s", recorder.Code, recorder.Body.String())
	}
	snapshot := h.mcpStore.Snapshot()
	if !mcpContains(snapshot.Allow.From, "*@example.com") {
		t.Fatalf("from rule not saved: %v", snapshot.Allow.From)
	}
	if !mcpContains(snapshot.Allow.Subject, "*reset*") {
		t.Fatalf("subject rule not saved: %v", snapshot.Allow.Subject)
	}
	if len(snapshot.Allow.To) != 0 {
		t.Fatalf("empty to field added a rule: %v", snapshot.Allow.To)
	}

	// Every field empty must not add anything.
	recorder = mcpPost(t, h.handleMCPAddRule, "/api/settings/mcp/rules", url.Values{
		"mode": {"allow"},
	}, auth.ModePersonal)
	if recorder.Code != http.StatusOK {
		t.Fatalf("empty submit = %d", recorder.Code)
	}
	after := h.mcpStore.Snapshot()
	if len(after.Allow.From) != len(snapshot.Allow.From) || len(after.Allow.Subject) != len(snapshot.Allow.Subject) {
		t.Fatal("empty submit changed the rules")
	}
}

func mcpContains(values []string, want string) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}
