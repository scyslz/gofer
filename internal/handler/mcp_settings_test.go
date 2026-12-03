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
	if !mcpContains(h.mcpStore.Snapshot().Deny, mcpserver.Rule{From: "noreply@example.test"}) {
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

	if !strings.Contains(body, "mcp-one-time-snippet") {
		t.Fatal("copyable configuration snippet missing")
	}
	if !strings.Contains(body, "/mcp") || !strings.Contains(body, "Bearer "+plaintext) {
		t.Fatalf("snippet does not carry the endpoint and token: %s", body)
	}
	if !strings.Contains(body, "Docs:") || !strings.Contains(body, "/mcp/docs") {
		t.Fatal("snippet missing the docs link")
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

func TestMCPSettingsAddRuleCombinesFields(t *testing.T) {
	h := mcpTestHandler(t)
	before := len(h.mcpStore.Snapshot().Allow)
	recorder := mcpPost(t, h.handleMCPAddRule, "/api/settings/mcp/rules", url.Values{
		"mode":    {"allow"},
		"from":    {"*@example.com"},
		"subject": {"*reset*"},
	}, auth.ModePersonal)
	if recorder.Code != http.StatusOK {
		t.Fatalf("add rule = %d %s", recorder.Code, recorder.Body.String())
	}
	snapshot := h.mcpStore.Snapshot()
	if len(snapshot.Allow) != before+1 {
		t.Fatalf("three fields created %d rules, want 1", len(snapshot.Allow)-before)
	}
	if !mcpContains(snapshot.Allow, mcpserver.Rule{From: "*@example.com", Subject: "*reset*"}) {
		t.Fatalf("combined rule not saved: %#v", snapshot.Allow)
	}
	if mcpContains(snapshot.Allow, mcpserver.Rule{From: "*@example.com"}) || mcpContains(snapshot.Allow, mcpserver.Rule{Subject: "*reset*"}) {
		t.Fatalf("fields were split into separate rules: %#v", snapshot.Allow)
	}

	// Every field empty must not add anything.
	recorder = mcpPost(t, h.handleMCPAddRule, "/api/settings/mcp/rules", url.Values{
		"mode": {"allow"},
	}, auth.ModePersonal)
	if recorder.Code != http.StatusOK {
		t.Fatalf("empty submit = %d", recorder.Code)
	}
	if after := h.mcpStore.Snapshot(); len(after.Allow) != len(snapshot.Allow) {
		t.Fatal("empty submit changed the rules")
	}
}

func TestMCPSettingsUpdateRule(t *testing.T) {
	h := mcpTestHandler(t)
	rule := mcpserver.Rule{From: "*@example.com", Subject: "*code*"}
	if err := h.mcpStore.AddRule(context.Background(), "allow", rule.From, rule.To, rule.Subject); err != nil {
		t.Fatal(err)
	}
	recorder := mcpPost(t, h.handleMCPUpdateRule, "/api/settings/mcp/rules/update", url.Values{
		"mode":        {"allow"},
		"old_from":    {rule.From},
		"old_subject": {rule.Subject},
		"new_from":    {"*@example.net"},
		"new_subject": {"*otp*"},
	}, auth.ModePersonal)
	if recorder.Code != http.StatusOK {
		t.Fatalf("update rule = %d %s", recorder.Code, recorder.Body.String())
	}
	allow := h.mcpStore.Snapshot().Allow
	if !mcpContains(allow, mcpserver.Rule{From: "*@example.net", Subject: "*otp*"}) {
		t.Fatalf("updated rule not saved: %#v", allow)
	}
	if mcpContains(allow, rule) {
		t.Fatal("old rule still present after update")
	}

	// Empty new tuple and unknown old tuple are rejected without changing rules.
	for _, values := range []url.Values{
		{"mode": {"allow"}, "old_from": {rule.From}, "new_from": {"   "}},
		{"mode": {"allow"}, "old_from": {"missing@example.test"}, "new_from": {"x@example.test"}},
		{"mode": {"maybe"}, "old_from": {"x@example.test"}, "new_from": {"y@example.test"}},
	} {
		recorder = mcpPost(t, h.handleMCPUpdateRule, "/api/settings/mcp/rules/update", values, auth.ModePersonal)
		if strings.Contains(recorder.Body.String(), "invalid_form") {
			t.Fatalf("unexpected invalid form for %v", values)
		}
	}
	if got := h.mcpStore.Snapshot().Allow; !mcpContains(got, mcpserver.Rule{From: "*@example.net", Subject: "*otp*"}) || mcpContains(got, rule) {
		t.Fatalf("invalid updates changed the rules: %#v", got)
	}
}

func TestMCPSettingsRemoveRuleByTuple(t *testing.T) {
	h := mcpTestHandler(t)
	rule := mcpserver.Rule{From: "*@example.com", To: "me@example.net", Subject: "*code*"}
	if err := h.mcpStore.AddRule(context.Background(), "allow", rule.From, rule.To, rule.Subject); err != nil {
		t.Fatal(err)
	}
	recorder := mcpPost(t, h.handleMCPRemoveRule, "/api/settings/mcp/rules/delete", url.Values{
		"mode":    {"allow"},
		"from":    {rule.From},
		"to":      {rule.To},
		"subject": {rule.Subject},
	}, auth.ModePersonal)
	if recorder.Code != http.StatusOK {
		t.Fatalf("remove rule = %d %s", recorder.Code, recorder.Body.String())
	}
	if mcpContains(h.mcpStore.Snapshot().Allow, rule) {
		t.Fatal("tuple rule was not removed")
	}
}

func mcpContains(rules []mcpserver.Rule, want mcpserver.Rule) bool {
	for _, rule := range rules {
		if rule == want {
			return true
		}
	}
	return false
}
