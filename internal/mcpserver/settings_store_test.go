package mcpserver

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cristianadrielbraun/gofer/internal/storage"
)

func newTestStore(t *testing.T) (*SettingsStore, string, *storage.DB) {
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
	if _, err := db.Write().Exec(`INSERT INTO users (id, username, username_normalized) VALUES ('mcp_owner', 'mcp_owner', 'mcp_owner')`); err != nil {
		t.Fatal(err)
	}
	store, err := NewSettingsStore(context.Background(), db, []byte("unit-test-secret-key"), "mcp_owner", dataDir)
	if err != nil {
		t.Fatal(err)
	}
	return store, dataDir, db
}

func reloadStore(t *testing.T, db *storage.DB) *SettingsStore {
	t.Helper()
	store, err := NewSettingsStore(context.Background(), db, []byte("unit-test-secret-key"), "mcp_owner", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return store
}

func TestSettingsStoreSeedsDefaultsOnce(t *testing.T) {
	store, _, db := newTestStore(t)
	snapshot := store.Snapshot()
	if !snapshot.Enabled {
		t.Fatal("a fresh store must be enabled")
	}
	if len(snapshot.Allow) == 0 || !strings.Contains(snapshot.Allow[0].Subject, "*code*") {
		t.Fatal("default subject rules were not seeded")
	}
	raw, err := db.GetSetting(context.Background(), "mcp_owner", SettingsKey)
	if err != nil || raw == "" {
		t.Fatalf("settings not persisted: %q, %v", raw, err)
	}

	// Loading again must keep the database as the source of truth.
	if got := len(reloadStore(t, db).Snapshot().Allow); got == 0 {
		t.Fatalf("rules were lost after reload: %d", got)
	}
}

func TestSettingsStoreTokensAreHashedAndRevocable(t *testing.T) {
	store, _, _ := newTestStore(t)
	plaintext, view, err := store.CreateToken(context.Background(), "test token", true)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(plaintext, tokenPrefixMarker) {
		t.Fatalf("unexpected token %q", plaintext)
	}
	if strings.Contains(view.Prefix, plaintext[len(tokenPrefixMarker):]) {
		t.Fatal("prefix must not expose the whole token")
	}
	principal, ok := store.Verify(plaintext)
	if !ok || !principal.IsAdmin {
		t.Fatalf("admin token not accepted: %+v %v", principal, ok)
	}
	raw, err := store.db.GetSetting(context.Background(), "mcp_owner", SettingsKey)
	if err != nil || strings.Contains(raw, plaintext) {
		t.Fatalf("plaintext token was persisted: %v", err)
	}

	if err := store.RevokeToken(context.Background(), view.ID); err != nil {
		t.Fatal(err)
	}
	if _, ok := store.Verify(plaintext); ok {
		t.Fatal("revoked token was still accepted")
	}
	for _, token := range store.Snapshot().Tokens {
		if token.Prefix != view.Prefix {
			t.Fatalf("display prefix changed: %q vs %q", token.Prefix, view.Prefix)
		}
	}
}

func TestSettingsStoreTokenAndRulesSurviveReload(t *testing.T) {
	store, _, db := newTestStore(t)
	plaintext, _, err := store.CreateToken(context.Background(), "saved token", false)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.AddRule(context.Background(), "deny", "", "", "*reset*"); err != nil {
		t.Fatal(err)
	}
	reloaded := reloadStore(t, db)
	if principal, ok := reloaded.Verify(plaintext); !ok || principal.IsAdmin {
		t.Fatalf("token lost after reload: %+v %v", principal, ok)
	}
	if !containsPattern(reloaded.Snapshot().Deny, "*reset*") {
		t.Fatalf("rule lost after reload: %#v", reloaded.Snapshot().Deny)
	}
}

// containsPattern reports whether any rule lists the exact subject pattern,
// since same from/to rules are merged into one comma-separated subject.
func containsPattern(rules []Rule, pattern string) bool {
	for _, rule := range rules {
		for _, value := range splitPatterns(rule.Subject) {
			if value == pattern {
				return true
			}
		}
	}
	return false
}

func TestSettingsStoreMigratesLegacyRuleJSON(t *testing.T) {
	_, _, db := newTestStore(t)
	legacy := `{"allow":{"from":["*@163.com"],"subject":["*验证码*"]},"deny":{"from":["*@gmail.com"]},"enabled":true,"tokens":[]}`
	if err := db.SetSetting(context.Background(), "mcp_owner", SettingsKey, legacy); err != nil {
		t.Fatal(err)
	}
	reloaded := reloadStore(t, db)
	snapshot := reloaded.Snapshot()
	if !hasRule(snapshot.Allow, Rule{From: "*@163.com"}) || !hasRule(snapshot.Allow, Rule{Subject: "*验证码*"}) {
		t.Fatalf("legacy allow not migrated: %#v", snapshot.Allow)
	}
	if !hasRule(snapshot.Deny, Rule{From: "*@gmail.com"}) {
		t.Fatalf("legacy deny not migrated: %#v", snapshot.Deny)
	}
	if !reloaded.Security().Allows("noreply@163.com", "me@example.net", "您的验证码 123456") {
		t.Fatal("migrated rules do not match")
	}
	// Persisting again must write the new array format.
	if err := reloaded.AddRule(context.Background(), "allow", "", "me@example.net", ""); err != nil {
		t.Fatal(err)
	}
	raw, err := db.GetSetting(context.Background(), "mcp_owner", SettingsKey)
	if err != nil {
		t.Fatal(err)
	}
	var stored map[string]json.RawMessage
	if err := json.Unmarshal([]byte(raw), &stored); err != nil {
		t.Fatal(err)
	}
	if len(stored["allow"]) == 0 || stored["allow"][0] != '[' {
		t.Fatalf("persisted allow is not an array: %s", stored["allow"])
	}
}

func TestSettingsStoreEnabledSwitchIsLive(t *testing.T) {
	store, _, db := newTestStore(t)
	plaintext, _, err := store.CreateToken(context.Background(), "switch token", false)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.SetEnabled(context.Background(), false); err != nil {
		t.Fatal(err)
	}
	if _, ok := store.Verify(plaintext); ok {
		t.Fatal("disabled endpoint accepted a token")
	}
	if reloadStore(t, db).Snapshot().Enabled {
		t.Fatal("disabled state was not persisted")
	}
}

func TestSettingsStoreSeedsTokensFromFiles(t *testing.T) {
	_, dataDir, db := newTestStore(t)
	// The first load seeded an empty row; remove it so this load uses files.
	if _, err := db.Write().Exec(`DELETE FROM app_settings WHERE user_id = 'mcp_owner' AND key = ?`, SettingsKey); err != nil {
		t.Fatal(err)
	}
	tokenFile := filepath.Join(dataDir, "mcp.token")
	t.Setenv("GOFER_MCP_TOKEN_FILE", tokenFile)
	if err := os.WriteFile(tokenFile, []byte("imported-read-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	seeded, err := NewSettingsStore(context.Background(), db, []byte("unit-test-secret-key"), "mcp_owner", dataDir)
	if err != nil {
		t.Fatal(err)
	}
	if principal, ok := seeded.Verify("imported-read-token"); !ok || principal.IsAdmin {
		t.Fatalf("file token was not imported: %+v %v", principal, ok)
	}
}
