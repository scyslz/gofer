package mcpserver

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeConfig(t *testing.T, content string) *SecurityConfig {
	t.Helper()
	path := filepath.Join(t.TempDir(), "mcp.json")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	config, err := loadSecurityConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	return config
}

func TestRulesThreeDimensionsAreAnded(t *testing.T) {
	config := writeConfig(t, `{
	  "allow": {"from": ["alice@example.com"], "to": ["me@example.net"], "subject": ["*code*"]},
	  "deny": {"from": [], "to": [], "subject": []}
	}`)
	if !config.Allows("alice@example.com", "me@example.net", "Your code") {
		t.Fatal("all three dimensions match, expected allow")
	}
	if config.Allows("alice@example.com", "me@example.net", "Your receipt") {
		t.Fatal("subject dimension misses, expected deny")
	}
	if config.Allows("bob@example.com", "me@example.net", "Your code") {
		t.Fatal("from dimension misses, expected deny")
	}
}

func TestDenyWinsOverAllow(t *testing.T) {
	config := writeConfig(t, `{
	  "allow": {"from": ["*@example.com"], "to": [], "subject": []},
	  "deny": {"from": [], "to": [], "subject": ["*password*"]}
	}`)
	if config.Allows("alice@example.com", "me@example.net", "Reset password code") {
		t.Fatal("deny subject matched, expected drop")
	}
	if !config.Allows("alice@example.com", "me@example.net", "Your code") {
		t.Fatal("no deny match, expected allow")
	}
}

func TestAllowNarrowsAndEmptyAllowDoesNotRestrict(t *testing.T) {
	strict := writeConfig(t, `{"allow":{"from":["alice@example.com"],"to":[],"subject":[]},"deny":{"from":[],"to":[],"subject":[]}}`)
	if strict.Allows("bob@example.com", "me@example.net", "anything") {
		t.Fatal("configured allow.from did not narrow")
	}
	open := writeConfig(t, `{"allow":{"from":[],"to":[],"subject":[]},"deny":{"from":[],"to":[],"subject":[]}}`)
	if !open.Allows("bob@example.com", "me@example.net", "anything") {
		t.Fatal("empty allow must be unrestricted")
	}
}

func TestAddressWildcardAndDomainSuffixAreCaseInsensitive(t *testing.T) {
	config := writeConfig(t, `{
	  "allow": {"from": ["*@Example.COM"], "to": [], "subject": []},
	  "deny": {"from": [], "to": ["example.org"], "subject": []}
	}`)
	if !config.Allows("ALICE@EXAMPLE.com", "me@example.net", "hi") {
		t.Fatal("*@domain should match any local part, case-insensitively")
	}
	if config.Allows("alice@sub.example.com", "me@example.net", "hi") {
		t.Fatal("*@domain should not match a subdomain")
	}
	if config.Allows("alice@example.com", "team@mail.example.org", "hi") {
		t.Fatal("domain suffix deny should match a subdomain")
	}
}

func TestSubjectContainsRule(t *testing.T) {
	config := writeConfig(t, `{
	  "allow": {"from": [], "to": [], "subject": ["*验证码*", "*verification*"]},
	  "deny": {"from": [], "to": [], "subject": []}
	}`)
	if !config.Allows("alice@example.com", "me@example.net", "您的验证码是 123456") {
		t.Fatal("subject contains rule did not match")
	}
	if config.Allows("alice@example.com", "me@example.net", "Weekly news") {
		t.Fatal("subject outside allow list should be dropped")
	}
}

func TestAddAndRemoveRuleWriteAtomically(t *testing.T) {
	path := filepath.Join(t.TempDir(), "mcp.json")
	original := `{"allow":{"from":[],"to":[],"subject":[]},"deny":{"from":[],"to":[],"subject":[]},"admin_token":"fake-admin-value"}`
	if err := os.WriteFile(path, []byte(original), 0o600); err != nil {
		t.Fatal(err)
	}
	config, err := loadSecurityConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"allow", "deny"} {
		for _, dimension := range []string{"from", "to", "subject"} {
			value := mode + "-" + dimension + "@example.test"
			if dimension == "subject" {
				value = "*" + mode + "-subject*"
			}
			if _, err := config.AddRule(mode, dimension, value); err != nil {
				t.Fatal(err)
			}
		}
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("config permissions = %o, want 600", info.Mode().Perm())
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var stored map[string]any
	if err := json.Unmarshal(data, &stored); err != nil {
		t.Fatal(err)
	}
	if stored["admin_token"] != "fake-admin-value" {
		t.Fatal("atomic write dropped admin_token")
	}
	reloaded, err := loadSecurityConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := reloaded.Summary()["allow"].(map[string]int)["to"]; got != 1 {
		t.Fatalf("persisted allow.to count = %d, want 1", got)
	}
	if _, err := config.RemoveRule("allow", "to", "allow-to@example.test"); err != nil {
		t.Fatal(err)
	}
	final, err := loadSecurityConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := final.Summary()["allow"].(map[string]int)["to"]; got != 0 {
		t.Fatalf("allow.to count after remove = %d, want 0", got)
	}
}

func TestInvalidRuleArgumentsAreRejected(t *testing.T) {
	config := writeConfig(t, `{"allow":{},"deny":{}}`)
	if _, err := config.AddRule("maybe", "from", "a@example.test"); err == nil {
		t.Fatal("invalid mode accepted")
	}
	if _, err := config.AddRule("allow", "body", "x"); err == nil {
		t.Fatal("invalid dimension accepted")
	}
	if _, err := config.AddRule("allow", "from", "  "); err == nil {
		t.Fatal("empty value accepted")
	}
}

func TestDefaultConfigPresetSubjectsExcludeSensitiveWords(t *testing.T) {
	var config struct {
		Allow struct {
			Subject []string `json:"subject"`
		} `json:"allow"`
		Deny struct {
			Subject []string `json:"subject"`
		} `json:"deny"`
	}
	if err := json.Unmarshal([]byte(DefaultConfigJSON), &config); err != nil {
		t.Fatal(err)
	}
	if len(config.Allow.Subject) == 0 {
		t.Fatal("default config should preset verification subject rules")
	}
	all := append(append([]string{}, config.Allow.Subject...), config.Deny.Subject...)
	for _, rule := range all {
		for _, sensitive := range []string{"password", "密码", "重置"} {
			if strings.Contains(strings.ToLower(rule), sensitive) {
				t.Fatalf("default config must not preset sensitive rule %q", rule)
			}
		}
	}
}

func TestLoadSecurityCreatesDefaultFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "nested", "mcp.json")
	config, err := loadSecurityConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(config.Keywords()) == 0 {
		t.Fatal("default config has no search keywords")
	}
	if config.Summary()["allow"].(map[string]int)["subject"] == 0 {
		t.Fatal("first start must load preset subject rules into memory")
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("created config permissions = %o, want 600", info.Mode().Perm())
	}
}
