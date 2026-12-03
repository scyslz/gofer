package mcpserver

import (
	"encoding/json"
	"os"
	"path/filepath"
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

func TestDefaultConfigDenyRules(t *testing.T) {
	config := writeConfig(t, DefaultConfigJSON)
	allow, deny, _ := config.RulesSnapshot()
	for _, want := range []string{"*@gmail.com", "*@outlook.com", "*@hotmail.com", "*@live.com", "*@icloud.com"} {
		if !contains(deny.From, want) {
			t.Fatalf("default deny.from missing %q: %v", want, deny.From)
		}
	}
	for _, want := range []string{
		"*重置密码*", "*密码重置*", "*reset password*", "*password reset*", "*change password*", "*更改密码*",
		"*登录*", "*login*", "*sign in*", "*sign-in*", "*证券*", "*券商*", "*securities*",
	} {
		if !contains(deny.Subject, want) {
			t.Fatalf("default deny.subject missing %q: %v", want, deny.Subject)
		}
	}
	for _, want := range []string{"*code*", "*verification*", "*登录码*"} {
		if !contains(allow.Subject, want) {
			t.Fatalf("default allow.subject missing %q: %v", want, allow.Subject)
		}
	}
}

func TestDefaultDenyRulesBlockSensitiveMail(t *testing.T) {
	config := writeConfig(t, DefaultConfigJSON)
	for _, testCase := range []struct {
		name    string
		from    string
		subject string
		allowed bool
	}{
		{"gmail sender", "someone@gmail.com", "Your verification code", false},
		{"outlook sender", "alerts@outlook.com", "Your code is 123456", false},
		{"hotmail sender", "noreply@hotmail.com", "Your sign-in code", false},
		{"live sender", "notice@live.com", "Your verification code", false},
		{"icloud sender", "noreply@icloud.com", "Your verification code", false},
		{"password reset", "noreply@example.test", "重置密码验证码 123456", false},
		{"reset password", "noreply@example.test", "Reset password code 123456", false},
		{"change password", "noreply@example.test", "Change password verification", false},
		{"login", "noreply@example.test", "登录验证码 123456", false},
		{"sign in", "noreply@example.test", "Sign-in verification code", false},
		{"securities", "noreply@example.test", "证券开户验证码 123456", false},
		{"normal verification", "noreply@example.test", "Your verification code is 123456", true},
	} {
		if got := config.Allows(testCase.from, "me@example.net", testCase.subject); got != testCase.allowed {
			t.Errorf("%s: Allows(%q, %q) = %v, want %v", testCase.name, testCase.from, testCase.subject, got, testCase.allowed)
		}
	}
}

func TestStarMatchesEveryDimension(t *testing.T) {
	for _, pattern := range []string{"*", "*@*"} {
		if !matchAddress("someone@example.com", pattern) {
			t.Errorf("matchAddress(%q) should match any address", pattern)
		}
	}
	if !matchSubject("Anything", "*") {
		t.Fatal("matchSubject '*' should match any subject")
	}
	if !matchSubject("", "*") {
		t.Fatal("matchSubject '*' should match an empty subject too")
	}

	// allow "*" in every dimension, with no deny, lets everything through.
	open := writeConfig(t, `{"allow":{"from":["*"],"to":["*"],"subject":["*"]},"deny":{"from":[],"to":[],"subject":[]}}`)
	if !open.Allows("anyone@example.com", "me@example.net", "whatever") {
		t.Fatal("allow '*' in every dimension should match everything")
	}

	// deny "*" blocks every message; deny wins over allow.
	blocked := writeConfig(t, `{"allow":{"from":["*"],"to":["*"],"subject":["*"]},"deny":{"from":["*"],"to":[],"subject":[]}}`)
	if blocked.Allows("anyone@example.com", "me@example.net", "Your verification code") {
		t.Fatal("deny '*' should block every message")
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
