package mcpserver

import (
	"context"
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

func hasRule(rules []Rule, want Rule) bool {
	for _, rule := range rules {
		if rule == want {
			return true
		}
	}
	return false
}

func TestRuleFieldsAreAnded(t *testing.T) {
	config := writeConfig(t, `{
	  "allow": [{"from": "alice@example.com", "to": "me@example.net", "subject": "*code*"}],
	  "deny": []
	}`)
	if !config.Allows("alice@example.com", "me@example.net", "Your code") {
		t.Fatal("all fields of one rule match, expected allow")
	}
	if config.Allows("alice@example.com", "me@example.net", "Your receipt") {
		t.Fatal("subject field misses, expected deny")
	}
	if config.Allows("bob@example.com", "me@example.net", "Your code") {
		t.Fatal("from field misses, expected deny")
	}
}

func TestRuleFieldCommaSeparatedValues(t *testing.T) {
	fromMulti := writeConfig(t, `{"allow":[{"from":"a@x.com, *@y.com"}],"deny":[]}`)
	if !fromMulti.Allows("b@y.com", "me@example.net", "anything") {
		t.Fatal("second from value did not match")
	}
	if !fromMulti.Allows("a@x.com", "me@example.net", "anything") {
		t.Fatal("first from value did not match")
	}
	if fromMulti.Allows("b@z.com", "me@example.net", "anything") {
		t.Fatal("from value outside the list matched")
	}

	subjectMulti := writeConfig(t, `{"allow":[{"subject":"*code*, *验证码*"}],"deny":[]}`)
	if !subjectMulti.Allows("alice@example.com", "me@example.net", "Your code") {
		t.Fatal("first subject value did not match")
	}
	if !subjectMulti.Allows("alice@example.com", "me@example.net", "您的验证码 123456") {
		t.Fatal("second subject value did not match")
	}
	if subjectMulti.Allows("alice@example.com", "me@example.net", "Weekly news") {
		t.Fatal("subject outside the list matched")
	}

	combined := writeConfig(t, `{"allow":[{"from":"a@x.com, *@y.com","subject":"*code*, *验证码*"}],"deny":[]}`)
	if !combined.Allows("b@y.com", "me@example.net", "您的验证码 123456") {
		t.Fatal("both multi-value fields should match")
	}
	if combined.Allows("b@z.com", "me@example.net", "Your code") {
		t.Fatal("from field should still be ANDed with subject")
	}
	if combined.Allows("b@y.com", "me@example.net", "Weekly news") {
		t.Fatal("subject field should still be ANDed with from")
	}
}

func TestRuleFieldWithoutPatternsIsUnlimited(t *testing.T) {
	config := writeConfig(t, `{"allow":[{"from":" , ","subject":" , "}],"deny":[]}`)
	if !config.Allows("anyone@example.com", "me@example.net", "whatever") {
		t.Fatal("a field with only commas should be unlimited")
	}
}

func TestDenyWinsOverAllow(t *testing.T) {
	config := writeConfig(t, `{
	  "allow": [{"from": "*@example.com"}],
	  "deny": [{"subject": "*password*"}]
	}`)
	if config.Allows("alice@example.com", "me@example.net", "Reset password code") {
		t.Fatal("deny subject matched, expected drop")
	}
	if !config.Allows("alice@example.com", "me@example.net", "Your code") {
		t.Fatal("no deny match, expected allow")
	}
}

func TestAnyAllowRuleMatchesAndEmptyAllowDoesNotRestrict(t *testing.T) {
	strict := writeConfig(t, `{"allow":[{"from":"alice@example.com"}],"deny":[]}`)
	if strict.Allows("bob@example.com", "me@example.net", "anything") {
		t.Fatal("configured allow.from did not narrow")
	}

	any := writeConfig(t, `{"allow":[{"from":"alice@example.com"},{"from":"bob@example.com","subject":"*code*"}],"deny":[]}`)
	if !any.Allows("bob@example.com", "me@example.net", "Your code") {
		t.Fatal("second allow rule did not match")
	}
	if any.Allows("bob@example.com", "me@example.net", "Your receipt") {
		t.Fatal("allow rule fields are not ANDed")
	}

	open := writeConfig(t, `{"allow":[],"deny":[]}`)
	if !open.Allows("bob@example.com", "me@example.net", "anything") {
		t.Fatal("empty allow must be unrestricted")
	}
}

func TestAddressWildcardAndDomainSuffixAreCaseInsensitive(t *testing.T) {
	config := writeConfig(t, `{
	  "allow": [{"from": "*@Example.COM"}],
	  "deny": [{"to": "example.org"}]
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
	  "allow": [{"subject": "*验证码*"}, {"subject": "*verification*"}],
	  "deny": []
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
	original := `{"allow":[],"deny":[],"admin_token":"fake-admin-value"}`
	if err := os.WriteFile(path, []byte(original), 0o600); err != nil {
		t.Fatal(err)
	}
	config, err := loadSecurityConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"allow", "deny"} {
		for _, rule := range []Rule{
			{From: mode + "-from@example.test"},
			{To: mode + "-to@example.test"},
			{Subject: "*" + mode + "-subject*"},
		} {
			if _, err := config.AddRule(mode, rule.From, rule.To, rule.Subject); err != nil {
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
	if rules, ok := stored["allow"].([]any); !ok || len(rules) != 3 {
		t.Fatalf("persisted allow = %#v, want 3 rule objects", stored["allow"])
	}
	if got := config.Summary()["allow"].(int); got != 3 {
		t.Fatalf("allow rule count = %d, want 3", got)
	}
	if _, err := config.RemoveRule("allow", "", "allow-to@example.test", ""); err != nil {
		t.Fatal(err)
	}
	reloaded, err := loadSecurityConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := reloaded.Summary()["allow"].(int); got != 2 {
		t.Fatalf("allow rule count after remove = %d, want 2", got)
	}
}

func TestInvalidRuleArgumentsAreRejected(t *testing.T) {
	config := writeConfig(t, `{"allow":[],"deny":[]}`)
	if _, err := config.AddRule("maybe", "a@example.test", "", ""); err == nil {
		t.Fatal("invalid mode accepted")
	}
	if _, err := config.AddRule("allow", "", "", ""); err == nil {
		t.Fatal("empty rule accepted")
	}
	if _, err := config.AddRule("allow", "  ", " ", "\t"); err == nil {
		t.Fatal("whitespace-only rule accepted")
	}
}

func TestLegacyDimensionConfigMigratesToRules(t *testing.T) {
	config := writeConfig(t, `{
	  "allow": {"from": ["*@163.com"], "to": [], "subject": ["*验证码*"]},
	  "deny": {"from": [], "to": ["blocked@example.net"], "subject": ["*password*"]}
	}`)
	allow, deny, _ := config.RulesSnapshot()
	if !hasRule(allow, Rule{From: "*@163.com"}) || !hasRule(allow, Rule{Subject: "*验证码*"}) {
		t.Fatalf("legacy allow was not converted: %#v", allow)
	}
	if !hasRule(deny, Rule{To: "blocked@example.net"}) || !hasRule(deny, Rule{Subject: "*password*"}) {
		t.Fatalf("legacy deny was not converted: %#v", deny)
	}
	if !config.Allows("noreply@163.com", "me@example.net", "您的验证码 123456") {
		t.Fatal("migrated allow rules do not match")
	}
}

func TestUpdateRuleReplacesTuple(t *testing.T) {
	config := writeConfig(t, `{"allow":[{"from":"a@example.test","subject":"*code*"}],"deny":[]}`)
	if _, err := config.UpdateRule("allow", "a@example.test", "", "*code*", "b@example.test", "", "*otp*"); err != nil {
		t.Fatal(err)
	}
	allow, _, _ := config.RulesSnapshot()
	if len(allow) != 1 || allow[0] != (Rule{From: "b@example.test", Subject: "*otp*"}) {
		t.Fatalf("updated rules = %#v", allow)
	}
	if _, err := config.UpdateRule("allow", "missing@example.test", "", "", "c@example.test", "", ""); err == nil {
		t.Fatal("updating a missing rule must fail")
	}
	if _, err := config.UpdateRule("allow", "b@example.test", "", "*otp*", "", "", ""); err == nil {
		t.Fatal("an all-empty new rule must be rejected")
	}
}

func TestSettingsStoreUpdateRulePersists(t *testing.T) {
	store, _, db := newTestStore(t)
	if err := store.AddRule(context.Background(), "deny", "a@example.test", "", ""); err != nil {
		t.Fatal(err)
	}
	if err := store.UpdateRule(context.Background(), "deny", "a@example.test", "", "", "", "", "*password*"); err != nil {
		t.Fatal(err)
	}
	reloaded := reloadStore(t, db)
	if !containsPattern(reloaded.Snapshot().Deny, "*password*") {
		t.Fatalf("updated rule not persisted: %#v", reloaded.Snapshot().Deny)
	}
	if hasRule(reloaded.Snapshot().Deny, Rule{From: "a@example.test"}) {
		t.Fatal("old rule still present after update")
	}
}

func TestSettingsStoreMigratesUnmergedRules(t *testing.T) {
	_, _, db := newTestStore(t)
	unmerged := `{"allow":[{"from":"a@example.test","subject":"*code*"},{"from":" A@Example.test ","subject":"*otp*"}],"deny":[]}`
	if err := db.SetSetting(context.Background(), "mcp_owner", SettingsKey, unmerged); err != nil {
		t.Fatal(err)
	}
	reloaded := reloadStore(t, db)
	allow := reloaded.Snapshot().Allow
	if len(allow) != 1 || allow[0].Subject != "*code*, *otp*" {
		t.Fatalf("loaded rules were not merged: %#v", allow)
	}
	raw, err := db.GetSetting(context.Background(), "mcp_owner", SettingsKey)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(raw, "*code*, *otp*") {
		t.Fatalf("merged rules were not written back: %s", raw)
	}
	if strings.Count(raw, `"from"`) != 1 {
		t.Fatalf("duplicate from/to rules remain stored: %s", raw)
	}
}

func TestRuleMergeSameFromTo(t *testing.T) {
	allow := []Rule{{From: "a@example.test", Subject: "*code*"}, {From: "a@example.test", Subject: "*otp*"}}
	merged, _ := normalizeRuleSets(allow, nil)
	if len(merged) != 1 || merged[0].Subject != "*code*, *otp*" {
		t.Fatalf("merged = %#v", merged)
	}

	// Different modes never merge.
	allowOnly, denyOnly := normalizeRuleSets(
		[]Rule{{From: "a@example.test", Subject: "*code*"}},
		[]Rule{{From: "a@example.test", Subject: "*code*"}},
	)
	if len(allowOnly) != 1 || len(denyOnly) != 1 {
		t.Fatalf("cross-mode merge happened: allow %#v deny %#v", allowOnly, denyOnly)
	}

	// An empty from/to pair is a merge key too.
	empty := []Rule{{Subject: "*code*"}, {Subject: "*otp*"}, {To: "me@example.test", Subject: "*pin*"}}
	mergedEmpty, _ := normalizeRuleSets(empty, nil)
	if len(mergedEmpty) != 2 || mergedEmpty[0] != (Rule{Subject: "*code*, *otp*"}) {
		t.Fatalf("empty-key merge = %#v", mergedEmpty)
	}

	// Values are compared after trim and lowercase, and subjects are deduped.
	keyed := []Rule{
		{From: " A@Example.test ", Subject: "*code*"},
		{From: "a@example.test", Subject: "*otp*, *code*"},
	}
	mergedKeyed, _ := normalizeRuleSets(keyed, nil)
	if len(mergedKeyed) != 1 || mergedKeyed[0].From != "A@Example.test" || mergedKeyed[0].Subject != "*code*, *otp*" {
		t.Fatalf("case-insensitive merge = %#v", mergedKeyed)
	}

	// Merging is idempotent.
	againAllow, againDeny := normalizeRuleSets(mergedKeyed, mergedEmpty)
	if len(againAllow) != len(mergedKeyed) || againAllow[0].Subject != mergedKeyed[0].Subject || len(againDeny) != len(mergedEmpty) {
		t.Fatalf("second merge changed the rules: %#v %#v", againAllow, againDeny)
	}
}

func TestAddRuleMergesIntoExistingFromTo(t *testing.T) {
	config := writeConfig(t, `{"allow":[],"deny":[]}`)
	if _, err := config.AddRule("allow", "a@example.test", "", "*code*"); err != nil {
		t.Fatal(err)
	}
	if _, err := config.AddRule("allow", "a@example.test", "", "*otp*"); err != nil {
		t.Fatal(err)
	}
	allow, _, _ := config.RulesSnapshot()
	if len(allow) != 1 || allow[0].Subject != "*code*, *otp*" {
		t.Fatalf("AddRule did not merge: %#v", allow)
	}
}

func TestUpdateRuleMergesIntoAnotherFromTo(t *testing.T) {
	config := writeConfig(t, `{"allow":[{"from":"a@example.test","subject":"*code*"},{"from":"b@example.test","subject":"*otp*"}],"deny":[]}`)
	if _, err := config.UpdateRule("allow", "b@example.test", "", "*otp*", "a@example.test", "", "*pin*"); err != nil {
		t.Fatal(err)
	}
	allow, _, _ := config.RulesSnapshot()
	if len(allow) != 1 || allow[0].From != "a@example.test" || allow[0].Subject != "*code*, *pin*" {
		t.Fatalf("UpdateRule did not merge: %#v", allow)
	}
}

func TestDefaultConfigUsesMergedRules(t *testing.T) {
	config := writeConfig(t, DefaultConfigJSON)
	allow, deny, _ := config.RulesSnapshot()
	if len(allow) != 1 || len(deny) != 2 {
		t.Fatalf("default rules = %d allow, %d deny; want 1 and 2", len(allow), len(deny))
	}
	for _, want := range []string{"*@gmail.com", "*@outlook.com", "*@hotmail.com", "*@live.com", "*@icloud.com"} {
		if !strings.Contains(deny[0].From, want) {
			t.Fatalf("default deny.from missing %q: %#v", want, deny[0])
		}
	}
	for _, want := range []string{
		"*重置密码*", "*密码重置*", "*reset password*", "*password reset*", "*change password*", "*更改密码*",
		"*登录*", "*login*", "*sign in*", "*sign-in*", "*证券*", "*券商*", "*securities*",
	} {
		if !strings.Contains(deny[1].Subject, want) {
			t.Fatalf("default deny.subject missing %q: %#v", want, deny[1])
		}
	}
	for _, want := range []string{"*code*", "*verification*", "*登录码*"} {
		if !strings.Contains(allow[0].Subject, want) {
			t.Fatalf("default allow.subject missing %q: %#v", want, allow[0])
		}
	}
}

// TestDefaultConfigMergedRulesMatchSameMail pins the behavior before and after
// the defaults were merged into comma-separated rules: deny stays first, so
// *登录* still overrides the *登录码* allow.
func TestDefaultConfigMergedRulesMatchSameMail(t *testing.T) {
	config := writeConfig(t, DefaultConfigJSON)
	for _, testCase := range []struct {
		name    string
		from    string
		subject string
		allowed bool
	}{
		{"gmail denied", "someone@gmail.com", "Your verification code", false},
		{"outlook denied", "alerts@outlook.com", "Your code is 123456", false},
		{"securities denied", "noreply@example.test", "证券开户验证码 123456", false},
		{"login denied over code allow", "noreply@example.test", "登录验证码 123456", false},
		{"verification allowed", "noreply@example.test", "您的验证码是 123456", true},
		{"otp allowed", "noreply@example.test", "Your OTP", true},
		{"unknown subject denied by allow list", "noreply@example.test", "Weekly news", false},
	} {
		if got := config.Allows(testCase.from, "me@example.net", testCase.subject); got != testCase.allowed {
			t.Errorf("%s: Allows(%q, %q) = %v, want %v", testCase.name, testCase.from, testCase.subject, got, testCase.allowed)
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

func TestStarMatchesEveryField(t *testing.T) {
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

	// allow "*" in every field, with no deny, lets everything through.
	open := writeConfig(t, `{"allow":[{"from":"*","to":"*","subject":"*"}],"deny":[]}`)
	if !open.Allows("anyone@example.com", "me@example.net", "whatever") {
		t.Fatal("allow '*' in every field should match everything")
	}

	// deny "*" blocks every message; deny wins over allow.
	blocked := writeConfig(t, `{"allow":[{"from":"*","to":"*","subject":"*"}],"deny":[{"from":"*"}]}`)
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
	if allow, _, _ := config.RulesSnapshot(); len(allow) == 0 {
		t.Fatal("first start must load preset rules into memory")
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("created config permissions = %o, want 600", info.Mode().Perm())
	}
}
