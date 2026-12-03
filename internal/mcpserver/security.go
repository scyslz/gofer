package mcpserver

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
)

// Rule is one business rule: from, to and subject belong together. Every
// non-empty field must match (AND); an empty field is unlimited. Deny is
// evaluated first. Subject rules are configuration, not hardcoded keywords:
// an admin can add or remove them with add_rule / remove_rule.
type Rule struct {
	From    string `json:"from,omitempty"`
	To      string `json:"to,omitempty"`
	Subject string `json:"subject,omitempty"`
}

// Empty reports whether every field is blank. Such a rule is invalid.
func (r Rule) Empty() bool {
	return r.From == "" && r.To == "" && r.Subject == ""
}

// splitPatterns splits one field's comma-separated values, trimming spaces and
// dropping empty entries.
func splitPatterns(field string) []string {
	parts := strings.Split(field, ",")
	patterns := make([]string, 0, len(parts))
	for _, part := range parts {
		if part = strings.TrimSpace(part); part != "" {
			patterns = append(patterns, part)
		}
	}
	return patterns
}

// matchAnyAddress reports whether any value in the field matches. A field with
// no usable pattern (empty, or only commas) is unlimited.
func matchAnyAddress(value, field string) bool {
	patterns := splitPatterns(field)
	if len(patterns) == 0 {
		return true
	}
	for _, pattern := range patterns {
		if matchAddress(value, pattern) {
			return true
		}
	}
	return false
}

// matchAnySubject is matchAnyAddress for subject patterns.
func matchAnySubject(value, field string) bool {
	patterns := splitPatterns(field)
	if len(patterns) == 0 {
		return true
	}
	for _, pattern := range patterns {
		if matchSubject(value, pattern) {
			return true
		}
	}
	return false
}

// matches reports whether all non-empty fields of the rule match the message.
// Values inside one field are ORed; fields are ANDed.
func (r Rule) matches(from, to, subject string) bool {
	if r.From != "" && !matchAnyAddress(from, r.From) {
		return false
	}
	if r.To != "" && !matchAnyAddress(to, r.To) {
		return false
	}
	if r.Subject != "" && !matchAnySubject(subject, r.Subject) {
		return false
	}
	return true
}

func normalizeRule(rule Rule) Rule {
	return Rule{
		From:    strings.TrimSpace(rule.From),
		To:      strings.TrimSpace(rule.To),
		Subject: strings.TrimSpace(rule.Subject),
	}
}

// ruleSetKey is the merge key inside one mode: from and to are compared after
// trimming and lowercasing, and an empty field still counts as a value.
func ruleSetKey(rule Rule) string {
	return strings.ToLower(rule.From) + "\x00" + strings.ToLower(rule.To)
}

// mergeRules folds rules that share a from/to pair into one rule whose subject
// is the union of their subjects, keeping the first occurrence of each value.
// It is idempotent and never crosses modes.
func mergeRules(rules []Rule) []Rule {
	merged := make([]Rule, 0, len(rules))
	index := make(map[string]int, len(rules))
	for _, raw := range rules {
		rule := normalizeRule(raw)
		key := ruleSetKey(rule)
		if at, ok := index[key]; ok {
			merged[at].Subject = mergeSubjects(merged[at].Subject, rule.Subject)
			continue
		}
		index[key] = len(merged)
		merged = append(merged, Rule{
			From: rule.From, To: rule.To,
			Subject: strings.Join(splitPatterns(rule.Subject), ", "),
		})
	}
	return merged
}

// mergeSubjects appends the second field's values that the first does not
// already list, in order.
func mergeSubjects(base, extra string) string {
	patterns := splitPatterns(base)
	seen := make(map[string]bool, len(patterns))
	for _, pattern := range patterns {
		seen[pattern] = true
	}
	for _, pattern := range splitPatterns(extra) {
		if !seen[pattern] {
			seen[pattern] = true
			patterns = append(patterns, pattern)
		}
	}
	return strings.Join(patterns, ", ")
}

// normalizeRuleSets merges each mode's rules independently.
func normalizeRuleSets(allow, deny []Rule) ([]Rule, []Rule) {
	return mergeRules(allow), mergeRules(deny)
}

type SecurityConfig struct {
	mu             sync.RWMutex
	Allow          []Rule   `json:"allow"`
	Deny           []Rule   `json:"deny"`
	SearchKeywords []string `json:"search_keywords"`
	AdminToken     string   `json:"admin_token,omitempty"`
	path           string
}

// ruleListJSON accepts both the current array of rules and the legacy
// dimension-map format ({from:[...],to:[...],subject:[...]}). Legacy values are
// converted to one-field rules, so on-disk and database JSON migrate in memory
// and are written back in the new format.
type ruleListJSON []Rule

func (r *ruleListJSON) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		*r = nil
		return nil
	}
	switch trimmed[0] {
	case '[':
		var rules []Rule
		if err := json.Unmarshal(trimmed, &rules); err != nil {
			return err
		}
		*r = rules
		return nil
	case '{':
		var legacy struct {
			From    []string `json:"from"`
			To      []string `json:"to"`
			Subject []string `json:"subject"`
		}
		if err := json.Unmarshal(trimmed, &legacy); err != nil {
			return err
		}
		rules := make([]Rule, 0, len(legacy.From)+len(legacy.To)+len(legacy.Subject))
		for _, value := range legacy.From {
			rules = append(rules, Rule{From: value})
		}
		for _, value := range legacy.To {
			rules = append(rules, Rule{To: value})
		}
		for _, value := range legacy.Subject {
			rules = append(rules, Rule{Subject: value})
		}
		*r = rules
		return nil
	default:
		return fmt.Errorf("invalid rules: expected an array or an object")
	}
}

// UnmarshalJSON accepts the new rule-array config and the legacy dimension-map
// config, so existing files and app_settings rows keep working.
func (c *SecurityConfig) UnmarshalJSON(data []byte) error {
	var raw struct {
		Allow          ruleListJSON `json:"allow"`
		Deny           ruleListJSON `json:"deny"`
		SearchKeywords []string     `json:"search_keywords"`
		AdminToken     string       `json:"admin_token"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	c.Allow = []Rule(raw.Allow)
	c.Deny = []Rule(raw.Deny)
	c.SearchKeywords = raw.SearchKeywords
	c.AdminToken = raw.AdminToken
	return nil
}

// DefaultConfig is created on the first start only; existing configurations are
// never merged with it, so a deny rule an administrator deletes stays deleted.
// It presets common verification subjects for allow, and a deny set for
// sensitive or account mail: Gmail/Outlook/Hotmail/Live/iCloud senders, and
// password-reset, login and securities subjects. Deny wins over allow, so the
// default "*登录*" deny intentionally overrides the "*登录码*" allow rule. An
// administrator can delete a deny rule in the settings UI to let that mail
// through.
const DefaultConfigJSON = `{
  "allow": [
    {"subject": "*code*, *otp*, *pin*, *verification*, *验证码*, *校验码*, *一次性*, *登录码*, *动态码*"}
  ],
  "deny": [
    {"from": "*@gmail.com, *@outlook.com, *@hotmail.com, *@live.com, *@icloud.com"},
    {"subject": "*重置密码*, *密码重置*, *reset password*, *password reset*, *change password*, *更改密码*, *登录*, *login*, *sign in*, *sign-in*, *证券*, *券商*, *securities*"}
  ],
  "search_keywords": ["code", "otp", "pin", "verification", "验证码", "校验码", "一次性", "登录码", "动态码"]
}
`

var defaultSearchKeywords = []string{
	"code", "otp", "pin", "verification", "验证码",
	"校验码", "一次性", "登录码", "动态码",
}

var emailRE = regexp.MustCompile(`[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}`)

// LoadSecurity reads the admin-owned config, creating a 0600 default on first
// start so an extension-only install works without manual file creation.
func LoadSecurity(dataDir string) (*SecurityConfig, error) {
	return loadSecurityConfig(configPathFor(dataDir))
}

func loadSecurityConfig(path string) (*SecurityConfig, error) {
	config := emptyConfig(path)
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		if err := atomicWrite(path, []byte(DefaultConfigJSON)); err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(DefaultConfigJSON), config); err != nil {
			return nil, err
		}
		config.path = path
		config.normalize()
		return config, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read MCP security config: %w", err)
	}
	if err := json.Unmarshal(data, config); err != nil {
		return nil, fmt.Errorf("invalid MCP security config JSON: %w", err)
	}
	config.path = path
	if len(config.SearchKeywords) == 0 {
		config.SearchKeywords = append([]string(nil), defaultSearchKeywords...)
	}
	config.mergeLocked()
	return config, nil
}

func emptyConfig(path string) *SecurityConfig {
	return &SecurityConfig{
		Allow:          []Rule{},
		Deny:           []Rule{},
		SearchKeywords: append([]string(nil), defaultSearchKeywords...),
		path:           path,
	}
}

func (c *SecurityConfig) normalize() {
	if c.Allow == nil {
		c.Allow = []Rule{}
	}
	if c.Deny == nil {
		c.Deny = []Rule{}
	}
}

func addressOf(value string) string {
	match := emailRE.FindString(strings.TrimSpace(value))
	if match == "" {
		return strings.ToLower(strings.Trim(value, "<> "))
	}
	return strings.ToLower(match)
}

func domainOf(address string) string {
	if index := strings.LastIndex(address, "@"); index >= 0 {
		return address[index+1:]
	}
	return address
}

func matchAddress(value, pattern string) bool {
	rule := strings.ToLower(strings.TrimSpace(pattern))
	// A bare "*" or "*@*" matches any address; kept explicit so from and to
	// behave the same as subject.
	if rule == "*" || rule == "*@*" {
		return true
	}
	address := addressOf(value)
	if address == "" || rule == "" {
		return false
	}
	if strings.HasPrefix(rule, "*@") {
		return domainOf(address) == strings.TrimPrefix(strings.TrimPrefix(rule, "*@"), "@")
	}
	rule = strings.TrimPrefix(rule, "@")
	if strings.Contains(rule, "@") {
		return address == rule
	}
	domain := domainOf(address)
	return domain == rule || strings.HasSuffix(domain, "."+rule)
}

func matchSubject(value, pattern string) bool {
	rule := strings.ToLower(strings.TrimSpace(pattern))
	if rule == "" {
		return false
	}
	// A bare "*" (or "***") matches every subject, matching from and to.
	if strings.Trim(rule, "*") == "" {
		return true
	}
	subject := strings.ToLower(strings.TrimSpace(value))
	if subject == "" {
		return false
	}
	if strings.Contains(rule, "*") {
		return strings.Contains(subject, strings.Trim(rule, "*"))
	}
	return subject == rule
}

// Allows evaluates deny first; any matching deny rule rejects. With no allow
// rules everything is allowed. Otherwise at least one allow rule must match.
func (c *SecurityConfig) Allows(from, to, subject string) bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	for _, rule := range c.Deny {
		if rule.matches(from, to, subject) {
			return false
		}
	}
	if len(c.Allow) == 0 {
		return true
	}
	for _, rule := range c.Allow {
		if rule.matches(from, to, subject) {
			return true
		}
	}
	return false
}

func (c *SecurityConfig) Keywords() []string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return append([]string(nil), c.SearchKeywords...)
}

// Summary returns rule counts only. It never contains admin_token.
func (c *SecurityConfig) Summary() map[string]any {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.summaryLocked()
}

func (c *SecurityConfig) summaryLocked() map[string]any {
	return map[string]any{"allow": len(c.Allow), "deny": len(c.Deny)}
}

func (c *SecurityConfig) AddRule(mode, from, to, subject string) (map[string]any, error) {
	return c.changeRule(mode, Rule{From: from, To: to, Subject: subject}, true)
}

func (c *SecurityConfig) RemoveRule(mode, from, to, subject string) (map[string]any, error) {
	return c.changeRule(mode, Rule{From: from, To: to, Subject: subject}, false)
}

// UpdateRule replaces the rule matching the old tuple with the new one. The old
// rule must exist and the new one must have at least one field.
func (c *SecurityConfig) UpdateRule(mode, oldFrom, oldTo, oldSubject, newFrom, newTo, newSubject string) (map[string]any, error) {
	if mode != "allow" && mode != "deny" {
		return nil, fmt.Errorf("mode must be 'allow' or 'deny'")
	}
	oldRule := normalizeRule(Rule{From: oldFrom, To: oldTo, Subject: oldSubject})
	newRule := normalizeRule(Rule{From: newFrom, To: newTo, Subject: newSubject})
	if newRule.Empty() {
		return nil, fmt.Errorf("at least one of from, to, subject is required")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	set := &c.Allow
	if mode == "deny" {
		set = &c.Deny
	}
	found := false
	for index, existing := range *set {
		if existing == oldRule {
			(*set)[index] = newRule
			found = true
			break
		}
	}
	if !found {
		return nil, fmt.Errorf("rule not found")
	}
	c.mergeLocked()
	if err := c.persistLocked(); err != nil {
		return nil, err
	}
	return c.summaryLocked(), nil
}

func (c *SecurityConfig) changeRule(mode string, rule Rule, add bool) (map[string]any, error) {
	if mode != "allow" && mode != "deny" {
		return nil, fmt.Errorf("mode must be 'allow' or 'deny'")
	}
	rule = normalizeRule(rule)
	if rule.Empty() {
		return nil, fmt.Errorf("at least one of from, to, subject is required")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	set := &c.Allow
	if mode == "deny" {
		set = &c.Deny
	}
	if add {
		found := false
		for _, existing := range *set {
			if existing == rule {
				found = true
				break
			}
		}
		if !found {
			*set = append(*set, rule)
		}
	} else {
		kept := (*set)[:0]
		for _, existing := range *set {
			if existing != rule {
				kept = append(kept, existing)
			}
		}
		*set = kept
	}
	c.mergeLocked()
	if err := c.persistLocked(); err != nil {
		return nil, err
	}
	return c.summaryLocked(), nil
}

// mergeLocked folds duplicate from/to rules. Callers hold c.mu.
func (c *SecurityConfig) mergeLocked() {
	c.Allow, c.Deny = normalizeRuleSets(c.Allow, c.Deny)
	c.normalize()
}

// persistLocked writes the whole config atomically with 0600 permissions.
func (c *SecurityConfig) persistLocked() error {
	c.mergeLocked()
	data, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return fmt.Errorf("encode config: %w", err)
	}
	return atomicWrite(c.path, append(data, '\n'))
}

// ReplaceRules installs rules loaded from the settings store into the live
// config. It deliberately does not write the file: the store owns persistence.
func (c *SecurityConfig) ReplaceRules(allow, deny []Rule, keywords []string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.Allow, c.Deny = normalizeRuleSets(cloneRules(allow), cloneRules(deny))
	if len(keywords) > 0 {
		c.SearchKeywords = append([]string(nil), keywords...)
	}
	c.normalize()
}

// RulesSnapshot copies the current rules out under the config lock so callers
// can persist them without holding the lock while they encode.
func (c *SecurityConfig) RulesSnapshot() ([]Rule, []Rule, []string) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return cloneRules(c.Allow), cloneRules(c.Deny), append([]string(nil), c.SearchKeywords...)
}

func cloneRules(rules []Rule) []Rule {
	if rules == nil {
		return []Rule{}
	}
	return append([]Rule(nil), rules...)
}

func atomicWrite(path string, data []byte) error {
	directory := filepath.Dir(path)
	if err := os.MkdirAll(directory, 0o700); err != nil {
		return fmt.Errorf("create MCP config directory: %w", err)
	}
	temp, err := os.CreateTemp(directory, ".mcp-config-*")
	if err != nil {
		return fmt.Errorf("create temporary config: %w", err)
	}
	tempName := temp.Name()
	defer os.Remove(tempName)
	if err := temp.Chmod(0o600); err != nil {
		temp.Close()
		return fmt.Errorf("set config permissions: %w", err)
	}
	if _, err := temp.Write(data); err != nil {
		temp.Close()
		return fmt.Errorf("write config: %w", err)
	}
	if err := temp.Sync(); err != nil {
		temp.Close()
		return fmt.Errorf("sync config: %w", err)
	}
	if err := temp.Close(); err != nil {
		return fmt.Errorf("close config: %w", err)
	}
	if err := os.Rename(tempName, path); err != nil {
		return fmt.Errorf("replace config: %w", err)
	}
	return nil
}
