package mcpserver

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
)

// Rules are three-dimensional (from/to/subject) and ANDed together. Deny is
// evaluated first. Subject rules are configuration, not hardcoded keywords:
// an admin can add or remove them with add_rule / remove_rule.
type RuleSet struct {
	From    []string `json:"from"`
	To      []string `json:"to"`
	Subject []string `json:"subject"`
}

type SecurityConfig struct {
	mu             sync.RWMutex
	Allow          RuleSet  `json:"allow"`
	Deny           RuleSet  `json:"deny"`
	SearchKeywords []string `json:"search_keywords"`
	AdminToken     string   `json:"admin_token,omitempty"`
	path           string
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
  "allow": {
    "from": [],
    "to": [],
    "subject": ["*code*", "*otp*", "*pin*", "*verification*", "*验证码*", "*校验码*", "*一次性*", "*登录码*", "*动态码*"]
  },
  "deny": {
    "from": ["*@gmail.com", "*@outlook.com", "*@hotmail.com", "*@live.com", "*@icloud.com"],
    "subject": ["*重置密码*", "*密码重置*", "*reset password*", "*password reset*", "*change password*", "*更改密码*", "*登录*", "*login*", "*sign in*", "*sign-in*", "*证券*", "*券商*", "*securities*"]
  },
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
	config.normalize()
	return config, nil
}

func emptyConfig(path string) *SecurityConfig {
	return &SecurityConfig{
		Allow:          RuleSet{[]string{}, []string{}, []string{}},
		Deny:           RuleSet{[]string{}, []string{}, []string{}},
		SearchKeywords: append([]string(nil), defaultSearchKeywords...),
		path:           path,
	}
}

func (c *SecurityConfig) normalize() {
	for _, set := range []*RuleSet{&c.Allow, &c.Deny} {
		if set.From == nil {
			set.From = []string{}
		}
		if set.To == nil {
			set.To = []string{}
		}
		if set.Subject == nil {
			set.Subject = []string{}
		}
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

func patternsFor(set RuleSet, dimension string) []string {
	switch dimension {
	case "from":
		return set.From
	case "to":
		return set.To
	case "subject":
		return set.Subject
	default:
		return nil
	}
}

func matchRule(dimension, value, pattern string) bool {
	if dimension == "subject" {
		return matchSubject(value, pattern)
	}
	return matchAddress(value, pattern)
}

func matchesAny(set RuleSet, dimension, value string) bool {
	for _, pattern := range patternsFor(set, dimension) {
		if matchRule(dimension, value, pattern) {
			return true
		}
	}
	return false
}

// Allows evaluates deny first, then requires a hit for every configured
// allow dimension. An empty allow dimension means unrestricted.
func (c *SecurityConfig) Allows(from, to, subject string) bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	values := map[string]string{"from": from, "to": to, "subject": subject}
	for _, dimension := range []string{"from", "to", "subject"} {
		if matchesAny(c.Deny, dimension, values[dimension]) {
			return false
		}
	}
	for _, dimension := range []string{"from", "to", "subject"} {
		allow := patternsFor(c.Allow, dimension)
		if len(allow) > 0 && !matchesAny(c.Allow, dimension, values[dimension]) {
			return false
		}
	}
	return true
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
	counts := func(set RuleSet) map[string]int {
		return map[string]int{"from": len(set.From), "to": len(set.To), "subject": len(set.Subject)}
	}
	return map[string]any{"allow": counts(c.Allow), "deny": counts(c.Deny)}
}

func (c *SecurityConfig) AddRule(mode, dimension, value string) (map[string]any, error) {
	return c.changeRule(mode, dimension, value, true)
}

func (c *SecurityConfig) RemoveRule(mode, dimension, value string) (map[string]any, error) {
	return c.changeRule(mode, dimension, value, false)
}

func (c *SecurityConfig) changeRule(mode, dimension, value string, add bool) (map[string]any, error) {
	if mode != "allow" && mode != "deny" {
		return nil, fmt.Errorf("mode must be 'allow' or 'deny'")
	}
	if dimension != "from" && dimension != "to" && dimension != "subject" {
		return nil, fmt.Errorf("dimension must be one of from, to, subject")
	}
	if strings.TrimSpace(value) == "" {
		return nil, fmt.Errorf("value must not be empty")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	set := &c.Allow
	if mode == "deny" {
		set = &c.Deny
	}
	var bucket *[]string
	switch dimension {
	case "from":
		bucket = &set.From
	case "to":
		bucket = &set.To
	default:
		bucket = &set.Subject
	}
	if add {
		found := false
		for _, existing := range *bucket {
			if existing == value {
				found = true
				break
			}
		}
		if !found {
			*bucket = append(*bucket, value)
		}
	} else {
		kept := (*bucket)[:0]
		for _, existing := range *bucket {
			if existing != value {
				kept = append(kept, existing)
			}
		}
		*bucket = kept
	}
	if err := c.persistLocked(); err != nil {
		return nil, err
	}
	return c.summaryLocked(), nil
}

// persistLocked writes the whole config atomically with 0600 permissions.
func (c *SecurityConfig) persistLocked() error {
	c.normalize()
	data, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return fmt.Errorf("encode config: %w", err)
	}
	return atomicWrite(c.path, append(data, '\n'))
}

// ReplaceRules installs rules loaded from the settings store into the live
// config. It deliberately does not write the file: the store owns persistence.
func (c *SecurityConfig) ReplaceRules(allow, deny RuleSet, keywords []string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.Allow = cloneRuleSet(allow)
	c.Deny = cloneRuleSet(deny)
	if len(keywords) > 0 {
		c.SearchKeywords = append([]string(nil), keywords...)
	}
	c.normalize()
}

// RulesSnapshot copies the current rules out under the config lock so callers
// can persist them without holding the lock while they encode.
func (c *SecurityConfig) RulesSnapshot() (RuleSet, RuleSet, []string) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return cloneRuleSet(c.Allow), cloneRuleSet(c.Deny), append([]string(nil), c.SearchKeywords...)
}

func cloneRuleSet(set RuleSet) RuleSet {
	return RuleSet{
		From:    append([]string(nil), set.From...),
		To:      append([]string(nil), set.To...),
		Subject: append([]string(nil), set.Subject...),
	}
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
