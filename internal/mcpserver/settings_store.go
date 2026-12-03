package mcpserver

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"strings"
	"sync"
	"time"

	"github.com/cristianadrielbraun/gofer/internal/storage"
)

// SettingsKey is the app_settings row holding the whole MCP configuration.
// It is instance-wide: one row, owned by the instance owner, no schema change.
const SettingsKey = "mcp.settings"

const tokenPrefixMarker = "gfm_"

// TokenRecord is what is stored. Hash is an HMAC of the token with Gofer's
// instance secret; the plaintext is never written to the database or logged.
type TokenRecord struct {
	ID         string     `json:"id"`
	Name       string     `json:"name"`
	Prefix     string     `json:"prefix"`
	Hash       string     `json:"hash"`
	Admin      bool       `json:"admin,omitempty"`
	CreatedAt  time.Time  `json:"created_at"`
	LastUsedAt *time.Time `json:"last_used_at,omitempty"`
	Revoked    bool       `json:"revoked,omitempty"`
}

// TokenView is the safe projection the UI renders: no hash, no plaintext.
type TokenView struct {
	ID         string
	Name       string
	Prefix     string
	Admin      bool
	CreatedAt  string
	LastUsedAt string
	Revoked    bool
}

func tokenView(record TokenRecord) TokenView {
	view := TokenView{
		ID: record.ID, Name: record.Name, Prefix: record.Prefix,
		Admin: record.Admin, Revoked: record.Revoked,
		CreatedAt: record.CreatedAt.Format(time.RFC3339),
	}
	if record.LastUsedAt != nil {
		view.LastUsedAt = record.LastUsedAt.Format(time.RFC3339)
	}
	return view
}

// SettingsSnapshot is the read-only view handed to the settings page.
type SettingsSnapshot struct {
	Enabled  bool
	Allow    []Rule
	Deny     []Rule
	Keywords []string
	Tokens   []TokenView
}

// persistedSettings keeps ruleListJSON so a database row written by an older
// Gofer (dimension maps) still loads and is saved back as rule arrays.
type persistedSettings struct {
	Allow          ruleListJSON  `json:"allow"`
	Deny           ruleListJSON  `json:"deny"`
	SearchKeywords []string      `json:"search_keywords,omitempty"`
	Enabled        bool          `json:"enabled"`
	Tokens         []TokenRecord `json:"tokens"`
}

// SettingsStore is the single source of truth for MCP rules and tokens. It
// reads and writes the existing app_settings table, and shares its live
// SecurityConfig pointer with the running MCP service, so a change made in the
// Web UI takes effect on the next tool call without a restart.
type SettingsStore struct {
	db        *storage.DB
	userID    string
	secretKey []byte
	dataDir   string
	config    *SecurityConfig

	mu      sync.Mutex
	enabled bool
	tokens  []TokenRecord
}

// NewSettingsStore loads the instance settings from the database. A missing
// row is seeded once from the on-disk config/token files, so older installs
// keep their rules and tokens when they first open the new settings page.
func NewSettingsStore(ctx context.Context, db *storage.DB, secretKey []byte, userID, dataDir string) (*SettingsStore, error) {
	if db == nil {
		return nil, fmt.Errorf("MCP settings store needs a database")
	}
	if strings.TrimSpace(userID) == "" {
		userID = "default"
	}
	security, err := loadSecurityConfig(configPathFor(dataDir))
	if err != nil {
		return nil, err
	}
	store := &SettingsStore{
		db: db, userID: userID, secretKey: append([]byte(nil), secretKey...),
		dataDir: dataDir, config: security, enabled: true, tokens: []TokenRecord{},
	}
	raw, err := db.GetSetting(ctx, userID, SettingsKey)
	if err != nil {
		return nil, fmt.Errorf("load MCP settings: %w", err)
	}
	if strings.TrimSpace(raw) == "" {
		store.seedFromFile()
		if err := store.persistLocked(ctx); err != nil {
			return nil, err
		}
		return store, nil
	}
	var saved persistedSettings
	if err := json.Unmarshal([]byte(raw), &saved); err != nil {
		return nil, fmt.Errorf("invalid MCP settings JSON: %w", err)
	}
	security.ReplaceRules([]Rule(saved.Allow), []Rule(saved.Deny), saved.SearchKeywords)
	store.enabled = saved.Enabled
	if saved.Tokens != nil {
		store.tokens = saved.Tokens
	}
	// Migrate stored rules that were written before same-from/to rules were
	// merged. Writing once keeps later reads cheap; the log says only how many
	// duplicates went away, never the rules themselves.
	if removed := mergedAway([]Rule(saved.Allow), []Rule(saved.Deny)); removed > 0 {
		if err := store.persistLocked(ctx); err != nil {
			return nil, err
		}
		log.Printf("mcp: merged %d duplicate rules", removed)
	}
	return store, nil
}

// mergedAway counts rules the merge folds away across both modes.
func mergedAway(allow, deny []Rule) int {
	mergedAllow, mergedDeny := normalizeRuleSets(allow, deny)
	removed := (len(allow) - len(mergedAllow)) + (len(deny) - len(mergedDeny))
	if removed < 0 {
		return 0
	}
	return removed
}

func (s *SettingsStore) seedFromFile() {
	for _, token := range readTokensFor(s.dataDir) {
		s.tokens = append(s.tokens, s.newRecord("Imported token", token, false))
	}
	if admin := adminTokenFromEnv(); admin != "" {
		s.tokens = append(s.tokens, s.newRecord("Administrator token", admin, true))
	}
}

func (s *SettingsStore) newRecord(name, plaintext string, admin bool) TokenRecord {
	now := time.Now().UTC()
	return TokenRecord{
		ID: tokenID(plaintext), Name: name, Prefix: maskedPrefix(plaintext),
		Hash: s.hashToken(plaintext), Admin: admin, CreatedAt: now,
	}
}

// Security returns the live config shared with the MCP service.
func (s *SettingsStore) Security() *SecurityConfig { return s.config }

func (s *SettingsStore) hashToken(token string) string {
	mac := hmac.New(sha256.New, s.secretKey)
	_, _ = mac.Write([]byte(token))
	return hex.EncodeToString(mac.Sum(nil))
}

func maskedPrefix(token string) string {
	if len(token) > len(tokenPrefixMarker)+8 {
		return token[:len(tokenPrefixMarker)+8] + "…"
	}
	return tokenPrefixMarker + "…"
}

// Verify checks a bearer token against the stored hashes. It is used by the
// live MCP endpoint, so a revoked token or the enabled switch applies at once.
func (s *SettingsStore) Verify(token string) (Principal, bool) {
	if token == "" {
		return Principal{}, false
	}
	hash := s.hashToken(token)
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.enabled {
		return Principal{}, false
	}
	for index := range s.tokens {
		record := &s.tokens[index]
		if record.Revoked || record.Hash == "" {
			continue
		}
		if subtle.ConstantTimeCompare([]byte(record.Hash), []byte(hash)) != 1 {
			continue
		}
		now := time.Now().UTC()
		if record.LastUsedAt == nil || now.Sub(*record.LastUsedAt) > time.Minute {
			record.LastUsedAt = &now
			// A best-effort write keeps "last used" useful; tokens are never logged.
			if err := s.persistLocked(context.Background()); err != nil {
				_ = err
			}
		}
		return Principal{IsAdmin: record.Admin, TokenID: record.ID}, true
	}
	// The environment admin token stays valid even if the database was seeded
	// before it was set, as documented in the MCP README.
	if admin := adminTokenFromEnv(); admin != "" && subtle.ConstantTimeCompare([]byte(token), []byte(admin)) == 1 {
		return Principal{IsAdmin: true, TokenID: tokenID(admin)}, true
	}
	return Principal{}, false
}

// Snapshot returns only what the settings page may display.
func (s *SettingsStore) Snapshot() SettingsSnapshot {
	allow, deny, keywords := s.config.RulesSnapshot()
	s.mu.Lock()
	defer s.mu.Unlock()
	tokens := make([]TokenView, 0, len(s.tokens))
	for _, record := range s.tokens {
		tokens = append(tokens, tokenView(record))
	}
	return SettingsSnapshot{
		Enabled: s.enabled,
		Allow:   allow, Deny: deny, Keywords: keywords, Tokens: tokens,
	}
}

// AddRule and RemoveRule go through SecurityConfig, the same code the MCP
// add_rule/remove_rule tools use, so the UI and the tools cannot drift apart.
func (s *SettingsStore) AddRule(ctx context.Context, mode, from, to, subject string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.config.AddRule(mode, from, to, subject); err != nil {
		return err
	}
	return s.persistLocked(ctx)
}

func (s *SettingsStore) RemoveRule(ctx context.Context, mode, from, to, subject string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.config.RemoveRule(mode, from, to, subject); err != nil {
		return err
	}
	return s.persistLocked(ctx)
}

// UpdateRule edits one rule in place and persists the whole settings row.
func (s *SettingsStore) UpdateRule(ctx context.Context, mode, oldFrom, oldTo, oldSubject, newFrom, newTo, newSubject string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.config.UpdateRule(mode, oldFrom, oldTo, oldSubject, newFrom, newTo, newSubject); err != nil {
		return err
	}
	return s.persistLocked(ctx)
}

// CreateToken returns the plaintext exactly once. The caller must show it to
// the person who created the token; nothing else keeps the plaintext.
func (s *SettingsStore) CreateToken(ctx context.Context, name string, admin bool) (string, TokenView, error) {
	raw := make([]byte, 24)
	if _, err := io.ReadFull(rand.Reader, raw); err != nil {
		return "", TokenView{}, fmt.Errorf("generate MCP token: %w", err)
	}
	plaintext := tokenPrefixMarker + base64.RawURLEncoding.EncodeToString(raw)
	s.mu.Lock()
	defer s.mu.Unlock()
	record := s.newRecord(name, plaintext, admin)
	s.tokens = append(s.tokens, record)
	if err := s.persistLocked(ctx); err != nil {
		return "", TokenView{}, err
	}
	return plaintext, tokenView(record), nil
}

// RevokeToken disables a token immediately and drops its hash.
func (s *SettingsStore) RevokeToken(ctx context.Context, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	found := false
	for index := range s.tokens {
		if s.tokens[index].ID != id {
			continue
		}
		s.tokens[index].Revoked = true
		s.tokens[index].Hash = ""
		found = true
	}
	if !found {
		return fmt.Errorf("unknown MCP token")
	}
	return s.persistLocked(ctx)
}

// SetEnabled turns the MCP endpoint on or off without restarting Gofer.
func (s *SettingsStore) SetEnabled(ctx context.Context, enabled bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.enabled = enabled
	return s.persistLocked(ctx)
}

// persistLocked is called with s.mu held. The config has its own lock, so
// reading a rules snapshot here cannot deadlock with rule changes.
func (s *SettingsStore) persistLocked(ctx context.Context) error {
	allow, deny, keywords := s.config.RulesSnapshot()
	data, err := json.Marshal(persistedSettings{
		Allow: allow, Deny: deny, SearchKeywords: keywords,
		Enabled: s.enabled, Tokens: s.tokens,
	})
	if err != nil {
		return fmt.Errorf("encode MCP settings: %w", err)
	}
	if err := s.db.SetSetting(ctx, s.userID, SettingsKey, string(data)); err != nil {
		return fmt.Errorf("save MCP settings: %w", err)
	}
	return nil
}
