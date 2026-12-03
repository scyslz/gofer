package mcpserver

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/cristianadrielbraun/gofer/internal/mcpadapter"
)

const syncThrottle = 5 * time.Second

// Adapter is the in-process data boundary. The HTTP-free implementation lives
// in internal/mcpadapter; tests substitute a small fake.
type Adapter interface {
	SearchUnread(ctx context.Context, query mcpadapter.SearchQuery) ([]mcpadapter.Message, error)
	GetMeta(ctx context.Context, id string) (mcpadapter.MessageMeta, error)
	GetBody(ctx context.Context, id string) (string, error)
	MarkRead(ctx context.Context, id string) error
	ListAccounts(ctx context.Context) ([]mcpadapter.Account, error)
	TriggerSync(ctx context.Context, timeout time.Duration) (mcpadapter.SyncResult, error)
}

type Principal struct {
	IsAdmin bool
	TokenID string
}

type codeItem struct {
	MessageID  string   `json:"message_id"`
	AccountID  string   `json:"account_id"`
	From       string   `json:"from"`
	Subject    string   `json:"subject"`
	ReceivedAt string   `json:"received_at"`
	Code       string   `json:"code"`
	URLs       []string `json:"urls"`
	MarkedRead bool     `json:"marked_read"`
}

type readCodeResult struct {
	Stale bool       `json:"stale"`
	Items []codeItem `json:"items"`
}

type mailItem struct {
	MessageID  string   `json:"message_id"`
	AccountID  string   `json:"account_id"`
	From       string   `json:"from"`
	Subject    string   `json:"subject"`
	ReceivedAt string   `json:"received_at"`
	Body       string   `json:"body"`
	URLs       []string `json:"urls"`
}

type readMailResult struct {
	Stale bool       `json:"stale"`
	Items []mailItem `json:"items"`
}

type markReadFailure struct {
	ID    string `json:"id"`
	Error string `json:"error"`
}

type markReadResult struct {
	Marked []string          `json:"marked"`
	Failed []markReadFailure `json:"failed"`
}

// receivedWindow is the intersection of an absolute since time and a relative
// max-age cutoff. It is inactive when both are empty, keeping old calls
// unfiltered.
type receivedWindow struct {
	since  time.Time
	active bool
}

func parseReceivedWindow(since string, maxAgeMinutes float64) (receivedWindow, error) {
	var window receivedWindow
	if value := strings.TrimSpace(since); value != "" {
		parsed, err := time.Parse(time.RFC3339, value)
		if err != nil {
			return window, fmt.Errorf("invalid since %q: use RFC3339, e.g. 2026-11-27T08:00:00+08:00", since)
		}
		window.since = parsed
		window.active = true
	}
	if maxAgeMinutes > 0 {
		cutoff := time.Now().Add(-time.Duration(maxAgeMinutes * float64(time.Minute)))
		if !window.active || cutoff.After(window.since) {
			window.since = cutoff
		}
		window.active = true
	}
	return window, nil
}

func parseReceivedAt(value string) (time.Time, bool) {
	value = strings.TrimSpace(value)
	if value == "" {
		return time.Time{}, false
	}
	for _, layout := range []string{time.RFC3339Nano, time.RFC3339, "2006-01-02 15:04:05", "2006-01-02"} {
		if parsed, err := time.Parse(layout, value); err == nil {
			return parsed, true
		}
	}
	return time.Time{}, false
}

func (w receivedWindow) allows(receivedAt string, receivedTime time.Time) bool {
	if !w.active {
		return true
	}
	parsed := receivedTime
	if parsed.IsZero() {
		var ok bool
		parsed, ok = parseReceivedAt(receivedAt)
		if !ok {
			return false
		}
	}
	return !parsed.Before(w.since)
}

type accountEntry struct {
	ID    string `json:"id"`
	Email string `json:"email"`
}

type syncState struct {
	stale bool
	at    time.Time
}

type MCPService struct {
	security  *SecurityConfig
	adapter   Adapter
	mu        sync.Mutex
	syncCache map[string]syncState
	syncTTL   time.Duration
}

func NewService(security *SecurityConfig, adapter Adapter) *MCPService {
	return &MCPService{
		security:  security,
		adapter:   adapter,
		syncCache: map[string]syncState{},
		syncTTL:   syncThrottle,
	}
}

func clampLimit(value int) int {
	if value < 1 {
		return 1
	}
	if value > 100 {
		return 100
	}
	return value
}

func (s *MCPService) forceSyncThrottled(ctx context.Context, tokenID string) bool {
	s.mu.Lock()
	if state, ok := s.syncCache[tokenID]; ok && time.Since(state.at) < s.syncTTL {
		s.mu.Unlock()
		return state.stale
	}
	s.mu.Unlock()

	result, err := s.adapter.TriggerSync(ctx, mcpadapter.DefaultSyncTimeout)
	stale := err != nil || result.Stale
	s.mu.Lock()
	s.syncCache[tokenID] = syncState{stale: stale, at: time.Now()}
	s.mu.Unlock()
	return stale
}

// scanPageSize is how many unread messages one adapter call returns while the
// service walks the mailbox.
const scanPageSize = 100

// maxScanMessages bounds that walk so a mailbox full of denied or code-free
// mail cannot make a single tool call hang.
const maxScanMessages = 300

// scanHits walks mail newest first and applies the MCP security rules plus the
// per-call locator and time filters. The rules decide what is visible, not a
// keyword list: deny wins, and when at least one allow rule exists a message
// must match an allow rule. Only messages that pass reach visit, and visit
// returns true once the caller has collected enough items. includeRead widens
// the walk from unread mail to mail in every read state.
func (s *MCPService) scanHits(
	ctx context.Context, accountID, subjectContains string,
	window receivedWindow, includeRead bool, visit func(mcpadapter.Message) bool,
) {
	seen := map[string]bool{}
	scanned := 0
	for page := 0; scanned < maxScanMessages; page++ {
		messages, err := s.adapter.SearchUnread(ctx, mcpadapter.SearchQuery{
			AccountID: accountID, Limit: scanPageSize, Offset: page * scanPageSize,
			IncludeRead: includeRead,
		})
		if err != nil {
			return
		}
		for _, message := range messages {
			if message.ID == "" || seen[message.ID] {
				continue
			}
			seen[message.ID] = true
			scanned++
			if !s.security.Allows(message.From, message.To, message.Subject) {
				continue
			}
			if subjectContains != "" && !strings.Contains(strings.ToLower(message.Subject), strings.ToLower(subjectContains)) {
				continue
			}
			if !window.allows(message.ReceivedAt, message.ReceivedTime) {
				continue
			}
			if visit(message) {
				return
			}
		}
		if len(messages) < scanPageSize {
			return
		}
	}
}

// ReadCode runs sync -> search -> security filter -> locator filter -> time
// filter -> body -> extraction, in that order. It never changes read state:
// the AI calls mark_read after it has actually used a code or link. Every hit
// is returned at once; the AI decides which is newest or a resend.
func (s *MCPService) ReadCode(
	ctx context.Context, principal Principal, limit int,
	accountID, serviceName, subjectContains string,
	since string, maxAgeMinutes float64, includeRead bool,
) (readCodeResult, error) {
	window, err := parseReceivedWindow(since, maxAgeMinutes)
	if err != nil {
		return readCodeResult{}, err
	}
	result := readCodeResult{Items: []codeItem{}}
	result.Stale = s.forceSyncThrottled(ctx, principal.TokenID)
	cap := clampLimit(limit)
	s.scanHits(ctx, accountID, subjectContains, window, includeRead, func(hit mcpadapter.Message) bool {
		body, err := s.adapter.GetBody(ctx, hit.ID)
		if err != nil {
			return false
		}
		text := htmlToText(body)
		if serviceName != "" {
			needle := strings.ToLower(serviceName)
			if !strings.Contains(strings.ToLower(hit.Subject), needle) && !strings.Contains(strings.ToLower(text), needle) {
				return false
			}
		}
		code := extractCode(text)
		urls := extractURLs(text, body)
		if code == "" && len(urls) == 0 {
			return false
		}
		result.Items = append(result.Items, codeItem{
			MessageID: hit.ID, AccountID: hit.AccountID,
			From: hit.From, Subject: hit.Subject, ReceivedAt: hit.ReceivedAt,
			Code: code, URLs: urls, MarkedRead: false,
		})
		return len(result.Items) >= cap
	})
	return result, nil
}

// ReadMail is the fallback when read_code finds nothing: it returns plain-text
// bodies and safe links for the matching messages. It never extracts codes and
// never marks messages read.
func (s *MCPService) ReadMail(
	ctx context.Context, principal Principal, limit int,
	accountID, serviceName, subjectContains string,
	since string, maxAgeMinutes float64, includeRead bool,
) (readMailResult, error) {
	window, err := parseReceivedWindow(since, maxAgeMinutes)
	if err != nil {
		return readMailResult{}, err
	}
	result := readMailResult{Items: []mailItem{}}
	result.Stale = s.forceSyncThrottled(ctx, principal.TokenID)
	cap := clampLimit(limit)
	s.scanHits(ctx, accountID, subjectContains, window, includeRead, func(hit mcpadapter.Message) bool {
		body, err := s.adapter.GetBody(ctx, hit.ID)
		if err != nil {
			return false
		}
		text := htmlToText(body)
		if serviceName != "" {
			needle := strings.ToLower(serviceName)
			if !strings.Contains(strings.ToLower(hit.Subject), needle) && !strings.Contains(strings.ToLower(text), needle) {
				return false
			}
		}
		urls := extractURLs(text, body)
		if urls == nil {
			urls = []string{}
		}
		result.Items = append(result.Items, mailItem{
			MessageID: hit.ID, AccountID: hit.AccountID,
			From: hit.From, Subject: hit.Subject, ReceivedAt: hit.ReceivedAt,
			Body: truncateRunes(text, maxReadMailChars),
			URLs: urls,
		})
		return len(result.Items) >= cap
	})
	return result, nil
}

const maxReadMailChars = 4000

func truncateRunes(text string, limit int) string {
	if limit <= 0 {
		return ""
	}
	runes := []rune(text)
	if len(runes) <= limit {
		return text
	}
	return string(runes[:limit])
}

// MarkRead marks the given messages read, but only when their metadata passes
// the same security rules as reads. It is deliberately a separate call: the
// server cannot know whether a code or link was used successfully, so the
// caller decides after success. Marking an already-read message is a no-op.
func (s *MCPService) MarkRead(ctx context.Context, _ Principal, ids []string) (markReadResult, error) {
	if len(ids) == 0 {
		return markReadResult{}, fmt.Errorf("message_ids is required")
	}
	if len(ids) > 100 {
		return markReadResult{}, fmt.Errorf("message_ids accepts at most 100 ids")
	}
	result := markReadResult{Marked: []string{}, Failed: []markReadFailure{}}
	seen := map[string]bool{}
	for _, id := range ids {
		id = strings.TrimSpace(id)
		if id == "" || seen[id] {
			continue
		}
		seen[id] = true
		meta, err := s.adapter.GetMeta(ctx, id)
		if err != nil {
			result.Failed = append(result.Failed, markReadFailure{ID: id, Error: err.Error()})
			continue
		}
		if !s.security.Allows(meta.From, meta.To, meta.Subject) {
			result.Failed = append(result.Failed, markReadFailure{ID: id, Error: "not allowed by MCP security rules"})
			continue
		}
		if err := s.adapter.MarkRead(ctx, id); err != nil {
			result.Failed = append(result.Failed, markReadFailure{ID: id, Error: err.Error()})
			continue
		}
		result.Marked = append(result.Marked, id)
	}
	if len(result.Marked) == 0 && len(result.Failed) == 0 {
		return markReadResult{}, fmt.Errorf("message_ids is required")
	}
	return result, nil
}

func (s *MCPService) ListAccounts(ctx context.Context, _ Principal) ([]accountEntry, error) {
	accounts, err := s.adapter.ListAccounts(ctx)
	if err != nil {
		return nil, err
	}
	result := make([]accountEntry, 0, len(accounts))
	for _, account := range accounts {
		result = append(result, accountEntry{ID: account.ID, Email: account.Email})
	}
	return result, nil
}

func requireAdmin(principal Principal) error {
	if !principal.IsAdmin {
		return fmt.Errorf("this operation requires an administrator token")
	}
	return nil
}

func (s *MCPService) AddRule(principal Principal, mode, from, to, subject string) (map[string]any, error) {
	if err := requireAdmin(principal); err != nil {
		return nil, err
	}
	return s.security.AddRule(mode, from, to, subject)
}

func (s *MCPService) RemoveRule(principal Principal, mode, from, to, subject string) (map[string]any, error) {
	if err := requireAdmin(principal); err != nil {
		return nil, err
	}
	return s.security.RemoveRule(mode, from, to, subject)
}
