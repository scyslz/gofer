package mcpserver

import (
	"context"
	"fmt"
	"sort"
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

func (s *MCPService) collectHits(ctx context.Context, accountID string, limit int) []mcpadapter.Message {
	seen := map[string]bool{}
	var hits []mcpadapter.Message
	for _, keyword := range s.security.Keywords() {
		messages, err := s.adapter.SearchUnread(ctx, mcpadapter.SearchQuery{
			Text: keyword, AccountID: accountID, Limit: limit,
		})
		if err != nil {
			continue
		}
		for _, message := range messages {
			if message.ID == "" || seen[message.ID] {
				continue
			}
			hits = append(hits, message)
			seen[message.ID] = true
		}
		if len(hits) > 0 {
			break
		}
	}
	sort.SliceStable(hits, func(i, j int) bool { return hits[i].ReceivedAt > hits[j].ReceivedAt })
	if len(hits) > limit {
		hits = hits[:limit]
	}
	return hits
}

// ReadCode runs sync -> search -> security filter -> locator filter -> body ->
// extraction -> mark-read, in that order. Every hit is returned at once; the
// AI decides which is newest or a resend.
func (s *MCPService) ReadCode(
	ctx context.Context, principal Principal, limit int,
	accountID, serviceName, subjectContains string,
) (readCodeResult, error) {
	result := readCodeResult{Items: []codeItem{}}
	result.Stale = s.forceSyncThrottled(ctx, principal.TokenID)
	cap := clampLimit(limit)
	for _, hit := range s.collectHits(ctx, accountID, cap) {
		if !s.security.Allows(hit.From, hit.To, hit.Subject) {
			continue
		}
		if subjectContains != "" && !strings.Contains(strings.ToLower(hit.Subject), strings.ToLower(subjectContains)) {
			continue
		}
		body, err := s.adapter.GetBody(ctx, hit.ID)
		if err != nil {
			continue
		}
		text := htmlToText(body)
		if serviceName != "" {
			needle := strings.ToLower(serviceName)
			if !strings.Contains(strings.ToLower(hit.Subject), needle) && !strings.Contains(strings.ToLower(text), needle) {
				continue
			}
		}
		code := extractCode(text)
		urls := extractURLs(text, body)
		if code == "" && len(urls) == 0 {
			continue
		}
		marked := s.adapter.MarkRead(ctx, hit.ID) == nil
		result.Items = append(result.Items, codeItem{
			MessageID: hit.ID, AccountID: hit.AccountID,
			From: hit.From, Subject: hit.Subject, ReceivedAt: hit.ReceivedAt,
			Code: code, URLs: urls, MarkedRead: marked,
		})
		if len(result.Items) >= cap {
			break
		}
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

func (s *MCPService) AddRule(principal Principal, mode, dimension, value string) (map[string]any, error) {
	if err := requireAdmin(principal); err != nil {
		return nil, err
	}
	return s.security.AddRule(mode, dimension, value)
}

func (s *MCPService) RemoveRule(principal Principal, mode, dimension, value string) (map[string]any, error) {
	if err := requireAdmin(principal); err != nil {
		return nil, err
	}
	return s.security.RemoveRule(mode, dimension, value)
}
