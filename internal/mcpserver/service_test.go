package mcpserver

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/cristianadrielbraun/gofer/internal/mcpadapter"
)

type fakeAdapter struct {
	mu         sync.Mutex
	messages   map[string][]mcpadapter.Message
	bodies     map[string]string
	accounts   []mcpadapter.Account
	syncResult mcpadapter.SyncResult
	syncErr    error
	syncCalls  int
	marked     []string
}

func newFakeAdapter() *fakeAdapter {
	return &fakeAdapter{
		messages: map[string][]mcpadapter.Message{
			"code": {
				{ID: "m1", AccountID: "acc_test", From: "alice@example.test", To: "me@example.test", Subject: "Your verification code", ReceivedAt: "2026-11-27T08:26:00+08:00"},
				{ID: "m2", AccountID: "acc_test", From: "attacker@evil.test", To: "me@example.test", Subject: "Your verification code", ReceivedAt: "2026-11-27T08:25:00+08:00"},
				{ID: "m3", AccountID: "acc_test", From: "bob@example.test", To: "me@example.test", Subject: "Reset password verification code", ReceivedAt: "2026-11-27T08:24:00+08:00"},
				{ID: "m4", AccountID: "acc_test", From: "carol@example.test", To: "me@example.test", Subject: "Your verification code", ReceivedAt: "2026-11-27T08:23:00+08:00"},
				{ID: "m5", AccountID: "acc_test", From: "dave@example.test", To: "me@example.test", Subject: "Newsletter code 444444", ReceivedAt: "2026-11-27T08:22:00+08:00"},
			},
		},
		bodies: map[string]string{
			"m1": `<p>Your verification code is 123456. Verify at <a href="https://verify.example.test/x">link</a></p><script>alert(1)</script>`,
			"m2": `<p>code 222222</p>`,
			"m3": `<p>code 333333</p>`,
			"m4": `<p>nothing to see here</p>`,
			"m5": `<p>code 444444</p>`,
		},
		accounts: []mcpadapter.Account{{ID: "acc_test", Email: "me@example.test"}},
	}
}

func (f *fakeAdapter) SearchUnread(_ context.Context, query mcpadapter.SearchQuery) ([]mcpadapter.Message, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var result []mcpadapter.Message
	for _, message := range f.messages[query.Text] {
		if query.AccountID != "" && message.AccountID != query.AccountID {
			continue
		}
		result = append(result, message)
	}
	return result, nil
}

func (f *fakeAdapter) GetBody(_ context.Context, id string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.bodies[id], nil
}

func (f *fakeAdapter) MarkRead(_ context.Context, id string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.marked = append(f.marked, id)
	return nil
}

func (f *fakeAdapter) ListAccounts(context.Context) ([]mcpadapter.Account, error) {
	return append([]mcpadapter.Account(nil), f.accounts...), nil
}

func (f *fakeAdapter) TriggerSync(context.Context, time.Duration) (mcpadapter.SyncResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.syncCalls++
	return f.syncResult, f.syncErr
}

func (f *fakeAdapter) snapshot() (syncs int, marked []string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.syncCalls, append([]string(nil), f.marked...)
}

const strictTestConfig = `{
  "allow": {"from": ["*@example.test"], "to": [], "subject": ["*verification*"]},
  "deny": {"from": [], "to": [], "subject": ["*password*"]},
  "search_keywords": ["code", "otp"]
}`

const openTestConfig = `{
  "allow": {"from": ["*@example.test"], "to": [], "subject": []},
  "deny": {"from": [], "to": [], "subject": []},
  "search_keywords": ["code", "otp"]
}`

func TestReadCodeFullFlowOnlyMarksReturnedItems(t *testing.T) {
	fake := newFakeAdapter()
	service := NewService(writeConfig(t, strictTestConfig), fake)
	result, err := service.ReadCode(context.Background(), Principal{TokenID: "reader-1"}, 20, "", "", "")
	if err != nil {
		t.Fatal(err)
	}
	if result.Stale {
		t.Fatal("successful sync must not be stale")
	}
	if len(result.Items) != 1 {
		t.Fatalf("items = %#v, want only m1", result.Items)
	}
	item := result.Items[0]
	if item.MessageID != "m1" || item.Code != "123456" || !item.MarkedRead {
		t.Fatalf("item = %+v", item)
	}
	if len(item.URLs) != 1 || item.URLs[0] != "https://verify.example.test/x" {
		t.Fatalf("urls = %#v", item.URLs)
	}
	syncs, marked := fake.snapshot()
	if syncs != 1 {
		t.Fatalf("syncs = %d, want 1", syncs)
	}
	if len(marked) != 1 || marked[0] != "m1" {
		t.Fatalf("marked read = %#v, want [m1]", marked)
	}
}

func TestReadCodeSyncTimeoutDegradesToStale(t *testing.T) {
	fake := newFakeAdapter()
	fake.syncResult = mcpadapter.SyncResult{Stale: true}
	service := NewService(writeConfig(t, strictTestConfig), fake)
	result, err := service.ReadCode(context.Background(), Principal{TokenID: "reader-1"}, 20, "", "", "")
	if err != nil {
		t.Fatal(err)
	}
	if !result.Stale {
		t.Fatal("sync timeout must set stale=true")
	}
	if len(result.Items) != 1 || result.Items[0].MessageID != "m1" {
		t.Fatalf("current data must still be read: %#v", result.Items)
	}
}

func TestSyncErrorAlsoDegradesToStale(t *testing.T) {
	fake := newFakeAdapter()
	fake.syncErr = errors.New("sync unavailable")
	service := NewService(writeConfig(t, strictTestConfig), fake)
	result, err := service.ReadCode(context.Background(), Principal{TokenID: "reader-1"}, 20, "", "", "")
	if err != nil {
		t.Fatal(err)
	}
	if !result.Stale || len(result.Items) != 1 {
		t.Fatalf("sync error result = %+v", result)
	}
}

func TestSyncIsThrottledPerToken(t *testing.T) {
	fake := newFakeAdapter()
	service := NewService(writeConfig(t, strictTestConfig), fake)
	principal := Principal{TokenID: "reader-1"}
	for i := 0; i < 2; i++ {
		if _, err := service.ReadCode(context.Background(), principal, 20, "", "", ""); err != nil {
			t.Fatal(err)
		}
	}
	if syncs, _ := fake.snapshot(); syncs != 1 {
		t.Fatalf("syncs = %d, want 1 (5s throttle)", syncs)
	}
}

func TestServiceAndSubjectNarrowing(t *testing.T) {
	newService := func() *MCPService { return NewService(writeConfig(t, openTestConfig), newFakeAdapter()) }
	byService, err := newService().ReadCode(context.Background(), Principal{TokenID: "reader-1"}, 20, "", "verify", "")
	if err != nil {
		t.Fatal(err)
	}
	if len(byService.Items) != 1 || byService.Items[0].MessageID != "m1" {
		t.Fatalf("service narrowing = %#v", byService.Items)
	}
	bySubject, err := newService().ReadCode(context.Background(), Principal{TokenID: "reader-1"}, 20, "", "", "Newsletter")
	if err != nil {
		t.Fatal(err)
	}
	if len(bySubject.Items) != 1 || bySubject.Items[0].MessageID != "m5" {
		t.Fatalf("subject narrowing = %#v", bySubject.Items)
	}
}

func TestAccountFilterAndListAccounts(t *testing.T) {
	service := NewService(writeConfig(t, strictTestConfig), newFakeAdapter())
	filtered, err := service.ReadCode(context.Background(), Principal{TokenID: "reader-1"}, 20, "other-account", "", "")
	if err != nil {
		t.Fatal(err)
	}
	if len(filtered.Items) != 0 {
		t.Fatalf("account filter returned %#v", filtered.Items)
	}
	accounts, err := service.ListAccounts(context.Background(), Principal{TokenID: "reader-1"})
	if err != nil || len(accounts) != 1 || accounts[0].ID != "acc_test" {
		t.Fatalf("list accounts = %#v, err = %v", accounts, err)
	}
}

func TestTokenPermissionAndAllRuleDimensions(t *testing.T) {
	verifier := &tokenVerifier{adminToken: "admin-secret", readTokens: []string{"read-secret"}}
	admin, ok := verifier.verify("admin-secret")
	if !ok || !admin.IsAdmin {
		t.Fatal("admin token not recognized")
	}
	reader, ok := verifier.verify("read-secret")
	if !ok || reader.IsAdmin {
		t.Fatal("read token must be read-only")
	}
	if _, ok := verifier.verify("wrong-secret"); ok {
		t.Fatal("unknown token accepted")
	}
	service := NewService(writeConfig(t, openTestConfig), newFakeAdapter())
	for _, mode := range []string{"allow", "deny"} {
		for _, dimension := range []string{"from", "to", "subject"} {
			value := "rule-" + mode + "-" + dimension
			if _, err := service.AddRule(reader, mode, dimension, value); err == nil {
				t.Fatalf("reader changed %s/%s", mode, dimension)
			}
			if _, err := service.AddRule(admin, mode, dimension, value); err != nil {
				t.Fatalf("admin could not add %s/%s: %v", mode, dimension, err)
			}
			if _, err := service.RemoveRule(admin, mode, dimension, value); err != nil {
				t.Fatalf("admin could not remove %s/%s: %v", mode, dimension, err)
			}
		}
	}
}
