package mcpserver

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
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
	markErrors map[string]error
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
	if query.Text == "" {
		// Empty text lists the whole unread mailbox, like the real adapter.
		var ids []string
		byID := map[string]mcpadapter.Message{}
		for _, messages := range f.messages {
			for _, message := range messages {
				if query.AccountID != "" && message.AccountID != query.AccountID {
					continue
				}
				if _, ok := byID[message.ID]; ok {
					continue
				}
				byID[message.ID] = message
				ids = append(ids, message.ID)
			}
		}
		sort.Strings(ids)
		for _, id := range ids {
			result = append(result, byID[id])
		}
		if offset := query.Offset; offset > 0 {
			if offset >= len(result) {
				return nil, nil
			}
			result = result[offset:]
		}
		if limit := query.Limit; limit > 0 && len(result) > limit {
			result = result[:limit]
		}
		return result, nil
	}
	for _, message := range f.messages[query.Text] {
		if query.AccountID != "" && message.AccountID != query.AccountID {
			continue
		}
		result = append(result, message)
	}
	return result, nil
}

func (f *fakeAdapter) GetMeta(_ context.Context, id string) (mcpadapter.MessageMeta, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, messages := range f.messages {
		for _, message := range messages {
			if message.ID != id {
				continue
			}
			return mcpadapter.MessageMeta{
				ID: message.ID, AccountID: message.AccountID, From: message.From,
				To: message.To, Subject: message.Subject,
				ReceivedAt: message.ReceivedAt, ReceivedTime: message.ReceivedTime,
			}, nil
		}
	}
	return mcpadapter.MessageMeta{}, fmt.Errorf("message %q not found", id)
}

func (f *fakeAdapter) GetBody(_ context.Context, id string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.bodies[id], nil
}

func (f *fakeAdapter) MarkRead(_ context.Context, id string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.markErrors[id]; err != nil {
		return err
	}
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
  "allow": [{"from": "*@example.test", "subject": "*verification*"}],
  "deny": [{"subject": "*password*"}],
  "search_keywords": ["code", "otp"]
}`

const openTestConfig = `{
  "allow": [{"from": "*@example.test"}],
  "deny": [],
  "search_keywords": ["code", "otp"]
}`

func TestReadCodeFullFlowDoesNotMarkRead(t *testing.T) {
	fake := newFakeAdapter()
	service := NewService(writeConfig(t, strictTestConfig), fake)
	result, err := service.ReadCode(context.Background(), Principal{TokenID: "reader-1"}, 20, "", "", "", "", 0)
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
	if item.MessageID != "m1" || item.Code != "123456" || item.MarkedRead {
		t.Fatalf("item = %+v", item)
	}
	if len(item.URLs) != 1 || item.URLs[0] != "https://verify.example.test/x" {
		t.Fatalf("urls = %#v", item.URLs)
	}
	syncs, marked := fake.snapshot()
	if syncs != 1 {
		t.Fatalf("syncs = %d, want 1", syncs)
	}
	if len(marked) != 0 {
		t.Fatalf("read_code must not mark read; marked = %#v", marked)
	}
}

func TestReadCodeSyncTimeoutDegradesToStale(t *testing.T) {
	fake := newFakeAdapter()
	fake.syncResult = mcpadapter.SyncResult{Stale: true}
	service := NewService(writeConfig(t, strictTestConfig), fake)
	result, err := service.ReadCode(context.Background(), Principal{TokenID: "reader-1"}, 20, "", "", "", "", 0)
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
	result, err := service.ReadCode(context.Background(), Principal{TokenID: "reader-1"}, 20, "", "", "", "", 0)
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
		if _, err := service.ReadCode(context.Background(), principal, 20, "", "", "", "", 0); err != nil {
			t.Fatal(err)
		}
	}
	if syncs, _ := fake.snapshot(); syncs != 1 {
		t.Fatalf("syncs = %d, want 1 (5s throttle)", syncs)
	}
}

func TestCatchAllAllowReadsMailWithoutVerificationKeywords(t *testing.T) {
	// "***" lets every subject through, so mail without "code" in it must be
	// visible. The default keyword list would have hidden these.
	fake := newFakeAdapter()
	fake.messages["plain"] = []mcpadapter.Message{
		{ID: "p1", AccountID: "acc_test", From: "shop@store.test", To: "me@example.test", Subject: "Weekend sale", ReceivedAt: "2026-12-03T10:00:00+08:00"},
		{ID: "p2", AccountID: "acc_test", From: "bank@bank.test", To: "me@example.test", Subject: "Monthly statement", ReceivedAt: "2026-12-03T09:00:00+08:00"},
	}
	fake.bodies["p1"] = `<p>Up to 50% off everything this weekend.</p>`
	fake.bodies["p2"] = `<p>Your November statement is ready.</p>`

	service := NewService(writeConfig(t, `{
	  "allow": [{"subject": "***"}],
	  "deny": [],
	  "search_keywords": ["code"]
	}`), fake)

	result, err := service.ReadMail(context.Background(), Principal{TokenID: "reader-1"}, 20, "", "", "", "", 0)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]bool{}
	for _, item := range result.Items {
		got[item.MessageID] = true
	}
	if !got["p1"] || !got["p2"] {
		t.Fatalf("read_mail skipped allowed mail: %#v", result.Items)
	}
}

func TestAllowRuleStillLimitsWhenNotCatchAll(t *testing.T) {
	fake := newFakeAdapter()
	fake.messages["plain"] = []mcpadapter.Message{
		{ID: "s1", AccountID: "acc_test", From: "shop@store.test", To: "me@example.test", Subject: "Weekend sale", ReceivedAt: "2026-12-03T10:00:00+08:00"},
	}
	fake.bodies["s1"] = `<p>Up to 50% off.</p>`

	// Only verification subjects are allowed, so unrelated mail stays hidden.
	service := NewService(writeConfig(t, strictTestConfig), fake)
	result, err := service.ReadMail(context.Background(), Principal{TokenID: "reader-1"}, 20, "", "", "", "", 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, item := range result.Items {
		if item.MessageID == "s1" {
			t.Fatalf("mail outside the allow rules leaked: %#v", result.Items)
		}
	}
}

func TestDenyRuleWinsOverCatchAllAllow(t *testing.T) {
	fake := newFakeAdapter()
	fake.messages["plain"] = []mcpadapter.Message{
		{ID: "d1", AccountID: "acc_test", From: "friend@gmail.com", To: "me@example.test", Subject: "Lunch?", ReceivedAt: "2026-12-03T10:00:00+08:00"},
		{ID: "d2", AccountID: "acc_test", From: "friend@example.test", To: "me@example.test", Subject: "Lunch?", ReceivedAt: "2026-12-03T09:00:00+08:00"},
	}
	fake.bodies["d1"] = `<p>Lunch?</p>`
	fake.bodies["d2"] = `<p>Lunch?</p>`

	service := NewService(writeConfig(t, `{
	  "allow": [{"subject": "***"}],
	  "deny": [{"from": "*@gmail.com"}],
	  "search_keywords": ["code"]
	}`), fake)
	result, err := service.ReadMail(context.Background(), Principal{TokenID: "reader-1"}, 20, "", "", "", "", 0)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]bool{}
	for _, item := range result.Items {
		got[item.MessageID] = true
	}
	if got["d1"] {
		t.Fatal("deny rule was ignored for catch-all allow")
	}
	if !got["d2"] {
		t.Fatalf("allowed message missing: %#v", result.Items)
	}
}

func TestLimitCountsAllowedMessagesNotRawScanned(t *testing.T) {
	// Many denied messages must not consume the limit of allowed ones.
	fake := newFakeAdapter()
	fake.messages = map[string][]mcpadapter.Message{}
	fake.messages["plain"] = []mcpadapter.Message{
		{ID: "x1", AccountID: "acc_test", From: "spam@gmail.com", To: "me@example.test", Subject: "spam", ReceivedAt: "2026-12-03T10:00:00+08:00"},
		{ID: "x2", AccountID: "acc_test", From: "spam@gmail.com", To: "me@example.test", Subject: "spam", ReceivedAt: "2026-12-03T09:59:00+08:00"},
		{ID: "x3", AccountID: "acc_test", From: "spam@gmail.com", To: "me@example.test", Subject: "spam", ReceivedAt: "2026-12-03T09:58:00+08:00"},
		{ID: "zz-ok", AccountID: "acc_test", From: "friend@example.test", To: "me@example.test", Subject: "hello", ReceivedAt: "2026-12-03T09:00:00+08:00"},
	}
	fake.bodies["zz-ok"] = `<p>hello</p>`

	service := NewService(writeConfig(t, `{
	  "allow": [{"subject": "***"}],
	  "deny": [{"from": "*@gmail.com"}],
	  "search_keywords": ["code"]
	}`), fake)
	result, err := service.ReadMail(context.Background(), Principal{TokenID: "reader-1"}, 1, "", "", "", "", 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Items) != 1 || result.Items[0].MessageID != "zz-ok" {
		t.Fatalf("items = %#v, want [zz-ok]", result.Items)
	}
}

func TestServiceAndSubjectNarrowing(t *testing.T) {
	newService := func() *MCPService { return NewService(writeConfig(t, openTestConfig), newFakeAdapter()) }
	byService, err := newService().ReadCode(context.Background(), Principal{TokenID: "reader-1"}, 20, "", "verify", "", "", 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(byService.Items) != 1 || byService.Items[0].MessageID != "m1" {
		t.Fatalf("service narrowing = %#v", byService.Items)
	}
	bySubject, err := newService().ReadCode(context.Background(), Principal{TokenID: "reader-1"}, 20, "", "", "Newsletter", "", 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(bySubject.Items) != 1 || bySubject.Items[0].MessageID != "m5" {
		t.Fatalf("subject narrowing = %#v", bySubject.Items)
	}
}

func TestAccountFilterAndListAccounts(t *testing.T) {
	service := NewService(writeConfig(t, strictTestConfig), newFakeAdapter())
	filtered, err := service.ReadCode(context.Background(), Principal{TokenID: "reader-1"}, 20, "other-account", "", "", "", 0)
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

func TestReadCodeSinceAndMaxAgeFilter(t *testing.T) {
	service := NewService(writeConfig(t, openTestConfig), newFakeAdapter())
	bySince, err := service.ReadCode(context.Background(), Principal{TokenID: "reader-1"}, 20, "", "", "", "2026-11-27T08:23:30+08:00", 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(bySince.Items) != 2 || bySince.Items[0].MessageID != "m1" || bySince.Items[1].MessageID != "m3" {
		t.Fatalf("since filter = %#v, want [m1 m3]", bySince.Items)
	}

	fake := newFakeAdapter()
	now := time.Now().UTC()
	fake.messages["code"] = []mcpadapter.Message{
		{ID: "recent", AccountID: "acc_test", From: "alice@example.test", To: "me@example.test", Subject: "Your verification code", ReceivedAt: "Today", ReceivedTime: now.Add(-2 * time.Minute)},
		{ID: "old", AccountID: "acc_test", From: "alice@example.test", To: "me@example.test", Subject: "Your verification code", ReceivedAt: "Yesterday", ReceivedTime: now.Add(-30 * time.Minute)},
	}
	fake.bodies["recent"] = `<p>code 111111</p>`
	fake.bodies["old"] = `<p>code 222222</p>`
	byAge, err := NewService(writeConfig(t, openTestConfig), fake).ReadCode(context.Background(), Principal{TokenID: "reader-1"}, 20, "", "", "", "", 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(byAge.Items) != 1 || byAge.Items[0].MessageID != "recent" {
		t.Fatalf("max_age filter = %#v, want [recent]", byAge.Items)
	}

	if _, err := service.ReadCode(context.Background(), Principal{TokenID: "reader-1"}, 20, "", "", "", "not-a-time", 0); err == nil {
		t.Fatal("invalid since must be rejected")
	}
}

func TestReadMailReturnsBodiesAndNeverMarksRead(t *testing.T) {
	fake := newFakeAdapter()
	service := NewService(writeConfig(t, strictTestConfig), fake)
	result, err := service.ReadMail(context.Background(), Principal{TokenID: "reader-1"}, 20, "", "", "", "", 0)
	if err != nil {
		t.Fatal(err)
	}
	if result.Stale {
		t.Fatal("successful sync must not be stale")
	}
	if len(result.Items) != 2 {
		t.Fatalf("items = %#v, want m1 and m4", result.Items)
	}
	var item *mailItem
	for i := range result.Items {
		if result.Items[i].MessageID == "m2" || result.Items[i].MessageID == "m3" {
			t.Fatalf("security rules were not applied: %#v", result.Items)
		}
		if result.Items[i].MessageID == "m1" {
			item = &result.Items[i]
		}
	}
	if item == nil || !strings.Contains(item.Body, "123456") {
		t.Fatalf("items = %#v, want m1 with its body", result.Items)
	}
	if strings.Contains(item.Body, "alert") {
		t.Fatalf("script content leaked into body: %q", item.Body)
	}
	if len(item.URLs) != 1 || item.URLs[0] != "https://verify.example.test/x" {
		t.Fatalf("urls = %#v", item.URLs)
	}
	_, marked := fake.snapshot()
	if len(marked) != 0 {
		t.Fatalf("read_mail must not mark read; marked = %#v", marked)
	}
}

func TestReadMailReturnsMailWithoutCode(t *testing.T) {
	service := NewService(writeConfig(t, openTestConfig), newFakeAdapter())
	result, err := service.ReadMail(context.Background(), Principal{TokenID: "reader-1"}, 20, "", "", "", "", 0)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, item := range result.Items {
		if item.MessageID == "m4" && item.Body == "nothing to see here" {
			found = true
		}
	}
	if !found {
		t.Fatalf("read_mail should return m4 without a code: %#v", result.Items)
	}
}

func TestReadMailURLCannotUseUnsafeScheme(t *testing.T) {
	fake := newFakeAdapter()
	fake.bodies["m1"] = `<p>Open <a href="javascript:alert(1)">this</a> or https://safe.example.test/x</p>`
	service := NewService(writeConfig(t, openTestConfig), fake)
	result, err := service.ReadMail(context.Background(), Principal{TokenID: "reader-1"}, 20, "", "", "Your verification code", "", 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Items) == 0 {
		t.Fatalf("items = %#v, want at least m1", result.Items)
	}
	found := false
	for _, item := range result.Items {
		for _, url := range item.URLs {
			if !strings.HasPrefix(url, "http://") && !strings.HasPrefix(url, "https://") {
				t.Fatalf("unsafe url returned: %q", url)
			}
		}
		if item.MessageID == "m1" && len(item.URLs) == 1 && item.URLs[0] == "https://safe.example.test/x" {
			found = true
		}
	}
	if !found {
		t.Fatalf("safe url missing from m1: %#v", result.Items)
	}
}

func TestMarkReadMarksAllowedMessage(t *testing.T) {
	fake := newFakeAdapter()
	service := NewService(writeConfig(t, openTestConfig), fake)
	result, err := service.MarkRead(context.Background(), Principal{TokenID: "reader-1"}, []string{"m1"})
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Marked) != 1 || result.Marked[0] != "m1" || len(result.Failed) != 0 {
		t.Fatalf("result = %+v", result)
	}
	_, marked := fake.snapshot()
	if len(marked) != 1 || marked[0] != "m1" {
		t.Fatalf("adapter marked = %#v, want [m1]", marked)
	}
}

func TestMarkReadRejectsDeniedAndMissingMessages(t *testing.T) {
	fake := newFakeAdapter()
	service := NewService(writeConfig(t, strictTestConfig), fake)
	result, err := service.MarkRead(context.Background(), Principal{TokenID: "reader-1"}, []string{"m3", "missing"})
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Marked) != 0 {
		t.Fatalf("denied/missing ids were marked: %#v", result.Marked)
	}
	if len(result.Failed) != 2 {
		t.Fatalf("failed = %#v", result.Failed)
	}
	failed := map[string]string{}
	for _, failure := range result.Failed {
		failed[failure.ID] = failure.Error
	}
	if failed["m3"] != "not allowed by MCP security rules" {
		t.Fatalf("m3 failure = %q", failed["m3"])
	}
	if !strings.Contains(failed["missing"], "not found") {
		t.Fatalf("missing failure = %q", failed["missing"])
	}
	if _, marked := fake.snapshot(); len(marked) != 0 {
		t.Fatalf("MarkRead must not be called for rejected ids; marked = %#v", marked)
	}
	if _, err := service.MarkRead(context.Background(), Principal{TokenID: "reader-1"}, nil); err == nil {
		t.Fatal("empty message_ids must be rejected")
	}
}

func TestMarkReadReportsAdapterFailure(t *testing.T) {
	fake := newFakeAdapter()
	fake.markErrors = map[string]error{"m1": errors.New("boom")}
	service := NewService(writeConfig(t, openTestConfig), fake)
	result, err := service.MarkRead(context.Background(), Principal{TokenID: "reader-1"}, []string{"m1"})
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Marked) != 0 {
		t.Fatalf("marked = %#v", result.Marked)
	}
	if len(result.Failed) != 1 || result.Failed[0].ID != "m1" || result.Failed[0].Error != "boom" {
		t.Fatalf("failed = %#v", result.Failed)
	}
}

func TestToolSpecsIncludeNewToolsAndParameters(t *testing.T) {
	specs := map[string]ToolSpec{}
	for _, spec := range ToolSpecs() {
		specs[spec.Name] = spec
	}
	for _, name := range []string{"read_code", "read_mail", "mark_read"} {
		if _, ok := specs[name]; !ok {
			t.Fatalf("ToolSpecs missing %q", name)
		}
	}
	for _, name := range []string{"read_code", "read_mail"} {
		params := map[string]ToolParam{}
		for _, param := range specs[name].Parameters {
			params[param.Name] = param
		}
		if _, ok := params["since"]; !ok {
			t.Fatalf("%s missing since", name)
		}
		if _, ok := params["max_age_minutes"]; !ok {
			t.Fatalf("%s missing max_age_minutes", name)
		}
	}
	markRead := specs["mark_read"]
	if len(markRead.Parameters) != 1 || !markRead.Parameters[0].Required {
		t.Fatalf("mark_read parameters = %#v", markRead.Parameters)
	}
	param := markRead.Parameters[0]
	if param.Name != "message_ids" || param.Type != "array" || param.Items != "string" {
		t.Fatalf("message_ids param = %#v", param)
	}
	for _, name := range []string{"add_rule", "remove_rule"} {
		params := map[string]ToolParam{}
		for _, parameter := range specs[name].Parameters {
			params[parameter.Name] = parameter
		}
		for _, want := range []string{"mode", "from", "to", "subject"} {
			if _, ok := params[want]; !ok {
				t.Fatalf("%s missing %s", name, want)
			}
		}
		if _, ok := params["dimension"]; ok {
			t.Fatalf("%s still exposes legacy dimension", name)
		}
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
		for _, rule := range []Rule{
			{From: "rule-" + mode + "-from@example.test"},
			{To: "rule-" + mode + "-to@example.test"},
			{Subject: "*" + mode + "-subject*"},
		} {
			if _, err := service.AddRule(reader, mode, rule.From, rule.To, rule.Subject); err == nil {
				t.Fatalf("reader changed %s/%v", mode, rule)
			}
			if _, err := service.AddRule(admin, mode, rule.From, rule.To, rule.Subject); err != nil {
				t.Fatalf("admin could not add %s/%v: %v", mode, rule, err)
			}
			if _, err := service.RemoveRule(admin, mode, rule.From, rule.To, rule.Subject); err != nil {
				t.Fatalf("admin could not remove %s/%v: %v", mode, rule, err)
			}
		}
	}
}
