package mcpadapter

import (
	"context"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/cristianadrielbraun/gofer/internal/mail"
	"github.com/cristianadrielbraun/gofer/internal/storage"
)

type fakeHooks struct {
	db    *storage.DB
	mu    sync.Mutex
	wakes int
}

func (f *fakeHooks) SignalMutationWake() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.wakes++
}

func (f *fakeHooks) WithUserDBForMCP(_ context.Context, _ string, fn func(*storage.DB) error) error {
	return fn(f.db)
}

func (f *fakeHooks) wakeCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.wakes
}

type fakeSyncer struct {
	events  *mail.EventBus
	runID   string
	started bool
}

func (f *fakeSyncer) SyncAccounts(context.Context, string, []string) (string, bool) {
	return f.runID, f.started
}

func (f *fakeSyncer) Events() *mail.EventBus { return f.events }

func newAdapterFixture(t *testing.T) (*Adapter, *fakeHooks, *fakeSyncer, *storage.DB) {
	t.Helper()
	db, err := storage.New(filepath.Join(t.TempDir(), "gofer.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	ctx := t.Context()
	if _, err := db.Write().ExecContext(ctx, `
		INSERT INTO users (id, username, username_normalized, name, status) VALUES ('owner', 'owner', 'owner', 'Owner', 'active');
		INSERT INTO accounts (id, user_id, provider, email_address, display_name) VALUES ('acc_test', 'owner', 'imap', 'me@example.test', 'Test');
		INSERT INTO folders (id, account_id, remote_id, name, role, parent_id) VALUES ('inbox', 'acc_test', 'INBOX', 'Inbox', 'inbox', NULL);
		INSERT INTO messages (id, account_id, thread_id, subject, date_received, from_name, from_email, body_html_path)
			VALUES (1, 'acc_test', 'thread-1', 'Your verification code', '2026-11-27 08:26:00', 'Sender', 'alice@example.test', ?);
		INSERT INTO message_folder_state (message_id, folder_id, remote_uid, is_read) VALUES (1, 'inbox', 1, 0);
		INSERT INTO message_search (rowid, account_id, thread_key, subject, sender, recipients, snippet, body, attachment_names)
			VALUES (1, 'acc_test', 'thread-1', 'Your verification code', 'alice@example.test', 'me@example.test', 'code', 'code 123456', '');`,
		bodyFile(t, "<p>Your verification code is 123456</p>"),
	); err != nil {
		t.Fatal(err)
	}
	hooks := &fakeHooks{db: db}
	syncer := &fakeSyncer{events: mail.NewEventBus(), runID: "run-1", started: true}
	return New(db, syncer, hooks, "owner"), hooks, syncer, db
}

func bodyFile(t *testing.T, html string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "body.html")
	if err := os.WriteFile(path, []byte(html), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestSearchUnreadGetBodyAndListAccounts(t *testing.T) {
	adapter, _, _, _ := newAdapterFixture(t)
	ctx := t.Context()
	messages, err := adapter.SearchUnread(ctx, SearchQuery{Text: "code", Limit: 20})
	if err != nil {
		t.Fatal(err)
	}
	if len(messages) != 1 {
		t.Fatalf("messages = %#v, want 1", messages)
	}
	message := messages[0]
	if message.ID != "1" || message.AccountID != "acc_test" || message.From != "alice@example.test" {
		t.Fatalf("message = %+v", message)
	}
	if message.Subject != "Your verification code" {
		t.Fatalf("subject = %q", message.Subject)
	}
	body, err := adapter.GetBody(ctx, "1")
	if err != nil {
		t.Fatal(err)
	}
	if body != "<p>Your verification code is 123456</p>" {
		t.Fatalf("body = %q", body)
	}
	accounts, err := adapter.ListAccounts(ctx)
	if err != nil || len(accounts) != 1 || accounts[0].ID != "acc_test" || accounts[0].Email != "me@example.test" {
		t.Fatalf("accounts = %#v, err = %v", accounts, err)
	}
}

func TestMarkReadQueuesAndWakesWorker(t *testing.T) {
	adapter, hooks, _, db := newAdapterFixture(t)
	if err := adapter.MarkRead(t.Context(), "1"); err != nil {
		t.Fatal(err)
	}
	if hooks.wakeCount() != 1 {
		t.Fatalf("mutation wake count = %d, want 1", hooks.wakeCount())
	}
	var read int
	if err := db.Read().QueryRowContext(t.Context(),
		`SELECT is_read FROM message_folder_state WHERE message_id = 1`).Scan(&read); err != nil {
		t.Fatal(err)
	}
	if read != 1 {
		t.Fatalf("is_read = %d, want 1", read)
	}
	if err := adapter.MarkRead(t.Context(), "not-a-number"); err == nil {
		t.Fatal("invalid message id accepted")
	}
}

func TestTriggerSyncSuccess(t *testing.T) {
	adapter, _, syncer, _ := newAdapterFixture(t)
	go func() {
		time.Sleep(10 * time.Millisecond)
		syncer.events.Publish(mail.Event{
			Type:   mail.EventManualSyncComplete,
			UserID: "owner",
			Payload: map[string]any{
				"run_id": "run-1", "status": "ok",
			},
		})
	}()
	result, err := adapter.TriggerSync(t.Context(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if result.Stale || result.RunID != "run-1" {
		t.Fatalf("sync result = %+v", result)
	}
}

func TestTriggerSyncTimeoutLeavesStale(t *testing.T) {
	adapter, _, _, _ := newAdapterFixture(t)
	result, err := adapter.TriggerSync(t.Context(), 80*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	if !result.Stale {
		t.Fatal("timeout must leave stale=true")
	}
}

func TestTriggerSyncAlreadyRunning(t *testing.T) {
	adapter, _, syncer, _ := newAdapterFixture(t)
	syncer.started = false
	if _, err := adapter.TriggerSync(t.Context(), time.Second); err == nil {
		t.Fatal("already-running sync should return an error")
	}
}

func TestTriggerSyncNoAccounts(t *testing.T) {
	adapter, _, _, db := newAdapterFixture(t)
	if _, err := db.Write().ExecContext(t.Context(), `UPDATE accounts SET provider = 'local' WHERE id = 'acc_test'`); err != nil {
		t.Fatal(err)
	}
	_, err := adapter.TriggerSync(t.Context(), time.Second)
	if err == nil {
		t.Fatal("expected no-accounts error")
	}
}
