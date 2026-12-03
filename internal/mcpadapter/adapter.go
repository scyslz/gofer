package mcpadapter

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/cristianadrielbraun/gofer/internal/mail"
	"github.com/cristianadrielbraun/gofer/internal/models"
	"github.com/cristianadrielbraun/gofer/internal/storage"
)

// mutationHooks are the two small exported wrappers the handler exposes to
// this package. Using an interface keeps the adapter testable without a real
// HTTP handler.
type mutationHooks interface {
	SignalMutationWake()
	WithUserDBForMCP(ctx context.Context, userID string, fn func(*storage.DB) error) error
}

// syncStarter is satisfied by *mail.SyncOrchestrator (personal/shared mode).
type syncStarter interface {
	SyncAccounts(ctx context.Context, userID string, accountIDs []string) (string, bool)
	Events() *mail.EventBus
}

// Adapter wraps the already-open Gofer database, syncer and handler. It never
// reopens the database, so the server's exclusive runtime lock stays valid.
type Adapter struct {
	db     *storage.DB
	syncer syncStarter
	hooks  mutationHooks
	userID string
}

func New(db *storage.DB, syncer syncStarter, hooks mutationHooks, userID string) *Adapter {
	return &Adapter{db: db, syncer: syncer, hooks: hooks, userID: userID}
}

// SearchUnread calls the same storage query the mail list uses, scoped to the
// MCP user. Query text is the FTS search term; no body is loaded. An empty
// text lists plain unread mail, which lets the caller walk the whole unread
// mailbox and filter it with the MCP allow/deny rules instead of pre-selecting
// messages by keyword. IncludeRead drops the unread filter so the same walk
// can also see mail that was already read.
func (a *Adapter) SearchUnread(ctx context.Context, query SearchQuery) ([]Message, error) {
	limit := query.Limit
	if limit <= 0 || limit > 100 {
		limit = 100
	}
	offset := query.Offset
	if offset < 0 {
		offset = 0
	}
	filters := models.EmailFilters{
		Query:     query.Text,
		ByMessage: true,
		SortBy:    "date",
		SortOrder: "desc",
	}
	if !query.IncludeRead {
		filters.Unread = true
	}
	if query.AccountID != "" {
		filters.AccountID = query.AccountID
	}
	page, err := a.db.GetMailSearchPageForUser(ctx, a.userID, models.MailSearchScope{Kind: models.MailSearchAll}, offset, limit, filters)
	if err != nil {
		return nil, err
	}
	messages := make([]Message, 0, len(page.Emails))
	for _, email := range page.Emails {
		from := email.From.Email
		if from == "" {
			from = email.From.Name
		}
		to := ""
		if len(email.To) > 0 {
			to = email.To[0].Email
		}
		receivedAt := email.DateFull
		if receivedAt == "" {
			receivedAt = email.DateWithTime
		}
		if receivedAt == "" {
			receivedAt = email.Date
		}
		messages = append(messages, Message{
			ID: email.ID, AccountID: email.AccountID, From: from,
			To: to, Subject: email.Subject, ReceivedAt: receivedAt,
			ReceivedTime: email.ReceivedTime,
		})
	}
	return messages, nil
}

// GetMeta reads one message's routing metadata for the MCP user. It reuses the
// same storage lookup as the reader, so ownership and visibility match.
func (a *Adapter) GetMeta(ctx context.Context, id string) (MessageMeta, error) {
	email, err := a.db.GetEmailByIDForUser(ctx, id, a.userID)
	if err != nil {
		return MessageMeta{}, err
	}
	if email == nil {
		return MessageMeta{}, fmt.Errorf("message %q not found", id)
	}
	from := email.From.Email
	if from == "" {
		from = email.From.Name
	}
	to := ""
	if len(email.To) > 0 {
		to = email.To[0].Email
	}
	receivedAt := email.DateFull
	if receivedAt == "" {
		receivedAt = email.DateWithTime
	}
	if receivedAt == "" {
		receivedAt = email.Date
	}
	return MessageMeta{
		ID: email.ID, AccountID: email.AccountID, From: from, To: to,
		Subject: email.Subject, ReceivedAt: receivedAt,
		ReceivedTime: email.ReceivedTime,
	}, nil
}

// GetBody reads the stored body of one message owned by the MCP user.
func (a *Adapter) GetBody(ctx context.Context, id string) (string, error) {
	body, err := a.db.GetEmailBodyForUser(ctx, id, a.userID)
	if err != nil {
		return "", err
	}
	return string(body), nil
}

// MarkRead queues the read mutation in the user's store and wakes the
// mutation worker immediately, instead of waiting for its periodic ticker.
func (a *Adapter) MarkRead(ctx context.Context, id string) error {
	messageID, err := strconv.ParseInt(id, 10, 64)
	if err != nil {
		return fmt.Errorf("invalid message id %q: %w", id, err)
	}
	if err := a.hooks.WithUserDBForMCP(ctx, a.userID, func(db *storage.DB) error {
		return db.SetMessageReadAndQueueForUser(ctx, messageID, true, a.userID)
	}); err != nil {
		return err
	}
	a.hooks.SignalMutationWake()
	return nil
}

// ListAccounts returns the MCP user's accounts.
func (a *Adapter) ListAccounts(ctx context.Context) ([]Account, error) {
	accounts, err := a.db.GetAccounts(ctx, a.userID)
	if err != nil {
		return nil, err
	}
	result := make([]Account, 0, len(accounts))
	for _, account := range accounts {
		result = append(result, Account{ID: account.ID, Email: account.Email})
	}
	return result, nil
}

// TriggerSync starts a manual sync through Gofer's orchestrator and waits for
// the matching manual-sync-complete event. A timeout leaves Stale true so the
// caller can still read the mail already in the database.
func (a *Adapter) TriggerSync(ctx context.Context, timeout time.Duration) (SyncResult, error) {
	if timeout <= 0 {
		timeout = DefaultSyncTimeout
	}
	accountIDs, err := a.db.GetEmailSyncAccountIDs(ctx, a.userID)
	if err != nil {
		return SyncResult{Stale: true}, err
	}
	if len(accountIDs) == 0 {
		return SyncResult{Stale: true}, errors.New("no email-sync accounts are connected")
	}
	subscription := a.syncer.Events().SubscribeFor(mail.SubscribeOptions{
		UserID: a.userID,
		Types:  []mail.EventType{mail.EventManualSyncComplete},
	})
	defer subscription.Close()

	runID, started := a.syncer.SyncAccounts(ctx, a.userID, accountIDs)
	if !started {
		return SyncResult{Stale: true}, errors.New("a manual mail sync is already running")
	}
	result := SyncResult{RunID: runID, Stale: true}
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	for {
		select {
		case <-subscription.Ready():
			for _, event := range subscription.Take() {
				if event.Type != mail.EventManualSyncComplete {
					continue
				}
				eventRunID, _ := event.Payload["run_id"].(string)
				if eventRunID != runID {
					continue
				}
				status, _ := event.Payload["status"].(string)
				result.Stale = status != "ok"
				return result, nil
			}
		case <-timer.C:
			return result, nil
		case <-ctx.Done():
			return result, nil
		}
	}
}
