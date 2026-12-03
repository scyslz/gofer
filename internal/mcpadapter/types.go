// Package mcpadapter gives the MCP server in-process access to Gofer's own
// storage and sync services. It does not use HTTP anywhere.
package mcpadapter

import "time"

// Message is the small projection the MCP tools need from a mail row.
type Message struct {
	ID         string
	AccountID  string
	From       string
	To         string
	Subject    string
	ReceivedAt string
	// ReceivedTime is the raw timestamp used for since/max-age filtering.
	// ReceivedAt stays the display string.
	ReceivedTime time.Time
}

// MessageMeta is the small projection mark_read needs to apply the MCP
// security rules without loading a body.
type MessageMeta struct {
	ID           string
	AccountID    string
	From         string
	To           string
	Subject      string
	ReceivedAt   string
	ReceivedTime time.Time
}

// Account is an account id and its address when Gofer knows it.
type Account struct {
	ID    string
	Email string
}

// SearchQuery narrows an unread mail search.
type SearchQuery struct {
	Text      string
	AccountID string
	Limit     int
}

// SyncResult reports the run and whether the sync timed out (stale).
type SyncResult struct {
	RunID string
	Stale bool
}

// DefaultSyncTimeout is the longest read_code waits for manual-sync-complete.
const DefaultSyncTimeout = 180 * time.Second
