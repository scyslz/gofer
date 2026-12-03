package handler

import (
	"fmt"
	"log"
	"net/http"
	"strings"

	"github.com/cristianadrielbraun/gofer/internal/i18n"
	"github.com/cristianadrielbraun/gofer/internal/mcpserver"
	"github.com/cristianadrielbraun/gofer/internal/views"
)

// SetMCPStore connects the settings UI to the live MCP service. The store is
// shared with the running server, so every UI change applies immediately.
func (h *Handler) SetMCPStore(store *mcpserver.SettingsStore) {
	h.mcpStore = store
}

// registerMCPSettingsRoutes mounts the same handlers in personal/open and
// managed mode. In managed mode the caller wraps them with the user-store
// private handler, as it does for the rest of the owned mailbox routes.
func (h *Handler) registerMCPSettingsRoutes(register func(string, http.HandlerFunc)) {
	if h.mcpStore == nil {
		return
	}
	register("POST /api/settings/mcp/rules", h.handleMCPAddRule)
	register("POST /api/settings/mcp/rules/update", h.handleMCPUpdateRule)
	register("POST /api/settings/mcp/rules/delete", h.handleMCPRemoveRule)
	register("POST /api/settings/mcp/tokens", h.handleMCPCreateToken)
	register("POST /api/settings/mcp/tokens/revoke", h.handleMCPRevokeToken)
	register("POST /api/settings/mcp/enabled", h.handleMCPSetEnabled)
}

func (h *Handler) mcpAllowed(w http.ResponseWriter, r *http.Request) bool {
	if views.CanManageMCPSettings(r.Context()) {
		return true
	}
	http.Error(w, i18n.T(r.Context(), "server.error.authentication_required"), http.StatusForbidden)
	return false
}

// mcpTokenSnippet builds the copyable client configuration shown once after a
// token is created. It prefers the configured public base URL and falls back to
// the request's forwarded scheme and host.
func (h *Handler) mcpTokenSnippet(r *http.Request, token string) string {
	base := ""
	if h.auth != nil {
		if cfg := h.auth.Config(); cfg != nil {
			base = strings.TrimSpace(cfg.BaseURL)
		}
	}
	base = strings.TrimRight(base, "/")
	if base == "" {
		base = mcpRequestBaseURL(r)
	}
	return fmt.Sprintf(
		"Gofer MCP\nURL: %s/mcp\nHeader: Authorization: Bearer %s\nDocs: %s/mcp/docs\nSchema: %s/mcp/schema.json\n\nRead codes with read_code. After a code or link is used successfully, call mark_read(message_ids=[...]).",
		base, token, base, base,
	)
}

func mcpRequestBaseURL(r *http.Request) string {
	scheme := ""
	if forwarded := r.Header.Get("X-Forwarded-Proto"); forwarded != "" {
		scheme = strings.TrimSpace(strings.Split(forwarded, ",")[0])
	}
	if scheme == "" {
		if r.TLS != nil {
			scheme = "https"
		} else {
			scheme = "http"
		}
	}
	return scheme + "://" + r.Host
}

// mcpSettingsData builds the safe view model. The plaintext token is included
// only in the response to the request that created it.
func (h *Handler) mcpSettingsData(r *http.Request, plaintext, problem string) views.MCPSettingsData {
	data := views.MCPSettingsData{Available: h.mcpStore != nil, OneTimeToken: plaintext, Error: problem}
	if plaintext != "" {
		data.TokenSnippet = h.mcpTokenSnippet(r, plaintext)
	}
	if h.mcpStore == nil {
		return data
	}
	snapshot := h.mcpStore.Snapshot()
	data.Enabled = snapshot.Enabled
	data.Allow = snapshot.Allow
	data.Deny = snapshot.Deny
	data.Tools = mcpserver.ToolSpecs()
	data.Tokens = snapshot.Tokens
	return data
}

func (h *Handler) renderMCPFragment(w http.ResponseWriter, r *http.Request, plaintext, problem string) {
	ctx := views.WithMCPSettingsData(r.Context(), h.mcpSettingsData(r, plaintext, problem))
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := views.MCPSettingsTab().Render(ctx, w); err != nil {
		log.Printf("render MCP settings: %v", err)
	}
}

// mcpRuleFields reads one rule tuple from the form. The legacy dimension+value
// pair is translated into the matching field so older clients keep working.
func mcpRuleFields(r *http.Request) (from, to, subject string, ok bool) {
	from = strings.TrimSpace(r.FormValue("from"))
	to = strings.TrimSpace(r.FormValue("to"))
	subject = strings.TrimSpace(r.FormValue("subject"))
	dimension := strings.TrimSpace(r.FormValue("dimension"))
	value := strings.TrimSpace(r.FormValue("value"))
	if dimension != "" || value != "" {
		if dimension == "" || value == "" {
			return "", "", "", false
		}
		switch dimension {
		case "from":
			from = value
		case "to":
			to = value
		case "subject":
			subject = value
		default:
			return "", "", "", false
		}
	}
	if from == "" && to == "" && subject == "" {
		return "", "", "", false
	}
	for _, field := range []string{from, to, subject} {
		if len(field) > 200 {
			return "", "", "", false
		}
	}
	return from, to, subject, true
}

func (h *Handler) handleMCPAddRule(w http.ResponseWriter, r *http.Request) {
	if !h.mcpAllowed(w, r) {
		return
	}
	if err := r.ParseForm(); err != nil {
		h.renderMCPFragment(w, r, "", i18n.T(r.Context(), "settings.mcp.error.invalid_form"))
		return
	}
	mode := r.FormValue("mode")
	if mode != "allow" && mode != "deny" {
		h.renderMCPFragment(w, r, "", i18n.T(r.Context(), "settings.mcp.error.invalid_rule"))
		return
	}
	from, to, subject, ok := mcpRuleFields(r)
	if !ok {
		h.renderMCPFragment(w, r, "", i18n.T(r.Context(), "settings.mcp.error.invalid_rule"))
		return
	}
	if err := h.mcpStore.AddRule(r.Context(), mode, from, to, subject); err != nil {
		log.Printf("save MCP rule: %v", err)
		h.renderMCPFragment(w, r, "", i18n.T(r.Context(), "settings.mcp.error.save_failed"))
		return
	}
	h.renderMCPFragment(w, r, "", "")
}

// mcpRuleFieldsFrom reads one rule tuple from the given form prefixes, so the
// update handler can read both the old and the new rule.
func mcpRuleFieldsFrom(r *http.Request, prefix string) (from, to, subject string, ok bool) {
	from = strings.TrimSpace(r.FormValue(prefix + "from"))
	to = strings.TrimSpace(r.FormValue(prefix + "to"))
	subject = strings.TrimSpace(r.FormValue(prefix + "subject"))
	if from == "" && to == "" && subject == "" {
		return "", "", "", false
	}
	for _, field := range []string{from, to, subject} {
		if len(field) > 400 {
			return "", "", "", false
		}
	}
	return from, to, subject, true
}

// mcpRuleFieldsValues reads from/to/subject without requiring a non-empty set,
// so an edit form can blank out individual fields (but not all of them).
func mcpRuleFieldsValues(r *http.Request, prefix string) (from, to, subject string, ok bool) {
	from = strings.TrimSpace(r.FormValue(prefix + "from"))
	to = strings.TrimSpace(r.FormValue(prefix + "to"))
	subject = strings.TrimSpace(r.FormValue(prefix + "subject"))
	for _, field := range []string{from, to, subject} {
		if len(field) > 400 {
			return "", "", "", false
		}
	}
	return from, to, subject, true
}

func (h *Handler) handleMCPUpdateRule(w http.ResponseWriter, r *http.Request) {
	if !h.mcpAllowed(w, r) {
		return
	}
	if err := r.ParseForm(); err != nil {
		h.renderMCPFragment(w, r, "", i18n.T(r.Context(), "settings.mcp.error.invalid_form"))
		return
	}
	mode := r.FormValue("mode")
	if mode != "allow" && mode != "deny" {
		h.renderMCPFragment(w, r, "", i18n.T(r.Context(), "settings.mcp.error.invalid_rule"))
		return
	}
	oldFrom, oldTo, oldSubject, ok := mcpRuleFieldsFrom(r, "old_")
	if !ok {
		h.renderMCPFragment(w, r, "", i18n.T(r.Context(), "settings.mcp.error.invalid_rule"))
		return
	}
	newFrom, newTo, newSubject, ok := mcpRuleFieldsValues(r, "new_")
	if !ok || (newFrom == "" && newTo == "" && newSubject == "") {
		h.renderMCPFragment(w, r, "", i18n.T(r.Context(), "settings.mcp.error.invalid_rule"))
		return
	}
	if err := h.mcpStore.UpdateRule(r.Context(), mode, oldFrom, oldTo, oldSubject, newFrom, newTo, newSubject); err != nil {
		log.Printf("update MCP rule: %v", err)
		h.renderMCPFragment(w, r, "", i18n.T(r.Context(), "settings.mcp.error.save_failed"))
		return
	}
	h.renderMCPFragment(w, r, "", "")
}

func (h *Handler) handleMCPRemoveRule(w http.ResponseWriter, r *http.Request) {
	if !h.mcpAllowed(w, r) {
		return
	}
	if err := r.ParseForm(); err != nil {
		h.renderMCPFragment(w, r, "", i18n.T(r.Context(), "settings.mcp.error.invalid_form"))
		return
	}
	mode := r.FormValue("mode")
	if mode != "allow" && mode != "deny" {
		h.renderMCPFragment(w, r, "", i18n.T(r.Context(), "settings.mcp.error.invalid_rule"))
		return
	}
	from, to, subject, ok := mcpRuleFields(r)
	if !ok {
		h.renderMCPFragment(w, r, "", i18n.T(r.Context(), "settings.mcp.error.invalid_rule"))
		return
	}
	if err := h.mcpStore.RemoveRule(r.Context(), mode, from, to, subject); err != nil {
		log.Printf("remove MCP rule: %v", err)
		h.renderMCPFragment(w, r, "", i18n.T(r.Context(), "settings.mcp.error.save_failed"))
		return
	}
	h.renderMCPFragment(w, r, "", "")
}

func (h *Handler) handleMCPCreateToken(w http.ResponseWriter, r *http.Request) {
	if !h.mcpAllowed(w, r) {
		return
	}
	if err := r.ParseForm(); err != nil {
		h.renderMCPFragment(w, r, "", i18n.T(r.Context(), "settings.mcp.error.invalid_form"))
		return
	}
	name := strings.TrimSpace(r.FormValue("name"))
	if name == "" {
		name = i18n.T(r.Context(), "settings.mcp.tokens.unnamed")
	}
	if len(name) > 80 {
		h.renderMCPFragment(w, r, "", i18n.T(r.Context(), "settings.mcp.error.invalid_name"))
		return
	}
	admin := r.FormValue("admin") == "true"
	plaintext, _, err := h.mcpStore.CreateToken(r.Context(), name, admin)
	if err != nil {
		log.Printf("create MCP token: %v", err)
		h.renderMCPFragment(w, r, "", i18n.T(r.Context(), "settings.mcp.error.save_failed"))
		return
	}
	// The plaintext is returned in this one response only; it is never logged.
	h.renderMCPFragment(w, r, plaintext, "")
}

func (h *Handler) handleMCPRevokeToken(w http.ResponseWriter, r *http.Request) {
	if !h.mcpAllowed(w, r) {
		return
	}
	if err := r.ParseForm(); err != nil {
		h.renderMCPFragment(w, r, "", i18n.T(r.Context(), "settings.mcp.error.invalid_form"))
		return
	}
	id := strings.TrimSpace(r.FormValue("id"))
	if id == "" || len(id) > 64 {
		h.renderMCPFragment(w, r, "", i18n.T(r.Context(), "settings.mcp.error.invalid_token"))
		return
	}
	if err := h.mcpStore.RevokeToken(r.Context(), id); err != nil {
		h.renderMCPFragment(w, r, "", i18n.T(r.Context(), "settings.mcp.error.invalid_token"))
		return
	}
	h.renderMCPFragment(w, r, "", "")
}

func (h *Handler) handleMCPSetEnabled(w http.ResponseWriter, r *http.Request) {
	if !h.mcpAllowed(w, r) {
		return
	}
	if err := r.ParseForm(); err != nil {
		h.renderMCPFragment(w, r, "", i18n.T(r.Context(), "settings.mcp.error.invalid_form"))
		return
	}
	if err := h.mcpStore.SetEnabled(r.Context(), r.FormValue("enabled") == "true"); err != nil {
		log.Printf("set MCP enabled state: %v", err)
		h.renderMCPFragment(w, r, "", i18n.T(r.Context(), "settings.mcp.error.save_failed"))
		return
	}
	h.renderMCPFragment(w, r, "", "")
}
