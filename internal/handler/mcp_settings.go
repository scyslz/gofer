package handler

import (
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

// mcpSettingsData builds the safe view model. The plaintext token is included
// only in the response to the request that created it.
func (h *Handler) mcpSettingsData(r *http.Request, plaintext, problem string) views.MCPSettingsData {
	data := views.MCPSettingsData{Available: h.mcpStore != nil, OneTimeToken: plaintext, Error: problem}
	if h.mcpStore == nil {
		return data
	}
	snapshot := h.mcpStore.Snapshot()
	data.Enabled = snapshot.Enabled
	data.Allow = ruleLists(snapshot.Allow)
	data.Deny = ruleLists(snapshot.Deny)
	data.Tools = mcpserver.ToolSpecs()
	data.Tokens = snapshot.Tokens
	return data
}

func ruleLists(set mcpserver.RuleSet) map[string][]string {
	return map[string][]string{"from": set.From, "to": set.To, "subject": set.Subject}
}

func (h *Handler) renderMCPFragment(w http.ResponseWriter, r *http.Request, plaintext, problem string) {
	ctx := views.WithMCPSettingsData(r.Context(), h.mcpSettingsData(r, plaintext, problem))
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := views.MCPSettingsTab().Render(ctx, w); err != nil {
		log.Printf("render MCP settings: %v", err)
	}
}

func validMCPRule(mode, dimension, value string) bool {
	if mode != "allow" && mode != "deny" {
		return false
	}
	if dimension != "from" && dimension != "to" && dimension != "subject" {
		return false
	}
	value = strings.TrimSpace(value)
	return value != "" && len(value) <= 200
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

	// Older clients (and tests) submit a single dimension+value pair; keep
	// accepting it so nothing that already works breaks.
	if dimension := r.FormValue("dimension"); dimension != "" {
		value := strings.TrimSpace(r.FormValue("value"))
		if !validMCPRule(mode, dimension, value) {
			h.renderMCPFragment(w, r, "", i18n.T(r.Context(), "settings.mcp.error.invalid_rule"))
			return
		}
		if err := h.mcpStore.AddRule(r.Context(), mode, dimension, value); err != nil {
			log.Printf("save MCP rule: %v", err)
			h.renderMCPFragment(w, r, "", i18n.T(r.Context(), "settings.mcp.error.save_failed"))
			return
		}
		h.renderMCPFragment(w, r, "", "")
		return
	}

	// The settings form has one input per dimension. Empty inputs are skipped,
	// so one submit can add several rules at once.
	added := false
	for _, dimension := range []string{"from", "to", "subject"} {
		value := strings.TrimSpace(r.FormValue(dimension))
		if value == "" {
			continue
		}
		if !validMCPRule(mode, dimension, value) {
			h.renderMCPFragment(w, r, "", i18n.T(r.Context(), "settings.mcp.error.invalid_rule"))
			return
		}
		if err := h.mcpStore.AddRule(r.Context(), mode, dimension, value); err != nil {
			log.Printf("save MCP rule: %v", err)
			h.renderMCPFragment(w, r, "", i18n.T(r.Context(), "settings.mcp.error.save_failed"))
			return
		}
		added = true
	}
	if !added {
		h.renderMCPFragment(w, r, "", i18n.T(r.Context(), "settings.mcp.error.invalid_rule"))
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
	mode, dimension, value := r.FormValue("mode"), r.FormValue("dimension"), strings.TrimSpace(r.FormValue("value"))
	if !validMCPRule(mode, dimension, value) {
		h.renderMCPFragment(w, r, "", i18n.T(r.Context(), "settings.mcp.error.invalid_rule"))
		return
	}
	if err := h.mcpStore.RemoveRule(r.Context(), mode, dimension, value); err != nil {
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
