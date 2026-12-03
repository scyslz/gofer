package mcpserver

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
)

// tokenVerifier accepts an admin token (may manage rules) and read-only
// bearer tokens. Token values are compared in constant time and never logged.
type tokenVerifier struct {
	store      *SettingsStore
	adminToken string
	readTokens []string
}

func tokenID(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])[:16]
}

func (v *tokenVerifier) verify(token string) (Principal, bool) {
	if token == "" {
		return Principal{}, false
	}
	if v.store != nil {
		return v.store.Verify(token)
	}
	if v.adminToken != "" && subtle.ConstantTimeCompare([]byte(token), []byte(v.adminToken)) == 1 {
		return Principal{IsAdmin: true, TokenID: tokenID(token)}, true
	}
	for _, allowed := range v.readTokens {
		if subtle.ConstantTimeCompare([]byte(token), []byte(allowed)) == 1 {
			return Principal{IsAdmin: false, TokenID: tokenID(token)}, true
		}
	}
	return Principal{}, false
}

func bearerToken(header string) string {
	if len(header) >= 7 && strings.EqualFold(header[:7], "Bearer ") {
		return strings.TrimSpace(header[7:])
	}
	return ""
}

// Server is a minimal Streamable HTTP MCP endpoint served in-process. The
// project's go.mod is deliberately kept unchanged, so the protocol framing is
// implemented with the standard library; the tool logic is the same business
// layer used by the standalone extension.
type Server struct {
	service       *MCPService
	verifier      *tokenVerifier
	tools         []map[string]any
	readOnlyTools []map[string]any
}

func NewServer(service *MCPService, security *SecurityConfig, dataDir string) *Server {
	return NewServerWithStore(service, security, nil, dataDir)
}

// NewServerWithStore verifies bearer tokens against the settings store so Web
// UI changes (new, revoked and disabled tokens) apply to the live endpoint.
// A nil store keeps the file/env fallback used by the standalone tests.
func NewServerWithStore(service *MCPService, security *SecurityConfig, store *SettingsStore, dataDir string) *Server {
	adminToken := adminTokenFromEnv()
	if adminToken == "" {
		adminToken = security.AdminToken
	}
	s := &Server{
		service:       service,
		verifier:      &tokenVerifier{store: store, adminToken: adminToken, readTokens: readTokensFor(dataDir)},
		tools:         toolDefinitions(false),
		readOnlyTools: toolDefinitions(true),
	}
	return s
}

// toolDefinitions renders the JSON-RPC tool list from the single ToolSpecs
// source, so the wire schema always matches the documented one.
func toolDefinitions(readOnlyOnly bool) []map[string]any {
	specs := ToolSpecs()
	tools := make([]map[string]any, 0, len(specs))
	for _, spec := range specs {
		if readOnlyOnly && !spec.ReadOnly {
			continue
		}
		properties := map[string]any{}
		var required []string
		for _, param := range spec.Parameters {
			property := map[string]any{"type": param.Type}
			if param.Description != "" {
				property["description"] = param.Description
			}
			if param.Default != nil {
				property["default"] = param.Default
			}
			if param.Minimum != nil {
				property["minimum"] = param.Minimum
			}
			if param.Maximum != nil {
				property["maximum"] = param.Maximum
			}
			if len(param.Enum) > 0 {
				property["enum"] = param.Enum
			}
			if param.Type == "array" && param.Items != "" {
				property["items"] = map[string]any{"type": param.Items}
			}
			properties[param.Name] = property
			if param.Required {
				required = append(required, param.Name)
			}
		}
		schema := map[string]any{"type": "object", "properties": properties}
		if len(required) > 0 {
			schema["required"] = required
		}
		tool := map[string]any{
			"name":        spec.Name,
			"description": spec.Description,
			"inputSchema": schema,
		}
		if spec.ReadOnly {
			tool["annotations"] = map[string]any{"readOnlyHint": true, "destructiveHint": false}
		}
		tools = append(tools, tool)
	}
	return tools
}

func (s *Server) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/mcp" {
			http.NotFound(w, r)
			return
		}
		if _, ok := s.verifier.verify(bearerToken(r.Header.Get("Authorization"))); !ok {
			w.Header().Set("WWW-Authenticate", `Bearer realm="gofer-mcp"`)
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		switch r.Method {
		case http.MethodGet:
			w.WriteHeader(http.StatusMethodNotAllowed)
		case http.MethodDelete:
			w.WriteHeader(http.StatusNoContent)
		case http.MethodPost:
			s.handlePost(w, r)
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	})
}

type rpcRequest struct {
	JSONRPC string         `json:"jsonrpc"`
	ID      any            `json:"id"`
	Method  string         `json:"method"`
	Params  map[string]any `json:"params"`
}

func writeRPC(w http.ResponseWriter, id any, result any, rpcError string) {
	w.Header().Set("Content-Type", "application/json")
	if rpcError != "" {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"jsonrpc": "2.0", "id": id,
			"error": map[string]any{"code": -32601, "message": rpcError},
		})
		return
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": id, "result": result})
}

func writeToolResult(w http.ResponseWriter, id any, value any, toolError string) {
	text, err := json.Marshal(value)
	if err != nil {
		toolError = err.Error()
	}
	result := map[string]any{
		"content": []map[string]any{{"type": "text", "text": string(text)}},
	}
	if toolError != "" {
		result["isError"] = true
		result["content"] = []map[string]any{{"type": "text", "text": toolError}}
	}
	writeRPC(w, id, result, "")
}

func stringArg(arguments map[string]any, key string) string {
	value, _ := arguments[key].(string)
	return value
}

func intArg(arguments map[string]any, key string, fallback int) int {
	value, ok := arguments[key].(float64)
	if !ok {
		return fallback
	}
	return int(value)
}

func numberArg(arguments map[string]any, key string) float64 {
	value, _ := arguments[key].(float64)
	return value
}

func boolArg(arguments map[string]any, key string) bool {
	value, _ := arguments[key].(bool)
	return value
}

// ruleArgs reads the rule tuple, translating the legacy dimension+value form
// into the matching field of a single rule.
func ruleArgs(arguments map[string]any) (mode, from, to, subject string, err error) {
	mode = strings.TrimSpace(stringArg(arguments, "mode"))
	from = strings.TrimSpace(stringArg(arguments, "from"))
	to = strings.TrimSpace(stringArg(arguments, "to"))
	subject = strings.TrimSpace(stringArg(arguments, "subject"))
	dimension := strings.TrimSpace(stringArg(arguments, "dimension"))
	value := strings.TrimSpace(stringArg(arguments, "value"))
	if dimension != "" || value != "" {
		if dimension == "" || value == "" {
			return "", "", "", "", fmt.Errorf("legacy dimension and value must be given together")
		}
		switch dimension {
		case "from":
			from = value
		case "to":
			to = value
		case "subject":
			subject = value
		default:
			return "", "", "", "", fmt.Errorf("dimension must be one of from, to, subject")
		}
	}
	if from == "" && to == "" && subject == "" {
		return "", "", "", "", fmt.Errorf("at least one of from, to, subject is required")
	}
	return mode, from, to, subject, nil
}

func stringSliceArg(arguments map[string]any, key string) []string {
	values, ok := arguments[key].([]any)
	if !ok {
		return nil
	}
	result := make([]string, 0, len(values))
	for _, value := range values {
		if text, ok := value.(string); ok && text != "" {
			result = append(result, text)
		}
	}
	return result
}

func (s *Server) handlePost(w http.ResponseWriter, r *http.Request) {
	var request rpcRequest
	if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
		writeRPC(w, nil, nil, "invalid JSON")
		return
	}
	principal, ok := s.verifier.verify(bearerToken(r.Header.Get("Authorization")))
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	w.Header().Set("Mcp-Session-Id", tokenID("session:"+r.RemoteAddr))
	switch request.Method {
	case "initialize":
		version, _ := request.Params["protocolVersion"].(string)
		if version == "" {
			version = "2025-06-18"
		}
		writeRPC(w, request.ID, map[string]any{
			"protocolVersion": version,
			"capabilities":    map[string]any{"tools": map[string]any{}},
			"serverInfo":      map[string]any{"name": "gofer-mcp", "version": "1.0.0"},
		}, "")
	case "notifications/initialized", "notifications/cancelled":
		w.WriteHeader(http.StatusNoContent)
	case "ping":
		writeRPC(w, request.ID, map[string]any{}, "")
	case "tools/list":
		tools := s.tools
		if !principal.IsAdmin {
			tools = s.readOnlyTools
		}
		writeRPC(w, request.ID, map[string]any{"tools": tools}, "")
	case "tools/call":
		arguments, _ := request.Params["arguments"].(map[string]any)
		if arguments == nil {
			arguments = map[string]any{}
		}
		name, _ := request.Params["name"].(string)
		s.callTool(w, r.Context(), request.ID, principal, name, arguments)
	default:
		writeRPC(w, request.ID, nil, "method not found")
	}
}

func (s *Server) callTool(w http.ResponseWriter, ctx context.Context, id any, principal Principal, name string, arguments map[string]any) {
	switch name {
	case "read_code":
		result, err := s.service.ReadCode(ctx, principal,
			intArg(arguments, "limit", 20),
			stringArg(arguments, "account_id"),
			stringArg(arguments, "service"),
			stringArg(arguments, "subject_contains"),
			stringArg(arguments, "since"),
			numberArg(arguments, "max_age_minutes"),
			boolArg(arguments, "include_read"),
		)
		if err != nil {
			writeToolResult(w, id, nil, err.Error())
			return
		}
		writeToolResult(w, id, result, "")
	case "read_mail":
		result, err := s.service.ReadMail(ctx, principal,
			intArg(arguments, "limit", 20),
			stringArg(arguments, "account_id"),
			stringArg(arguments, "service"),
			stringArg(arguments, "subject_contains"),
			stringArg(arguments, "since"),
			numberArg(arguments, "max_age_minutes"),
			boolArg(arguments, "include_read"),
		)
		if err != nil {
			writeToolResult(w, id, nil, err.Error())
			return
		}
		writeToolResult(w, id, result, "")
	case "mark_read":
		result, err := s.service.MarkRead(ctx, principal, stringSliceArg(arguments, "message_ids"))
		if err != nil {
			writeToolResult(w, id, nil, err.Error())
			return
		}
		writeToolResult(w, id, result, "")
	case "list_accounts":
		result, err := s.service.ListAccounts(ctx, principal)
		if err != nil {
			writeToolResult(w, id, nil, err.Error())
			return
		}
		writeToolResult(w, id, result, "")
	case "add_rule", "remove_rule":
		mode, from, to, subject, argErr := ruleArgs(arguments)
		if argErr != nil {
			writeToolResult(w, id, nil, argErr.Error())
			return
		}
		var summary map[string]any
		var err error
		if name == "add_rule" {
			summary, err = s.service.AddRule(principal, mode, from, to, subject)
		} else {
			summary, err = s.service.RemoveRule(principal, mode, from, to, subject)
		}
		if err != nil {
			writeToolResult(w, id, nil, err.Error())
			return
		}
		writeToolResult(w, id, summary, "")
	default:
		writeToolResult(w, id, nil, fmt.Sprintf("unknown tool %q", name))
	}
}
