package mcpserver

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func setupServer(t *testing.T) *Server {
	t.Helper()
	directory := t.TempDir()
	configFile := filepath.Join(directory, "mcp.json")
	tokenFile := filepath.Join(directory, "mcp.token")
	if err := os.WriteFile(configFile, []byte(openTestConfig), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(tokenFile, []byte("read-secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GOFER_MCP_CONFIG_FILE", configFile)
	t.Setenv("GOFER_MCP_TOKEN_FILE", tokenFile)
	t.Setenv("GOFER_MCP_ADMIN_TOKEN", "admin-secret")
	security, err := loadSecurityConfig(configFile)
	if err != nil {
		t.Fatal(err)
	}
	return NewServer(NewService(security, newFakeAdapter()), security, directory)
}

func postRPC(t *testing.T, url, token string, payload map[string]any) (int, string) {
	t.Helper()
	body, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	request, err := http.NewRequestWithContext(context.Background(), http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Accept", "application/json, text/event-stream")
	if token != "" {
		request.Header.Set("Authorization", "Bearer "+token)
	}
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	var buffer bytes.Buffer
	_, _ = buffer.ReadFrom(response.Body)
	return response.StatusCode, buffer.String()
}

func TestAuthMiddlewareRequiresBearerToken(t *testing.T) {
	server := httptest.NewServer(setupServer(t).Handler())
	defer server.Close()
	initialize := map[string]any{"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": map[string]any{}}
	for _, testCase := range []struct {
		token string
		want  int
	}{
		{"", http.StatusUnauthorized},
		{"wrong-secret", http.StatusUnauthorized},
		{"read-secret", http.StatusOK},
		{"admin-secret", http.StatusOK},
	} {
		status, _ := postRPC(t, server.URL+"/mcp", testCase.token, initialize)
		if status != testCase.want {
			t.Fatalf("token %q: status = %d, want %d", testCase.token, status, testCase.want)
		}
	}
}

func TestHTTPToolsListAndAdminGating(t *testing.T) {
	server := httptest.NewServer(setupServer(t).Handler())
	defer server.Close()
	url := server.URL + "/mcp"

	status, body := postRPC(t, url, "read-secret", map[string]any{"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
	if status != http.StatusOK || !strings.Contains(body, `"read_code"`) || !strings.Contains(body, `"read_mail"`) || !strings.Contains(body, `"mark_read"`) {
		t.Fatalf("read-only tools/list = %d %s", status, body)
	}
	if strings.Contains(body, `"add_rule"`) || strings.Contains(body, `"remove_rule"`) {
		t.Fatalf("read-only tools/list exposed admin tools: %s", body)
	}
	_, body = postRPC(t, url, "admin-secret", map[string]any{"jsonrpc": "2.0", "id": 3, "method": "tools/list"})
	if !strings.Contains(body, `"add_rule"`) || !strings.Contains(body, `"remove_rule"`) {
		t.Fatalf("admin tools/list missing admin tools: %s", body)
	}

	call := map[string]any{
		"jsonrpc": "2.0", "id": 2, "method": "tools/call",
		"params": map[string]any{
			"name":      "add_rule",
			"arguments": map[string]any{"mode": "allow", "dimension": "from", "value": "x@example.test"},
		},
	}
	_, body = postRPC(t, url, "read-secret", call)
	if !strings.Contains(body, "administrator token") || !strings.Contains(body, `"isError":true`) {
		t.Fatalf("read token was not rejected by add_rule: %s", body)
	}
	_, body = postRPC(t, url, "admin-secret", call)
	if !strings.Contains(body, "allow") || strings.Contains(body, "isError") {
		t.Fatalf("admin token should succeed at add_rule: %s", body)
	}
}

func TestHTTPReadCodeAndListAccounts(t *testing.T) {
	server := httptest.NewServer(setupServer(t).Handler())
	defer server.Close()
	url := server.URL + "/mcp"

	_, body := postRPC(t, url, "read-secret", map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "tools/call",
		"params": map[string]any{"name": "list_accounts", "arguments": map[string]any{}},
	})
	if !strings.Contains(body, "acc_test") {
		t.Fatalf("list_accounts response = %s", body)
	}
	_, body = postRPC(t, url, "read-secret", map[string]any{
		"jsonrpc": "2.0", "id": 2, "method": "tools/call",
		"params": map[string]any{"name": "read_code", "arguments": map[string]any{"limit": 20}},
	})
	if !strings.Contains(body, "123456") || strings.Contains(body, "isError") {
		t.Fatalf("read_code response = %s", body)
	}
}

func TestHTTPReadMailAndMarkReadWithReadToken(t *testing.T) {
	server := httptest.NewServer(setupServer(t).Handler())
	defer server.Close()
	url := server.URL + "/mcp"

	_, body := postRPC(t, url, "read-secret", map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "tools/call",
		"params": map[string]any{"name": "read_mail", "arguments": map[string]any{"limit": 20}},
	})
	if !strings.Contains(body, "123456") || !strings.Contains(body, "verify.example.test") || strings.Contains(body, "isError") {
		t.Fatalf("read_mail response = %s", body)
	}
	_, body = postRPC(t, url, "read-secret", map[string]any{
		"jsonrpc": "2.0", "id": 2, "method": "tools/call",
		"params": map[string]any{"name": "mark_read", "arguments": map[string]any{"message_ids": []string{"m1"}}},
	})
	if !strings.Contains(body, "marked") || !strings.Contains(body, "m1") || strings.Contains(body, "isError") || strings.Contains(body, "administrator") {
		t.Fatalf("mark_read response = %s", body)
	}
}

func TestBearerTokenParsing(t *testing.T) {
	for _, header := range []string{"Bearer read-secret", "bearer read-secret", "Bearer   read-secret"} {
		if got := bearerToken(header); got != "read-secret" {
			t.Fatalf("bearerToken(%q) = %q", header, got)
		}
	}
}
