package mcpserver

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDocsHandlerServesMarkdown(t *testing.T) {
	recorder := httptest.NewRecorder()
	DocsHandler().ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/mcp/docs", nil))
	if recorder.Code != http.StatusOK {
		t.Fatalf("status = %d", recorder.Code)
	}
	if contentType := recorder.Header().Get("Content-Type"); !strings.HasPrefix(contentType, "text/markdown") {
		t.Fatalf("content type = %q", contentType)
	}
	if !strings.Contains(recorder.Body.String(), "# Gofer MCP endpoint") {
		t.Fatal("docs body is missing the title")
	}
}

func TestDocsHandlerRejectsNonGet(t *testing.T) {
	recorder := httptest.NewRecorder()
	DocsHandler().ServeHTTP(recorder, httptest.NewRequest(http.MethodPost, "/mcp/docs", nil))
	if recorder.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST status = %d, want 405", recorder.Code)
	}
}

func TestSchemaHandlerServesEveryTool(t *testing.T) {
	recorder := httptest.NewRecorder()
	SchemaHandler().ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/mcp/schema.json", nil))
	if recorder.Code != http.StatusOK {
		t.Fatalf("status = %d", recorder.Code)
	}
	if contentType := recorder.Header().Get("Content-Type"); !strings.HasPrefix(contentType, "application/json") {
		t.Fatalf("content type = %q", contentType)
	}
	var document struct {
		Endpoint string `json:"endpoint"`
		Auth     string `json:"auth"`
		Tools    []struct {
			Name string `json:"name"`
		} `json:"tools"`
	}
	if err := json.Unmarshal(recorder.Body.Bytes(), &document); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	if document.Endpoint != "/mcp" || !strings.Contains(document.Auth, "Bearer") {
		t.Fatalf("schema header = %+v", document)
	}
	names := map[string]bool{}
	for _, tool := range document.Tools {
		names[tool.Name] = true
	}
	for _, want := range []string{"read_code", "read_mail", "mark_read", "list_accounts", "add_rule", "remove_rule"} {
		if !names[want] {
			t.Fatalf("schema missing tool %q; got %v", want, names)
		}
	}
}

// The embedded copy must match the source doc so the public endpoint never
// serves stale documentation.
func TestEmbeddedDocsMatchSource(t *testing.T) {
	source, err := os.ReadFile(filepath.Join("..", "..", "docs", "mcp.md"))
	if err != nil {
		t.Fatal(err)
	}
	embedded, err := os.ReadFile("mcp.md")
	if err != nil {
		t.Fatal(err)
	}
	if string(source) != string(embedded) {
		t.Fatal("internal/mcpserver/mcp.md is out of sync with docs/mcp.md; run `go generate ./internal/mcpserver`")
	}
}
