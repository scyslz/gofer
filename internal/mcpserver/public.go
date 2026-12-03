package mcpserver

import (
	_ "embed"
	"encoding/json"
	"net/http"
)

// The public reference is served from /mcp/docs without authentication. Keep
// internal/mcpserver/mcp.md in sync with docs/mcp.md: after editing the source
// doc, run `go generate ./internal/mcpserver` (or `cp ../../docs/mcp.md mcp.md`).
//
//go:generate cp ../../docs/mcp.md mcp.md

//go:embed mcp.md
var docsMarkdown []byte

// DocsHandler serves the embedded MCP reference as Markdown. It needs no bearer
// token or session, so a person can hand the URL to an LLM.
func DocsHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		if r.Method == http.MethodHead {
			return
		}
		_, _ = w.Write(docsMarkdown)
	})
}

type schemaItem struct {
	Type string `json:"type"`
}

type schemaParameter struct {
	Name        string      `json:"name"`
	Type        string      `json:"type"`
	Required    bool        `json:"required"`
	Default     any         `json:"default,omitempty"`
	Items       *schemaItem `json:"items,omitempty"`
	Enum        []string    `json:"enum,omitempty"`
	Minimum     any         `json:"min,omitempty"`
	Maximum     any         `json:"max,omitempty"`
	Description string      `json:"description,omitempty"`
}

type schemaTool struct {
	Name        string            `json:"name"`
	Description string            `json:"description"`
	ReadOnly    bool              `json:"read_only"`
	Parameters  []schemaParameter `json:"parameters"`
}

type schemaDocument struct {
	Endpoint string       `json:"endpoint"`
	Auth     string       `json:"auth"`
	Tools    []schemaTool `json:"tools"`
}

// buildSchemaDocument derives the public schema from ToolSpecs, so
// /mcp/schema.json and tools/list cannot drift apart.
func buildSchemaDocument() schemaDocument {
	specs := ToolSpecs()
	tools := make([]schemaTool, 0, len(specs))
	for _, spec := range specs {
		parameters := make([]schemaParameter, 0, len(spec.Parameters))
		for _, parameter := range spec.Parameters {
			var items *schemaItem
			if parameter.Type == "array" && parameter.Items != "" {
				items = &schemaItem{Type: parameter.Items}
			}
			parameters = append(parameters, schemaParameter{
				Name: parameter.Name, Type: parameter.Type, Required: parameter.Required,
				Default: parameter.Default, Items: items, Enum: parameter.Enum,
				Minimum: parameter.Minimum, Maximum: parameter.Maximum,
				Description: parameter.Description,
			})
		}
		tools = append(tools, schemaTool{
			Name: spec.Name, Description: spec.Description,
			ReadOnly: spec.ReadOnly, Parameters: parameters,
		})
	}
	return schemaDocument{Endpoint: "/mcp", Auth: "Authorization: Bearer <token>", Tools: tools}
}

// SchemaHandler serves the tool schema as JSON without authentication. The
// definitions come from ToolSpecs, the same source as tools/list.
func SchemaHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		if r.Method == http.MethodHead {
			return
		}
		encoder := json.NewEncoder(w)
		encoder.SetEscapeHTML(false)
		encoder.SetIndent("", "  ")
		_ = encoder.Encode(buildSchemaDocument())
	})
}
