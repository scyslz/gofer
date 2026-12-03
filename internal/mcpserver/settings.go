package mcpserver

import (
	"bufio"
	"os"
	"path/filepath"
	"strings"
)

// Files live under Gofer's data directory unless an environment variable
// overrides them. No token, password or session value is ever logged.
func mcpDir(dataDir string) string {
	if value := strings.TrimSpace(os.Getenv("GOFER_MCP_DIR")); value != "" {
		return value
	}
	return filepath.Join(dataDir, "mcp")
}

func configPathFor(dataDir string) string {
	if value := strings.TrimSpace(os.Getenv("GOFER_MCP_CONFIG_FILE")); value != "" {
		return value
	}
	return filepath.Join(mcpDir(dataDir), "mcp.json")
}

func readTokensFor(dataDir string) []string {
	path := filepath.Join(mcpDir(dataDir), "mcp.token")
	if value := strings.TrimSpace(os.Getenv("GOFER_MCP_TOKEN_FILE")); value != "" {
		path = value
	}
	file, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer file.Close()
	var tokens []string
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		tokens = append(tokens, line)
	}
	return tokens
}

func adminTokenFromEnv() string {
	return strings.TrimSpace(os.Getenv("GOFER_MCP_ADMIN_TOKEN"))
}
