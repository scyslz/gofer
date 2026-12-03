package mcpserver

import (
	"strings"
	"testing"
)

func TestHTMLToTextDropsScriptStyleAndUnescapes(t *testing.T) {
	raw := `<p>Hello &amp; bye</p><script>alert('bad')</script><style>.x{color:red}</style><div>Line two</div>`
	text := htmlToText(raw)
	if !strings.Contains(text, "Hello & bye") {
		t.Fatalf("entity not decoded: %q", text)
	}
	if strings.Contains(text, "bad") || strings.Contains(text, "color:red") {
		t.Fatalf("script/style leaked into text: %q", text)
	}
	if !strings.Contains(text, "Line two") {
		t.Fatalf("body text missing: %q", text)
	}
}

func TestHTMLToTextTruncatesAt20000(t *testing.T) {
	text := htmlToText(strings.Repeat("a", 25000))
	if len(text) != maxBodyChars {
		t.Fatalf("truncated length = %d, want %d", len(text), maxBodyChars)
	}
}

func TestExtractCodeSixDigitsWins(t *testing.T) {
	if got := extractCode("code 12345 then 654321 end"); got != "654321" {
		t.Fatalf("code = %q, want 654321", got)
	}
	if got := extractCode("code 1234567"); got != "" {
		t.Fatalf("7-digit run must not match: %q", got)
	}
}

func TestExtractCodeAlphanumeric(t *testing.T) {
	if got := extractCode("your token is A1B2C3 now"); got != "A1B2C3" {
		t.Fatalf("code = %q, want A1B2C3", got)
	}
	if got := extractCode("Your verification code"); got != "" {
		t.Fatalf("ordinary words must not become a code: %q", got)
	}
}

func TestExtractURLsProtocolAllowlist(t *testing.T) {
	body := "go https://verify.example.test/x?a=1 javascript:alert(1) data:text/html,hi file:///etc/passwd http://ok.example.test"
	urls := extractURLs(body, `<a href="javascript:alert(2)">x</a><a href="https://link.example.test/y">y</a>`)
	want := []string{"https://verify.example.test/x?a=1", "http://ok.example.test", "https://link.example.test/y"}
	if len(urls) != len(want) {
		t.Fatalf("urls = %#v, want %#v", urls, want)
	}
	for i := range want {
		if urls[i] != want[i] {
			t.Fatalf("urls[%d] = %q, want %q", i, urls[i], want[i])
		}
	}
}
