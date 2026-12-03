package mcpserver

import (
	"regexp"
	"strings"

	"golang.org/x/net/html"
)

// Extracted URLs are returned verbatim for the AI to judge. The only filter
// here is a protocol allowlist (http/https); there is no password-reset or
// other sensitive-word classification in code.

const maxBodyChars = 20000

var (
	urlRE       = regexp.MustCompile(`(?i)https?://[^\s<>"']+`)
	sixDigitsRE = regexp.MustCompile(`\d{6}`)
	alnumRE     = regexp.MustCompile(`\b[A-Za-z0-9]{4,8}\b`)
)

var blockTags = map[string]bool{
	"br": true, "p": true, "div": true, "li": true, "tr": true,
	"section": true, "article": true, "table": true,
	"h1": true, "h2": true, "h3": true, "h4": true, "h5": true, "h6": true,
}

func isBlockTag(name string) bool { return blockTags[name] }

// htmlToText strips scripts/styles, decodes entities and returns compact text.
func htmlToText(raw string) string {
	if raw == "" {
		return ""
	}
	tokenizer := html.NewTokenizer(strings.NewReader(raw))
	var builder strings.Builder
	skipDepth := 0
	for {
		tokenType := tokenizer.Next()
		if tokenType == html.ErrorToken {
			break
		}
		switch tokenType {
		case html.StartTagToken, html.EndTagToken, html.SelfClosingTagToken:
			name, _ := tokenizer.TagName()
			tag := string(name)
			if tag == "script" || tag == "style" || tag == "noscript" {
				if tokenType == html.StartTagToken {
					skipDepth++
				} else if tokenType == html.EndTagToken && skipDepth > 0 {
					skipDepth--
				}
				continue
			}
			if skipDepth == 0 && isBlockTag(tag) {
				builder.WriteByte('\n')
			}
		case html.TextToken:
			if skipDepth == 0 {
				builder.WriteString(string(tokenizer.Text()))
			}
		}
	}
	lines := strings.Split(builder.String(), "\n")
	kept := make([]string, 0, len(lines))
	for _, line := range lines {
		line = strings.Join(strings.Fields(line), " ")
		if line != "" {
			kept = append(kept, line)
		}
	}
	text := strings.Join(kept, "\n")
	if len(text) > maxBodyChars {
		return text[:maxBodyChars]
	}
	return text
}

func isDigitByte(b byte) bool { return b >= '0' && b <= '9' }

func hasDigit(s string) bool {
	for i := 0; i < len(s); i++ {
		if isDigitByte(s[i]) {
			return true
		}
	}
	return false
}

func allDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if !isDigitByte(s[i]) {
			return false
		}
	}
	return true
}

func isUpperToken(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 'A' || s[i] > 'Z' {
			return false
		}
	}
	return true
}

// extractCode prefers a standalone 6-digit code, then a 4-8 char token.
func extractCode(text string) string {
	for _, match := range sixDigitsRE.FindAllStringIndex(text, -1) {
		beforeOK := match[0] == 0 || !isDigitByte(text[match[0]-1])
		afterOK := match[1] == len(text) || !isDigitByte(text[match[1]])
		if beforeOK && afterOK {
			return text[match[0]:match[1]]
		}
	}
	candidates := alnumRE.FindAllString(text, -1)
	for _, candidate := range candidates {
		if hasDigit(candidate) && !allDigits(candidate) {
			return candidate
		}
	}
	for _, candidate := range candidates {
		if isUpperToken(candidate) {
			return candidate
		}
	}
	return ""
}

func attributeURLs(raw string) []string {
	if raw == "" {
		return nil
	}
	tokenizer := html.NewTokenizer(strings.NewReader(raw))
	var urls []string
	for {
		tokenType := tokenizer.Next()
		if tokenType == html.ErrorToken {
			break
		}
		if tokenType != html.StartTagToken && tokenType != html.SelfClosingTagToken {
			continue
		}
		for {
			key, value, more := tokenizer.TagAttr()
			name := strings.ToLower(string(key))
			if (name == "href" || name == "src") && len(value) > 0 {
				urls = append(urls, string(value))
			}
			if !more {
				break
			}
		}
	}
	return urls
}

func cleanURL(value string) string {
	value = strings.TrimRight(value, ".,;")
	for strings.HasSuffix(value, ")") && strings.Count(value, ")") > strings.Count(value, "(") {
		value = strings.TrimSuffix(value, ")")
	}
	return value
}

func extractURLs(text, rawHTML string) []string {
	candidates := append([]string(nil), urlRE.FindAllString(text, -1)...)
	candidates = append(candidates, attributeURLs(rawHTML)...)
	result := make([]string, 0, len(candidates))
	seen := map[string]bool{}
	for _, candidate := range candidates {
		url := cleanURL(strings.TrimSpace(candidate))
		lower := strings.ToLower(url)
		if !strings.HasPrefix(lower, "http://") && !strings.HasPrefix(lower, "https://") {
			continue
		}
		if !seen[url] {
			seen[url] = true
			result = append(result, url)
		}
	}
	return result
}
