// Package dotenv parses .env files for import into sealbox.
//
// Supported syntax: KEY=VALUE lines, optional `export ` prefix, full-line and
// trailing comments, single quotes (literal), and double quotes with
// \n \t \r \" \\ escapes — double-quoted values may span multiple lines
// (certificates, multi-line keys).
package dotenv

import (
	"fmt"
	"strings"
)

// KV is one parsed assignment.
type KV struct {
	Key   string
	Value string
	Line  int
}

// Parse parses dotenv content. It never modifies anything on disk.
func Parse(data []byte) ([]KV, error) {
	s := strings.ReplaceAll(string(data), "\r\n", "\n")
	s = strings.TrimPrefix(s, "\uFEFF")
	var out []KV
	i, line, n := 0, 1, len(s)
	for i < n {
		// Skip blank space, newlines and full-line comments.
		for i < n {
			switch s[i] {
			case '\n':
				line++
				i++
			case ' ', '\t':
				i++
			case '#':
				for i < n && s[i] != '\n' {
					i++
				}
			default:
				goto key
			}
		}
	key:
		if i >= n {
			break
		}
		startLine := line
		j := i
		for j < n && isKeyChar(s[j]) {
			j++
		}
		key := s[i:j]
		if key == "export" && j < n && (s[j] == ' ' || s[j] == '\t') {
			i = j
			for i < n && (s[i] == ' ' || s[i] == '\t') {
				i++
			}
			j = i
			for j < n && isKeyChar(s[j]) {
				j++
			}
			key = s[i:j]
		}
		if key == "" {
			return nil, fmt.Errorf("line %d: expected KEY=VALUE", startLine)
		}
		i = j
		for i < n && (s[i] == ' ' || s[i] == '\t') {
			i++
		}
		if i >= n || s[i] != '=' {
			return nil, fmt.Errorf("line %d: expected '=' after %q", startLine, key)
		}
		i++
		for i < n && (s[i] == ' ' || s[i] == '\t') {
			i++
		}
		var val string
		if i < n && (s[i] == '"' || s[i] == '\'') {
			q := s[i]
			i++
			var b strings.Builder
			closed := false
			for i < n {
				c := s[i]
				if c == q {
					i++
					closed = true
					break
				}
				if c == '\\' && q == '"' && i+1 < n {
					i++
					switch s[i] {
					case 'n':
						b.WriteByte('\n')
					case 't':
						b.WriteByte('\t')
					case 'r':
						b.WriteByte('\r')
					case '"':
						b.WriteByte('"')
					case '\\':
						b.WriteByte('\\')
					default:
						b.WriteByte('\\')
						b.WriteByte(s[i])
					}
					i++
					continue
				}
				if c == '\n' {
					line++
				}
				b.WriteByte(c)
				i++
			}
			if !closed {
				return nil, fmt.Errorf("line %d: unterminated quote in value of %q", startLine, key)
			}
			val = b.String()
			// Only whitespace or a comment may follow a quoted value.
			for i < n && s[i] != '\n' {
				if s[i] == ' ' || s[i] == '\t' {
					i++
					continue
				}
				if s[i] == '#' {
					for i < n && s[i] != '\n' {
						i++
					}
					break
				}
				return nil, fmt.Errorf("line %d: unexpected characters after quoted value of %q", line, key)
			}
		} else {
			j := i
			for j < n && s[j] != '\n' {
				j++
			}
			raw := s[i:j]
			// Trailing comment: first '#' preceded by whitespace.
			if idx := strings.Index(raw, " #"); idx >= 0 {
				raw = raw[:idx]
			}
			if idx := strings.Index(raw, "\t#"); idx >= 0 {
				raw = raw[:idx]
			}
			val = strings.TrimSpace(raw)
			i = j
		}
		out = append(out, KV{Key: key, Value: val, Line: startLine})
	}
	return out, nil
}

func isKeyChar(c byte) bool {
	return c == '_' || c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9'
}
