package dotenv

import (
	"reflect"
	"testing"
)

func TestParse(t *testing.T) {
	input := `# full-line comment
FOO=bar
export BAZ=qux
SPACED = value with spaces
QUOTED="line1\nline2 with \"quotes\""
SINGLE='literal \n stays'
INLINE=value # trailing comment
HASHVAL=abc#notcomment
EMPTY=
URL=postgresql://user:pw@127.0.0.1:5432/db
MULTI="-----BEGIN KEY-----
abc123
-----END KEY-----"
`
	got, err := Parse([]byte(input))
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"FOO":     "bar",
		"BAZ":     "qux",
		"SPACED":  "value with spaces",
		"QUOTED":  "line1\nline2 with \"quotes\"",
		"SINGLE":  `literal \n stays`,
		"INLINE":  "value",
		"HASHVAL": "abc#notcomment",
		"EMPTY":   "",
		"URL":     "postgresql://user:pw@127.0.0.1:5432/db",
		"MULTI":   "-----BEGIN KEY-----\nabc123\n-----END KEY-----",
	}
	gotMap := map[string]string{}
	for _, kv := range got {
		gotMap[kv.Key] = kv.Value
	}
	if !reflect.DeepEqual(gotMap, want) {
		t.Fatalf("mismatch:\n got  %#v\n want %#v", gotMap, want)
	}
}

func TestParseCRLF(t *testing.T) {
	got, err := Parse([]byte("A=1\r\nB=2\r\n"))
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].Value != "1" || got[1].Value != "2" {
		t.Fatalf("CRLF parse wrong: %#v", got)
	}
}

func TestParseValueWithEquals(t *testing.T) {
	got, err := Parse([]byte("SIG=a=b=c\n"))
	if err != nil {
		t.Fatal(err)
	}
	if got[0].Value != "a=b=c" {
		t.Fatalf("got %q", got[0].Value)
	}
}

func TestParseErrors(t *testing.T) {
	if _, err := Parse([]byte(`KEY="unterminated`)); err == nil {
		t.Fatal("unterminated quote accepted")
	}
	if _, err := Parse([]byte("NOVALUE\n")); err == nil {
		t.Fatal("missing = accepted")
	}
}

func TestLineNumbers(t *testing.T) {
	got, err := Parse([]byte("\n\n# c\nX=1\n"))
	if err != nil {
		t.Fatal(err)
	}
	if got[0].Line != 4 {
		t.Fatalf("line number %d, want 4", got[0].Line)
	}
}
