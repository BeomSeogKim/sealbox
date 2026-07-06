package redact

import (
	"bytes"
	"strings"
	"testing"
)

func redactAll(t *testing.T, secrets map[string]string, input string, chunk int) string {
	t.Helper()
	var out bytes.Buffer
	r := New(&out, secrets)
	for i := 0; i < len(input); i += chunk {
		end := i + chunk
		if end > len(input) {
			end = len(input)
		}
		if _, err := r.Write([]byte(input[i:end])); err != nil {
			t.Fatal(err)
		}
	}
	if err := r.Flush(); err != nil {
		t.Fatal(err)
	}
	return out.String()
}

func TestBasicReplacement(t *testing.T) {
	got := redactAll(t, map[string]string{"[S:k]": "SUPERSECRET"}, "token=SUPERSECRET done", 1024)
	want := "token=[S:k] done"
	if got != want {
		t.Fatalf("got %q want %q", got, want)
	}
}

// The critical case: a secret split across arbitrary chunk boundaries must
// still be masked — including 1-byte writes.
func TestSecretSplitAcrossChunks(t *testing.T) {
	secrets := map[string]string{"[S:api]": "SUPERSECRETVALUE42"}
	input := "prefix SUPERSECRETVALUE42 suffix and again SUPERSECRETVALUE42!"
	for _, chunk := range []int{1, 2, 3, 5, 7, 16, 1000} {
		got := redactAll(t, secrets, input, chunk)
		if strings.Contains(got, "SUPERSECRETVALUE42") {
			t.Fatalf("chunk=%d leaked the secret: %q", chunk, got)
		}
		if strings.Count(got, "[S:api]") != 2 {
			t.Fatalf("chunk=%d wrong replacement count: %q", chunk, got)
		}
	}
}

func TestMultipleSecretsLongestFirst(t *testing.T) {
	secrets := map[string]string{
		"[S:long]":  "abcdef123456",
		"[S:short]": "abcdef",
	}
	got := redactAll(t, secrets, "x abcdef123456 y abcdef z", 4)
	if got != "x [S:long] y [S:short] z" {
		t.Fatalf("got %q", got)
	}
}

func TestShortValuesNotRedacted(t *testing.T) {
	got := redactAll(t, map[string]string{"[S:tiny]": "ab"}, "ab ab ab", 1024)
	if got != "ab ab ab" {
		t.Fatalf("short value should pass through, got %q", got)
	}
}

func TestNoSecretsPassthrough(t *testing.T) {
	got := redactAll(t, nil, "hello world", 3)
	if got != "hello world" {
		t.Fatalf("got %q", got)
	}
}

func TestMultilineOutput(t *testing.T) {
	secrets := map[string]string{"[S:pw]": "hunter22"}
	in := "line1\npw=hunter22\nline3\n"
	got := redactAll(t, secrets, in, 5)
	if got != "line1\npw=[S:pw]\nline3\n" {
		t.Fatalf("got %q", got)
	}
}
