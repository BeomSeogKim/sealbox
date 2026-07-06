// Package redact provides a streaming writer that replaces secret values
// with stable labels before bytes reach their destination. It is safe across
// chunk boundaries: a secret split over multiple Writes is still masked, and
// overlapping secrets resolve longest-first.
package redact

import (
	"bytes"
	"io"
	"sort"
)

// minLen: values shorter than this are not redacted — masking 1–3 character
// strings produces more noise than protection.
const minLen = 4

type pair struct {
	value []byte
	label []byte
}

// Redactor is an io.Writer that masks secret values in a byte stream.
// Call Flush after the stream ends to emit any held-back tail.
type Redactor struct {
	dst   io.Writer
	pairs []pair    // sorted by value length, longest first
	first [256]bool // first bytes of all values, for fast skip
	carry []byte    // raw (unprocessed) tail that may be a secret prefix
}

// New builds a Redactor over dst. secrets maps label → value; occurrences of
// each value are replaced with its label (e.g. "[SEALBOX:proj/API_KEY]").
func New(dst io.Writer, secrets map[string]string) *Redactor {
	r := &Redactor{dst: dst}
	for label, v := range secrets {
		if len(v) < minLen {
			continue
		}
		r.pairs = append(r.pairs, pair{value: []byte(v), label: []byte(label)})
		r.first[v[0]] = true
	}
	sort.Slice(r.pairs, func(i, j int) bool { return len(r.pairs[i].value) > len(r.pairs[j].value) })
	return r
}

// Write masks secrets in the stream and forwards the result. If the buffer
// ends in what could be the prefix of a secret, those raw bytes are held
// back until the next Write (or Flush) decides the match.
func (r *Redactor) Write(p []byte) (int, error) {
	if len(r.pairs) == 0 {
		_, err := r.dst.Write(p)
		return len(p), err
	}
	buf := append(r.carry, p...)
	out, rest := r.scan(buf, false)
	r.carry = rest
	if len(out) > 0 {
		if _, err := r.dst.Write(out); err != nil {
			return 0, err
		}
	}
	return len(p), nil
}

// Flush emits the held-back tail (resolving any pending partial match as
// "not a secret"). Call exactly once, after the stream ends.
func (r *Redactor) Flush() error {
	if len(r.carry) == 0 {
		return nil
	}
	out, _ := r.scan(r.carry, true)
	r.carry = nil
	if len(out) == 0 {
		return nil
	}
	_, err := r.dst.Write(out)
	return err
}

// scan replaces complete secret occurrences in buf, longest-first. Unless
// final, scanning stops at the first position where the remaining bytes are
// a proper prefix of some secret — that raw tail is returned as rest so the
// next chunk can complete (or refute) the match.
func (r *Redactor) scan(buf []byte, final bool) (out, rest []byte) {
	out = make([]byte, 0, len(buf))
	i := 0
	for i < len(buf) {
		if !r.first[buf[i]] {
			out = append(out, buf[i])
			i++
			continue
		}
		matched := false
		for _, pr := range r.pairs {
			v := pr.value
			if len(buf)-i < len(v) {
				if !final && bytes.HasPrefix(v, buf[i:]) {
					return out, append([]byte(nil), buf[i:]...)
				}
				continue
			}
			if bytes.Equal(buf[i:i+len(v)], v) {
				out = append(out, pr.label...)
				i += len(v)
				matched = true
				break
			}
		}
		if !matched {
			out = append(out, buf[i])
			i++
		}
	}
	return out, nil
}
