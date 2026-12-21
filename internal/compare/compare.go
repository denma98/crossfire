// Package compare normalises HTTP responses and measures how alike two
// are, ignoring values that change between otherwise identical requests.
package compare

import (
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strings"
)

// Volatile keys are dropped before comparing.
var Volatile = regexp.MustCompile(`(?i)(time|date|_at$|[a-z]At$|nonce|csrf|xsrf|request_?id|trace|span|token|expires|expiry|etag|signature|session|last_?login|updated|created|generated|uptime|random)`)

var (
	reTS   = regexp.MustCompile(`\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:?\d{2})?`)
	reHexL = regexp.MustCompile(`(?i)\b[0-9a-f]{24,}\b`)
)

// Flatten turns a body into path=value leaves. Non-JSON bodies become one
// leaf per whitespace-separated token.
func Flatten(body []byte) (map[string]string, bool) {
	var v any
	if err := json.Unmarshal(body, &v); err == nil {
		out := map[string]string{}
		flatten(v, "", out)
		return out, true
	}
	s := reTS.ReplaceAllString(string(body), "<ts>")
	s = reHexL.ReplaceAllString(s, "<hex>")
	out := map[string]string{}
	for i, tok := range strings.Fields(s) {
		out[fmt.Sprintf("t%d", i)] = tok
	}
	return out, false
}

func flatten(v any, prefix string, out map[string]string) {
	switch t := v.(type) {
	case map[string]any:
		for k, c := range t {
			if Volatile.MatchString(k) {
				continue
			}
			flatten(c, prefix+"."+k, out)
		}
	case []any:
		for i, c := range t {
			flatten(c, fmt.Sprintf("%s[%d]", prefix, i), out)
		}
	default:
		s := fmt.Sprint(t)
		if str, ok := t.(string); ok {
			s = reTS.ReplaceAllString(str, "<ts>")
		}
		if prefix == "" {
			prefix = "."
		}
		out[prefix] = s
	}
}

// Similarity is the share of leaves two bodies have in common (1 = same
// after normalising). Two empty bodies are similar.
func Similarity(a, b []byte) float64 {
	fa, _ := Flatten(a)
	fb, _ := Flatten(b)
	if len(fa) == 0 && len(fb) == 0 {
		return 1
	}
	common := 0
	for k, v := range fa {
		if fb[k] == v {
			common++
		}
	}
	n := len(fa)
	if len(fb) > n {
		n = len(fb)
	}
	return float64(common) / float64(n)
}

// Shape is a body's structure (keys and types, no values), used to tell an
// error document from a data document.
func Shape(body []byte) string {
	var v any
	if json.Unmarshal(body, &v) != nil {
		return "text"
	}
	var keys []string
	var walk func(v any, p string)
	walk = func(v any, p string) {
		switch t := v.(type) {
		case map[string]any:
			for k, c := range t {
				walk(c, p+"."+k)
			}
		case []any:
			if len(t) > 0 {
				walk(t[0], p+"[]")
			} else {
				keys = append(keys, p+"[]")
			}
		default:
			keys = append(keys, fmt.Sprintf("%s:%T", p, t))
		}
	}
	walk(v, "")
	sort.Strings(keys)
	return strings.Join(keys, ",")
}

// Contains reports whether any of the values appear in the body.
func Contains(body []byte, vals []string) []string {
	s := string(body)
	var hit []string
	for _, v := range vals {
		if len(v) < 3 {
			continue
		}
		if strings.Contains(s, v) {
			hit = append(hit, v)
		}
	}
	return hit
}

// ContainsValue reports whether a JSON body has a leaf equal to v (so the
// ID "12" doesn't match "1234"); for non-JSON it checks for v as a token.
func ContainsValue(body []byte, v string) bool {
	leaves, isJSON := Flatten(body)
	for _, l := range leaves {
		if l == v {
			return true
		}
	}
	if !isJSON {
		return regexp.MustCompile(`(^|[^A-Za-z0-9])` + regexp.QuoteMeta(v) + `([^A-Za-z0-9]|$)`).Match(body)
	}
	return false
}
