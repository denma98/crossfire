// Package ids finds object identifiers in HTTP traffic, groups them by the
// kind of object they name, and swaps them in requests.
package ids

import (
	"encoding/json"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

var (
	reNumeric = regexp.MustCompile(`^\d{1,19}$`)
	reUUID    = regexp.MustCompile(`(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	reHex     = regexp.MustCompile(`(?i)^[0-9a-f]{16,64}$`)
	reMixed   = regexp.MustCompile(`^[A-Za-z0-9_-]{8,64}$`)
	reDigit   = regexp.MustCompile(`\d`)
	reIDKey   = regexp.MustCompile(`(?i)(^id$|^uuid$|^guid$|_id$|_uuid$|[a-z]Id$|[a-z]ID$|[a-z]Uuid$|^.*_?(number|no|num)$)`)
)

// Shape is the lexical form of an ID.
type Shape string

const (
	Numeric Shape = "numeric"
	UUID    Shape = "uuid"
	Opaque  Shape = "opaque"
	Name    Shape = "name" // a marker such as a username used as an ID
)

// ShapeOf classifies a value, or returns "" when it does not look like an ID.
func ShapeOf(v string) Shape {
	switch {
	case reNumeric.MatchString(v):
		return Numeric
	case reUUID.MatchString(v):
		return UUID
	case reHex.MatchString(v):
		return Opaque
	case reMixed.MatchString(v) && reDigit.MatchString(v) && strings.ContainsAny(v, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"):
		return Opaque
	}
	return ""
}

// Where is the part of a request holding an ID.
type Where string

const (
	Path  Where = "path"
	Query Where = "query"
	Body  Where = "body"
	Resp  Where = "response"
)

// Loc is one ID occurrence.
type Loc struct {
	Where Where    `json:"where"`
	Key   string   `json:"key"`            // path segment index, query param, or JSON path
	Path  []string `json:"-"`              // JSON path tokens (body/response)
	Kind  string   `json:"kind,omitempty"` // normalised object kind, e.g. "order"
	Shape Shape    `json:"shape"`
	Value string   `json:"value"`
}

// NormKind turns "orders", "order_id", "orderId" into "order".
func NormKind(k string) string {
	k = strings.ToLower(k)
	for _, suf := range []string{"_uuid", "uuid", "_id", "-id", "id", "_number", "number", "_no", "_num"} {
		if len(k) > len(suf) && strings.HasSuffix(k, suf) {
			k = strings.TrimSuffix(k, suf)
			break
		}
	}
	k = strings.Trim(k, "_-.")
	if strings.HasSuffix(k, "ies") {
		k = strings.TrimSuffix(k, "ies") + "y"
	} else if strings.HasSuffix(k, "s") && !strings.HasSuffix(k, "ss") && len(k) > 3 {
		k = strings.TrimSuffix(k, "s")
	}
	if k == "id" || k == "uuid" {
		return ""
	}
	return k
}

// Template returns the path with ID segments replaced by {id} and the IDs
// found. markers are values (usernames, …) that also count as IDs.
func Template(path string, markers map[string]bool) (string, []Loc) {
	segs := strings.Split(path, "/")
	var locs []Loc
	prev := ""
	out := make([]string, len(segs))
	for i, s := range segs {
		dec, err := url.PathUnescape(s)
		if err != nil {
			dec = s
		}
		shape := ShapeOf(dec)
		if shape == "" && markers[dec] {
			shape = Name
		}
		if shape == "" || dec == "" {
			out[i] = s
			if s != "" && !isVersion(s) {
				prev = s
			}
			continue
		}
		out[i] = "{id}"
		locs = append(locs, Loc{Where: Path, Key: strconv.Itoa(i), Kind: NormKind(prev), Shape: shape, Value: dec})
	}
	return strings.Join(out, "/"), locs
}

func isVersion(s string) bool {
	return regexp.MustCompile(`^v\d+(\.\d+)?$`).MatchString(s)
}

// FromQuery finds IDs in query parameters.
func FromQuery(q url.Values, markers map[string]bool) []Loc {
	var locs []Loc
	keys := make([]string, 0, len(q))
	for k := range q {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		for _, v := range q[k] {
			if l, ok := classify(k, v, "", markers); ok {
				l.Where, l.Key = Query, k
				locs = append(locs, l)
			}
		}
	}
	return locs
}

func classify(key, val, parent string, markers map[string]bool) (Loc, bool) {
	shape := ShapeOf(val)
	idKey := reIDKey.MatchString(key)
	if shape == "" && markers[val] && (idKey || isNameKey(key)) {
		shape = Name
	}
	if shape == "" || !(idKey || shape == UUID || shape == Name) {
		return Loc{}, false
	}
	kind := NormKind(key)
	if kind == "" {
		kind = NormKind(parent)
	}
	return Loc{Kind: kind, Shape: shape, Value: val}, true
}

func isNameKey(k string) bool {
	k = strings.ToLower(k)
	return k == "username" || k == "user" || k == "login" || k == "email" || k == "owner" || k == "account"
}

// FromJSON finds IDs in a JSON document. defaultKind names the object a
// top-level "id" belongs to (usually the path's resource).
func FromJSON(body []byte, where Where, defaultKind string, markers map[string]bool) []Loc {
	var v any
	if json.Unmarshal(body, &v) != nil {
		return nil
	}
	var locs []Loc
	var walk func(v any, path []string, parent string)
	walk = func(v any, path []string, parent string) {
		switch t := v.(type) {
		case map[string]any:
			keys := make([]string, 0, len(t))
			for k := range t {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				p := append(append([]string(nil), path...), k)
				switch c := t[k].(type) {
				case string:
					if l, ok := classify(k, c, parent, markers); ok {
						l.Where, l.Path, l.Key = where, p, strings.Join(p, ".")
						locs = append(locs, l)
					}
				case float64:
					if c == float64(int64(c)) && c >= 0 {
						if l, ok := classify(k, strconv.FormatInt(int64(c), 10), parent, markers); ok {
							l.Where, l.Path, l.Key = where, p, strings.Join(p, ".")
							locs = append(locs, l)
						}
					}
				default:
					walk(c, p, k)
				}
			}
		case []any:
			for i, c := range t {
				walk(c, append(append([]string(nil), path...), strconv.Itoa(i)), parent)
			}
		}
	}
	walk(v, nil, defaultKind)
	return locs
}

// Set returns a copy of the JSON body with the value at path replaced,
// keeping a number a number when the new value is numeric.
func Set(body []byte, path []string, val string) ([]byte, bool) {
	var root any
	if json.Unmarshal(body, &root) != nil {
		return nil, false
	}
	var set func(v any, i int) (any, bool)
	set = func(v any, i int) (any, bool) {
		if i == len(path) {
			if _, wasNum := v.(float64); wasNum {
				if n, err := strconv.ParseFloat(val, 64); err == nil {
					return n, true
				}
			}
			return val, true
		}
		switch t := v.(type) {
		case map[string]any:
			c, ok := t[path[i]]
			if !ok {
				return v, false
			}
			nv, ok := set(c, i+1)
			t[path[i]] = nv
			return t, ok
		case []any:
			n, err := strconv.Atoi(path[i])
			if err != nil || n >= len(t) {
				return v, false
			}
			nv, ok := set(t[n], i+1)
			t[n] = nv
			return t, ok
		}
		return v, false
	}
	nv, ok := set(root, 0)
	if !ok {
		return nil, false
	}
	b, err := json.Marshal(nv)
	return b, err == nil
}

// SetPath replaces path segment i.
func SetPath(path string, i int, val string) string {
	segs := strings.Split(path, "/")
	if i < len(segs) {
		segs[i] = url.PathEscape(val)
	}
	return strings.Join(segs, "/")
}
