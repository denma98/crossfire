package engine

import (
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"

	"github.com/denma98/crossfire/internal/config"
	"github.com/denma98/crossfire/internal/har"
	"github.com/denma98/crossfire/internal/ids"
)

// Exchange is one recorded request worth testing.
type Exchange struct {
	Entry    har.Entry
	URL      *url.URL // rebased
	Template string   // METHOD /path/{id}
	Locs     []ids.Loc
	RespLocs []ids.Loc
}

// Session is an identity with its traffic and the IDs it owns.
type Session struct {
	ID        *config.Identity
	Name      string
	Level     int
	Auth      http.Header
	Markers   []string
	Exchanges []*Exchange
	Seen      map[string]bool
	// Owned are ID values seen only in this identity's traffic.
	Owned map[string]bool
	// OwnedByKind indexes owned IDs for swapping.
	OwnedByKind map[string][]ids.Loc
	templates   map[string]bool
}

// skippable response types: static assets carry no object data.
func skippable(mime string) bool {
	if mime == "" || strings.Contains(mime, "json") || strings.HasPrefix(mime, "text/plain") || strings.Contains(mime, "xml") {
		return false
	}
	return true
}

func markerSet(c *config.Config) map[string]bool {
	m := map[string]bool{}
	for _, id := range c.Identities {
		for _, v := range id.Markers {
			if v != "" {
				m[v] = true
			}
		}
	}
	return m
}

// LoadSessions reads every identity's HARs and harvests IDs.
func LoadSessions(c *config.Config, stats *Stats) ([]*Session, error) {
	markers := markerSet(c)
	var out []*Session
	for i := range c.Identities {
		id := &c.Identities[i]
		s := &Session{ID: id, Name: id.Name, Level: id.LevelOf(), Markers: id.Markers,
			Seen: map[string]bool{}, Owned: map[string]bool{}, OwnedByKind: map[string][]ids.Loc{}, templates: map[string]bool{}}
		s.Auth = http.Header{}
		for k, v := range id.Headers {
			s.Auth.Set(k, v)
		}
		for _, path := range id.HAR {
			f, err := har.Load(path)
			if err != nil {
				return nil, err
			}
			for _, e := range f.Log.Entries {
				u, err := url.Parse(e.Request.URL)
				if err != nil || u.Host == "" {
					continue
				}
				u = c.Rebase(u)
				if len(id.Headers) == 0 {
					for _, h := range e.Request.Headers {
						if c.IsAuthHeader(h.Name) && h.Value != "" {
							s.Auth.Set(h.Name, h.Value)
						}
					}
				}
				if !c.Allowed(u) {
					stats.OutOfScope++
					continue
				}
				if c.Ignored(u.Path) || e.Response.Status < 200 || e.Response.Status > 299 || skippable(e.Response.MimeType()) {
					stats.Filtered++
					continue
				}
				x := &Exchange{Entry: e, URL: u}
				tmpl, locs := ids.Template(u.Path, markers)
				x.Template = strings.ToUpper(e.Request.Method) + " " + tmpl
				x.Locs = append(locs, ids.FromQuery(u.Query(), markers)...)
				if b := e.Request.Body(); b != "" {
					x.Locs = append(x.Locs, ids.FromJSON([]byte(b), ids.Body, lastKind(locs, u.Path), markers)...)
				}
				x.RespLocs = ids.FromJSON(e.Response.Body(), ids.Resp, lastKind(locs, u.Path), markers)
				for _, l := range append(append([]ids.Loc(nil), x.Locs...), x.RespLocs...) {
					s.Seen[idKey(l)] = true
				}
				s.templates[x.Template] = true
				s.Exchanges = append(s.Exchanges, x)
			}
		}
		out = append(out, s)
	}
	learnVariables(out)
	// Ownership: seen only by this identity (markers always count).
	for _, s := range out {
		for v := range s.Seen {
			shared := false
			for _, o := range out {
				// A more privileged identity seeing everything (an admin listing
				// all users) does not make an ID shared.
				if o != s && o.Seen[v] && o.Level <= s.Level {
					shared = true
					break
				}
			}
			if !shared {
				s.Owned[v] = true
			}
		}
		for _, m := range s.Markers {
			s.Owned["*\x00"+m] = true
		}
		seenKind := map[string]bool{}
		for _, x := range s.Exchanges {
			for _, l := range append(append([]ids.Loc(nil), x.Locs...), x.RespLocs...) {
				k := l.Kind + "\x00" + l.Value
				if s.owns(l) && !seenKind[k] {
					seenKind[k] = true
					s.OwnedByKind[l.Kind] = append(s.OwnedByKind[l.Kind], l)
				}
			}
		}
		for k := range s.OwnedByKind {
			sort.SliceStable(s.OwnedByKind[k], func(i, j int) bool { return s.OwnedByKind[k][i].Where < s.OwnedByKind[k][j].Where })
		}
	}
	// The unauthenticated identity.
	out = append(out, &Session{Name: config.Anonymous, Level: 0, Auth: http.Header{}, Seen: map[string]bool{}, Owned: map[string]bool{}, OwnedByKind: map[string][]ids.Loc{}, templates: map[string]bool{}})
	return out, nil
}

func lastKind(locs []ids.Loc, path string) string {
	if len(locs) > 0 {
		return locs[len(locs)-1].Kind
	}
	segs := strings.Split(strings.Trim(path, "/"), "/")
	return ids.NormKind(segs[len(segs)-1])
}

func (s *Session) String() string {
	return fmt.Sprintf("%s (level %d, %d requests, %d owned IDs)", s.Name, s.Level, len(s.Exchanges), len(s.Owned))
}

// idKey qualifies an ID by the kind of object it names, so product 1 and
// user 1 are different IDs.
func idKey(l ids.Loc) string { return l.Kind + "\x00" + l.Value }

func (s *Session) owns(l ids.Loc) bool {
	return s.Owned[idKey(l)] || s.Owned["*\x00"+l.Value]
}

func (s *Session) saw(l ids.Loc) bool { return s.Seen[idKey(l)] }

// ownedValues lists the owned ID values (without kinds).
func (s *Session) ownedValues() []string {
	var out []string
	seen := map[string]bool{}
	for k := range s.Owned {
		_, v, _ := strings.Cut(k, "\x00")
		if !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	sort.Strings(out)
	return out
}

func (s *Session) sawValue(v string) bool {
	for k := range s.Seen {
		if strings.HasSuffix(k, "\x00"+v) {
			return true
		}
	}
	return false
}

// learnVariables finds path segments that are IDs without looking like one
// (book titles, slugs): the same route recorded by two identities that
// differs in exactly one segment. That segment becomes an {id}.
func learnVariables(sessions []*Session) {
	type rec struct {
		s    *Session
		x    *Exchange
		segs []string
	}
	groups := map[string][]rec{}
	for _, s := range sessions {
		for _, x := range s.Exchanges {
			method, tmpl, _ := strings.Cut(x.Template, " ")
			segs := strings.Split(tmpl, "/")
			k := method + "|" + strconv.Itoa(len(segs))
			groups[k] = append(groups[k], rec{s, x, segs})
		}
	}
	for _, g := range groups {
		vars := map[int]bool{}
		for i := range g {
			for j := i + 1; j < len(g); j++ {
				if g[i].s == g[j].s {
					continue
				}
				diff := -1
				n := 0
				for p := range g[i].segs {
					if g[i].segs[p] != g[j].segs[p] {
						diff, n = p, n+1
					}
				}
				if n == 1 && g[i].segs[diff] != "{id}" && g[j].segs[diff] != "{id}" && diff > 1 {
					vars[diff] = true
				}
			}
		}
		// A real variable has per-identity values: a literal such as
		// "users" or "orders" appears in several identities' traffic.
		for p := range vars {
			owners := map[string]map[*Session]bool{}
			for _, r := range g {
				v := r.segs[p]
				if owners[v] == nil {
					owners[v] = map[*Session]bool{}
				}
				owners[v][r.s] = true
			}
			for v, o := range owners {
				if len(o) > 1 && v != "{id}" {
					delete(vars, p)
					break
				}
			}
		}
		if len(vars) == 0 {
			continue
		}
		for _, r := range g {
			changed := false
			for p := range vars {
				if r.segs[p] == "{id}" || r.segs[p] == "" {
					continue
				}
				raw := strings.Split(r.x.URL.Path, "/")
				if p >= len(raw) {
					continue
				}
				val, err := url.PathUnescape(raw[p])
				if err != nil {
					val = raw[p]
				}
				r.x.Locs = append(r.x.Locs, ids.Loc{Where: ids.Path, Key: strconv.Itoa(p), Kind: ids.NormKind(r.segs[p-1]), Shape: ids.Name, Value: val})
				r.s.Seen[idKey(r.x.Locs[len(r.x.Locs)-1])] = true
				r.segs[p] = "{id}"
				changed = true
			}
			if changed {
				delete(r.s.templates, r.x.Template)
				method, _, _ := strings.Cut(r.x.Template, " ")
				r.x.Template = method + " " + strings.Join(r.segs, "/")
				r.s.templates[r.x.Template] = true
			}
		}
	}
}
