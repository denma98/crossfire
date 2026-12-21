// Package engine replays recorded traffic across identities and decides
// which replays expose broken object- or function-level authorization.
package engine

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/denma98/crossfire/internal/compare"
	"github.com/denma98/crossfire/internal/config"
	"github.com/denma98/crossfire/internal/ids"
)

// Options controls a run.
type Options struct {
	// Unsafe also replays state-changing methods (POST, PUT, PATCH,
	// DELETE). Off by default: those requests can modify or delete data.
	Unsafe bool
	// RPS caps requests per second (default 5).
	RPS float64
	// Timeout per request (default 15s).
	Timeout time.Duration
	// Threshold is the similarity at or above which a replayed response
	// counts as the same data (default 0.8).
	Threshold float64
	// MaxSwaps caps the foreign IDs tried per ID location (default 2).
	MaxSwaps int
	// Transport, if set, is used instead of the default.
	Transport http.RoundTripper
	Log       io.Writer
}

// Stats summarises a run.
type Stats struct {
	Identities  int `json:"identities"`
	Exchanges   int `json:"exchanges"`
	Requests    int `json:"requestsSent"`
	Enforced    int `json:"enforced"`
	Shared      int `json:"sharedOrOwnData"`
	Filtered    int `json:"filtered"`
	OutOfScope  int `json:"outOfScope"`
	UnsafeSkip  int `json:"unsafeSkipped"`
	StaleSkip   int `json:"controlFailed"`
	Errors      int `json:"errors"`
	SwapsTested int `json:"idSwapsTested"`
}

// Evidence is what a finding is based on.
type Evidence struct {
	Request          string   `json:"request"`
	Status           int      `json:"status"`
	Response         string   `json:"response"`
	OwnerStatus      int      `json:"ownerStatus"`
	OwnerResponse    string   `json:"ownerResponse,omitempty"`
	Similarity       float64  `json:"similarity"`
	LeakedMarkers    []string `json:"leakedMarkers,omitempty"`
	ForeignIDsInBody []string `json:"foreignIDsInResponse,omitempty"`
}

// Finding is one broken authorization check.
type Finding struct {
	Fingerprint string   `json:"fingerprint"`
	Kind        string   `json:"kind"` // BOLA or BFLA
	OWASP       string   `json:"owasp"`
	Severity    string   `json:"severity"`  // high, medium, low
	Technique   string   `json:"technique"` // replay or id-swap
	Endpoint    string   `json:"endpoint"`
	URL         string   `json:"url"`
	Attacker    string   `json:"attacker"`
	Victim      string   `json:"victim"`
	Location    string   `json:"location,omitempty"`
	Title       string   `json:"title"`
	Signals     []string `json:"signals"`
	Evidence    Evidence `json:"evidence"`
}

// Result is the outcome of a run.
type Result struct {
	Findings []Finding `json:"findings"`
	Stats    Stats     `json:"stats"`
	Warnings []string  `json:"warnings,omitempty"`
}

type response struct {
	status int
	body   []byte
	err    error
}

type runner struct {
	cfg  *config.Config
	o    Options
	cl   *http.Client
	mu   sync.Mutex
	last time.Time
	res  *Result
	seen map[string]bool
}

var safeMethods = map[string]bool{"GET": true, "HEAD": true, "OPTIONS": true}

// Run tests every recorded exchange.
func Run(ctx context.Context, cfg *config.Config, o Options) (*Result, error) {
	if len(cfg.Allow) == 0 {
		return nil, fmt.Errorf("no hosts allowed: set \"allow\" in the config or pass --allow (crossfire only sends requests to hosts you list)")
	}
	if o.RPS <= 0 {
		o.RPS = 5
	}
	if o.Timeout == 0 {
		o.Timeout = 15 * time.Second
	}
	if o.Threshold == 0 {
		o.Threshold = 0.8
	}
	if o.MaxSwaps == 0 {
		o.MaxSwaps = 2
	}
	if o.Log == nil {
		o.Log = io.Discard
	}
	tr := o.Transport
	if tr == nil {
		tr = http.DefaultTransport
	}
	r := &runner{cfg: cfg, o: o, res: &Result{}, seen: map[string]bool{},
		cl: &http.Client{Transport: tr, Timeout: o.Timeout,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
	sessions, err := LoadSessions(cfg, &r.res.Stats)
	if err != nil {
		return nil, err
	}
	r.res.Stats.Identities = len(sessions) - 1
	for _, s := range sessions {
		r.res.Stats.Exchanges += len(s.Exchanges)
		if s.Name != config.Anonymous {
			fmt.Fprintf(o.Log, "• %s\n", s)
			if len(s.Exchanges) > 0 && len(s.Auth) == 0 {
				r.warn("%s: no credentials found in its HAR or config; it will be replayed like the anonymous user", s.Name)
			}
		}
	}

	for _, victim := range sessions {
		for _, x := range victim.Exchanges {
			if ctx.Err() != nil {
				return r.res, ctx.Err()
			}
			method := strings.ToUpper(x.Entry.Request.Method)
			if !safeMethods[method] && !o.Unsafe {
				r.res.Stats.UnsafeSkip++
				continue
			}
			// Control: the owner's replay must still work; it is also the
			// fresh baseline for comparison.
			ctrl := r.send(ctx, x, x.URL, []byte(x.Entry.Request.Body()), victim)
			if ctrl.err != nil || ctrl.status < 200 || ctrl.status > 299 {
				r.res.Stats.StaleSkip++
				fmt.Fprintf(o.Log, "  skip %s: replay as %s returned %s (expired session or changed data?)\n", x.Template, victim.Name, statusText(ctrl))
				continue
			}
			for _, attacker := range sessions {
				if attacker == victim {
					continue
				}
				r.replay(ctx, x, victim, attacker, ctrl, sessions)
			}
			// ID swap: x belongs to victim, who here acts as the attacker
			// requesting other identities' objects.
			r.swap(ctx, x, victim, ctrl, sessions)
		}
	}
	sort.SliceStable(r.res.Findings, func(i, j int) bool {
		a, b := r.res.Findings[i], r.res.Findings[j]
		if sevRank(a.Severity) != sevRank(b.Severity) {
			return sevRank(a.Severity) > sevRank(b.Severity)
		}
		return a.Endpoint < b.Endpoint
	})
	return r.res, nil
}

func statusText(r response) string {
	if r.err != nil {
		return r.err.Error()
	}
	return strconv.Itoa(r.status)
}

func (r *runner) warn(f string, a ...any) {
	r.res.Warnings = append(r.res.Warnings, fmt.Sprintf(f, a...))
}

// replay sends the victim's request with the attacker's credentials.
func (r *runner) replay(ctx context.Context, x *Exchange, victim, attacker *Session, ctrl response, all []*Session) {
	// A more privileged identity reading a less privileged one's data is
	// normally intended (support, admin consoles).
	if attacker.Level > victim.Level {
		return
	}
	if r.cfg.IsPublic(x.URL.Path) {
		return
	}
	got := r.send(ctx, x, x.URL, []byte(x.Entry.Request.Body()), attacker)
	if got.err != nil {
		r.res.Stats.Errors++
		return
	}
	if got.status < 200 || got.status > 299 {
		r.res.Stats.Enforced++
		return
	}
	method := strings.ToUpper(x.Entry.Request.Method)
	sim := compare.Similarity(ctrl.body, got.body)
	leaked := minus(compare.Contains(got.body, victim.Markers), attacker.Markers)
	var foreign []string
	for _, l := range append(append([]ids.Loc(nil), x.Locs...), x.RespLocs...) {
		if victim.owns(l) && !attacker.saw(l) && l.Shape != ids.Name && compare.ContainsValue(got.body, l.Value) {
			foreign = appendUniq(foreign, l.Value)
		}
	}
	pathOwned := false
	for _, l := range x.Locs {
		if (l.Where == ids.Path || l.Where == ids.Query || l.Where == ids.Body) && victim.owns(l) {
			pathOwned = true
		}
	}
	// Did the server return the attacker's own data for the same route
	// (e.g. /me)? Then authorization works as intended.
	if attacker.templates[x.Template] && sim < r.o.Threshold {
		r.res.Stats.Shared++
		return
	}
	// Function level: only more privileged identities used this route. For
	// the anonymous user, a route ordinary users use is an object-level
	// question (public catalogue vs. someone's data), not a function one.
	functionLevel := attacker.Level < victim.Level && !usedAtOrBelow(all, x.Template, attacker.Level) &&
		(attacker.Name != config.Anonymous || !usedAtOrBelow(all, x.Template, 1))
	sameData := sim >= r.o.Threshold || (!safeMethods[method] && got.status == ctrl.status)
	objectLevel := sameData && (len(leaked) > 0 || len(foreign) > 0 || pathOwned)

	var kind string
	switch {
	case functionLevel && (sameData || compare.Shape(got.body) == compare.Shape(ctrl.body)):
		kind = "BFLA"
	case objectLevel:
		kind = "BOLA"
	default:
		r.res.Stats.Shared++
		return
	}
	var signals []string
	if len(leaked) > 0 {
		signals = append(signals, fmt.Sprintf("response contains %s's markers: %s", victim.Name, strings.Join(leaked, ", ")))
	}
	if len(foreign) > 0 {
		signals = append(signals, fmt.Sprintf("response contains IDs only %s's traffic had: %s", victim.Name, strings.Join(trim(foreign, 5), ", ")))
	}
	if pathOwned && len(leaked) == 0 && len(foreign) == 0 {
		signals = append(signals, fmt.Sprintf("request names an object only %s's traffic had", victim.Name))
	}
	signals = append(signals, fmt.Sprintf("response matches %s's own response (similarity %.2f)", victim.Name, sim))
	if kind == "BFLA" {
		signals = append(signals, fmt.Sprintf("%s (level %d) reached an endpoint only identities at level %d or above used", attacker.Name, attacker.Level, victim.Level))
	}
	if !safeMethods[method] {
		signals = append(signals, fmt.Sprintf("%s accepted (status %d, same as the owner's)", method, got.status))
		if len(leaked) == 0 && len(foreign) == 0 {
			signals = append(signals, unconfirmed)
		}
	}
	f := Finding{Kind: kind, Technique: "replay", Endpoint: x.Template, URL: x.URL.String(),
		Attacker: attacker.Name, Victim: victim.Name, Signals: signals,
		Evidence: r.evidence(x, x.URL, []byte(x.Entry.Request.Body()), attacker, got, ctrl, sim, leaked, foreign)}
	f.Severity = severity(kind, method, attacker, len(leaked) > 0 || len(foreign) > 0)
	r.add(f)
}

// swap requests other identities' objects with the requester's own
// credentials, by putting their IDs where the requester's own IDs were.
func (r *runner) swap(ctx context.Context, x *Exchange, attacker *Session, ctrl response, all []*Session) {
	method := strings.ToUpper(x.Entry.Request.Method)
	for _, loc := range x.Locs {
		if !attacker.owns(loc) {
			continue
		}
		for _, victim := range all {
			if victim == attacker || victim.Name == config.Anonymous {
				continue
			}
			for _, cand := range candidates(victim, loc, r.o.MaxSwaps) {
				key := strings.Join([]string{"swap", x.Template, string(loc.Where), loc.Key, attacker.Name, victim.Name}, "|")
				if r.seen[key] {
					continue
				}
				u, body, ok := mutate(x, loc, cand.Value)
				if !ok {
					continue
				}
				r.res.Stats.SwapsTested++
				got := r.send(ctx, x, u, body, attacker)
				if got.err != nil {
					r.res.Stats.Errors++
					continue
				}
				if got.status < 200 || got.status > 299 {
					r.res.Stats.Enforced++
					continue
				}
				simOwn := compare.Similarity(ctrl.body, got.body)
				leaked := minus(compare.Contains(got.body, victim.Markers), attacker.Markers)
				hasNew := cand.Shape != ids.Name && compare.ContainsValue(got.body, cand.Value) && !compare.ContainsValue(ctrl.body, cand.Value)
				var foreign []string
				for _, v := range victim.ownedValues() {
					if v != cand.Value && ids.ShapeOf(v) != "" && !attacker.sawValue(v) && compare.ContainsValue(got.body, v) {
						foreign = appendUniq(foreign, v)
					}
				}
				sort.Strings(foreign)
				write := !safeMethods[method] && got.status == ctrl.status
				if simOwn >= 0.95 && !write && len(leaked) == 0 {
					// The server ignored the ID and answered with the
					// attacker's own data.
					r.res.Stats.Shared++
					continue
				}
				if !(hasNew || len(leaked) > 0 || len(foreign) > 0 || write) {
					r.res.Stats.Shared++
					continue
				}
				var signals []string
				if hasNew {
					signals = append(signals, fmt.Sprintf("response contains the swapped-in %s ID %s", victim.Name, cand.Value))
				}
				if len(leaked) > 0 {
					signals = append(signals, fmt.Sprintf("response contains %s's markers: %s", victim.Name, strings.Join(leaked, ", ")))
				}
				if len(foreign) > 0 {
					signals = append(signals, fmt.Sprintf("response contains other IDs only %s's traffic had: %s", victim.Name, strings.Join(trim(foreign, 5), ", ")))
				}
				if write {
					signals = append(signals, fmt.Sprintf("%s on %s's object accepted (status %d)", method, victim.Name, got.status))
					if !hasNew && len(leaked) == 0 && len(foreign) == 0 {
						signals = append(signals, unconfirmed)
					}
				}
				where := map[ids.Where]string{ids.Path: "path segment", ids.Query: "query parameter", ids.Body: "JSON body field"}[loc.Where]
				f := Finding{Kind: "BOLA", Technique: "id-swap", Endpoint: x.Template, URL: u.String(),
					Attacker: attacker.Name, Victim: victim.Name,
					Location: fmt.Sprintf("%s %s: %s → %s", where, loc.Key, loc.Value, cand.Value),
					Signals:  signals,
					Evidence: r.evidence(x, u, body, attacker, got, response{}, simOwn, leaked, foreign)}
				f.Severity = severity("BOLA", method, attacker, len(leaked) > 0 || hasNew)
				r.seen[key] = true
				r.add(f)
				break
			}
		}
	}
}

// candidates are the victim's IDs to try in place of loc: same kind and
// shape first, then same shape.
func candidates(victim *Session, loc ids.Loc, max int) []ids.Loc {
	var out []ids.Loc
	seen := map[string]bool{}
	add := func(l ids.Loc) {
		if len(out) < max && !seen[l.Value] && l.Shape == loc.Shape && l.Value != loc.Value {
			seen[l.Value] = true
			out = append(out, l)
		}
	}
	if loc.Kind != "" {
		for _, l := range victim.OwnedByKind[loc.Kind] {
			add(l)
		}
	}
	if len(out) == 0 {
		kinds := make([]string, 0, len(victim.OwnedByKind))
		for k := range victim.OwnedByKind {
			kinds = append(kinds, k)
		}
		sort.Strings(kinds)
		for _, k := range kinds {
			if k == "" || loc.Kind == "" {
				for _, l := range victim.OwnedByKind[k] {
					add(l)
				}
			}
		}
	}
	return out
}

func mutate(x *Exchange, loc ids.Loc, val string) (*url.URL, []byte, bool) {
	u := *x.URL
	body := []byte(x.Entry.Request.Body())
	switch loc.Where {
	case ids.Path:
		i, _ := strconv.Atoi(loc.Key)
		u.Path = ids.SetPath(u.Path, i, val)
		u.RawPath = ""
	case ids.Query:
		q := u.Query()
		q.Set(loc.Key, val)
		u.RawQuery = q.Encode()
	case ids.Body:
		b, ok := ids.Set(body, loc.Path, val)
		if !ok {
			return nil, nil, false
		}
		body = b
	default:
		return nil, nil, false
	}
	return &u, body, true
}

func usedAtOrBelow(all []*Session, tmpl string, level int) bool {
	for _, s := range all {
		if s.Level <= level && s.templates[tmpl] {
			return true
		}
	}
	return false
}

func severity(kind, method string, attacker *Session, strong bool) string {
	switch {
	case !safeMethods[method] && strong:
		return "high"
	case !safeMethods[method]:
		// Accepted, but nothing shows whose object changed.
		return "low"
	case attacker.Name == config.Anonymous:
		return "high"
	case strong:
		return "high"
	case kind == "BFLA":
		return "medium"
	}
	return "medium"
}

func sevRank(s string) int {
	return map[string]int{"low": 1, "medium": 2, "high": 3}[s]
}

func (r *runner) add(f Finding) {
	f.OWASP = map[string]string{"BOLA": "API1:2023 Broken Object Level Authorization", "BFLA": "API5:2023 Broken Function Level Authorization"}[f.Kind]
	who := "as " + f.Attacker
	if f.Attacker == config.Anonymous {
		who = "without authentication"
	}
	switch f.Technique {
	case "id-swap":
		f.Title = fmt.Sprintf("%s reads %s's object %s (%s)", f.Attacker, f.Victim, who, f.Location)
		if !safeMethods[strings.SplitN(f.Endpoint, " ", 2)[0]] {
			f.Title = fmt.Sprintf("%s changes %s's object (%s)", f.Attacker, f.Victim, f.Location)
		}
	default:
		if f.Kind == "BFLA" {
			f.Title = fmt.Sprintf("%s-only endpoint works %s", f.Victim, who)
		} else {
			f.Title = fmt.Sprintf("%s's data returned %s", f.Victim, who)
		}
	}
	h := sha256.Sum256([]byte(strings.Join([]string{f.Kind, f.Technique, f.Endpoint, f.Attacker, f.Victim, locKey(f.Location)}, "|")))
	f.Fingerprint = hex.EncodeToString(h[:8])
	for _, g := range r.res.Findings {
		if g.Fingerprint == f.Fingerprint {
			return
		}
	}
	r.res.Findings = append(r.res.Findings, f)
}

// locKey drops the concrete IDs so a finding keeps its fingerprint when
// the test data changes.
func locKey(loc string) string {
	k, _, _ := strings.Cut(loc, ":")
	return k
}

func (r *runner) throttle(ctx context.Context) {
	r.mu.Lock()
	defer r.mu.Unlock()
	gap := time.Duration(float64(time.Second) / r.o.RPS)
	if wait := time.Until(r.last.Add(gap)); wait > 0 {
		select {
		case <-time.After(wait):
		case <-ctx.Done():
		}
	}
	r.last = time.Now()
}

var hopHeaders = map[string]bool{"host": true, "content-length": true, "connection": true, "accept-encoding": true,
	"transfer-encoding": true, "upgrade": true, "keep-alive": true, "te": true, "trailer": true, "if-none-match": true, "if-modified-since": true,
	"x-forwarded-for": true, "x-forwarded-host": true, "x-forwarded-proto": true, "forwarded": true}

func (r *runner) build(ctx context.Context, x *Exchange, u *url.URL, body []byte, as *Session) (*http.Request, error) {
	var rd io.Reader
	if len(body) > 0 {
		rd = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, strings.ToUpper(x.Entry.Request.Method), u.String(), rd)
	if err != nil {
		return nil, err
	}
	for _, h := range x.Entry.Request.Headers {
		if strings.HasPrefix(h.Name, ":") || hopHeaders[strings.ToLower(h.Name)] || r.cfg.IsAuthHeader(h.Name) {
			continue
		}
		req.Header.Add(h.Name, h.Value)
	}
	for k, vs := range as.Auth {
		for _, v := range vs {
			req.Header.Add(k, v)
		}
	}
	return req, nil
}

func (r *runner) send(ctx context.Context, x *Exchange, u *url.URL, body []byte, as *Session) response {
	if !r.cfg.Allowed(u) {
		return response{err: fmt.Errorf("host %s not allowed", u.Host)}
	}
	req, err := r.build(ctx, x, u, body, as)
	if err != nil {
		return response{err: err}
	}
	r.throttle(ctx)
	r.res.Stats.Requests++
	resp, err := r.cl.Do(req)
	if err != nil {
		return response{err: err}
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	return response{status: resp.StatusCode, body: b, err: err}
}

func (r *runner) evidence(x *Exchange, u *url.URL, body []byte, as *Session, got, ctrl response, sim float64, leaked, foreign []string) Evidence {
	var sb strings.Builder
	fmt.Fprintf(&sb, "%s %s HTTP/1.1\n", strings.ToUpper(x.Entry.Request.Method), u.RequestURI())
	fmt.Fprintf(&sb, "Host: %s\n", u.Host)
	if req, err := r.build(context.Background(), x, u, body, as); err == nil {
		keys := make([]string, 0, len(req.Header))
		for k := range req.Header {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			v := req.Header.Get(k)
			if r.cfg.IsAuthHeader(k) {
				v = redact(v)
			}
			fmt.Fprintf(&sb, "%s: %s\n", k, v)
		}
	}
	if len(body) > 0 {
		fmt.Fprintf(&sb, "\n%s", excerpt(body, 1000))
	}
	ev := Evidence{Request: sb.String(), Status: got.status, Response: excerpt(got.body, 1500), Similarity: round(sim),
		LeakedMarkers: leaked, ForeignIDsInBody: trim(foreign, 10)}
	if ctrl.status != 0 {
		ev.OwnerStatus = ctrl.status
		ev.OwnerResponse = excerpt(ctrl.body, 600)
	}
	return ev
}

// redact keeps the scheme word (Bearer, Basic) and hides the secret.
func redact(v string) string {
	if scheme, _, ok := strings.Cut(v, " "); ok && len(scheme) < 10 {
		return scheme + " <redacted>"
	}
	return "<redacted>"
}

func excerpt(b []byte, n int) string {
	s := string(b)
	if len(s) > n {
		return s[:n] + "…"
	}
	return s
}

func round(f float64) float64 { return float64(int(f*100+0.5)) / 100 }

func minus(a, b []string) []string {
	var out []string
	for _, v := range a {
		found := false
		for _, w := range b {
			if v == w {
				found = true
			}
		}
		if !found {
			out = append(out, v)
		}
	}
	return out
}

func appendUniq(s []string, v string) []string {
	for _, x := range s {
		if x == v {
			return s
		}
	}
	return append(s, v)
}

func trim(s []string, n int) []string {
	if len(s) > n {
		return append(s[:n:n], fmt.Sprintf("+%d more", len(s)-n))
	}
	return s
}

const unconfirmed = "unconfirmed: the server accepted the request, but the response doesn't show whose object changed (it may have acted on the caller's own); verify manually"
