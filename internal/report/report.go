// Package report renders crossfire results and compares them with a
// baseline so CI fails only on new issues.
package report

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"

	"github.com/denma98/crossfire/internal/engine"
)

// Baseline is the set of accepted (known) findings.
type Baseline struct {
	Fingerprints map[string]string `json:"fingerprints"` // fingerprint → title
}

// LoadBaseline reads a baseline; a missing file is an empty baseline.
func LoadBaseline(path string) (*Baseline, error) {
	b := &Baseline{Fingerprints: map[string]string{}}
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return b, nil
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(data, b); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if b.Fingerprints == nil {
		b.Fingerprints = map[string]string{}
	}
	return b, nil
}

// WriteBaseline records every current finding as accepted.
func WriteBaseline(path string, r *engine.Result) error {
	b := Baseline{Fingerprints: map[string]string{}}
	for _, f := range r.Findings {
		b.Fingerprints[f.Fingerprint] = f.Kind + " " + f.Endpoint + ": " + f.Title
	}
	data, _ := json.MarshalIndent(b, "", "  ")
	return os.WriteFile(path, append(data, '\n'), 0o644)
}

// New returns the findings not in the baseline.
func New(r *engine.Result, b *Baseline) []engine.Finding {
	var out []engine.Finding
	for _, f := range r.Findings {
		if b == nil || b.Fingerprints[f.Fingerprint] == "" {
			out = append(out, f)
		}
	}
	return out
}

// Rank orders severities.
func Rank(s string) int {
	return map[string]int{"none": 99, "low": 1, "medium": 2, "high": 3}[strings.ToLower(s)]
}

// AtLeast counts findings at or above a severity.
func AtLeast(fs []engine.Finding, sev string) int {
	n := 0
	for _, f := range fs {
		if Rank(f.Severity) >= Rank(sev) {
			n++
		}
	}
	return n
}

// JSON writes the full result, with which findings are new.
func JSON(w io.Writer, r *engine.Result, fresh []engine.Finding) error {
	isNew := map[string]bool{}
	for _, f := range fresh {
		isNew[f.Fingerprint] = true
	}
	type out struct {
		*engine.Result
		New []string `json:"new"`
	}
	o := out{Result: r, New: []string{}}
	for _, f := range r.Findings {
		if isNew[f.Fingerprint] {
			o.New = append(o.New, f.Fingerprint)
		}
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(o)
}

type group struct {
	kind, endpoint, severity string
	items                    []engine.Finding
}

// Text writes a human report: one block per endpoint and kind, with the
// strongest finding's evidence.
func Text(w io.Writer, r *engine.Result, fresh []engine.Finding, verbose bool) {
	isNew := map[string]bool{}
	for _, f := range fresh {
		isNew[f.Fingerprint] = true
	}
	var groups []*group
	byKey := map[string]*group{}
	for _, f := range r.Findings {
		k := f.Kind + "|" + f.Endpoint
		g := byKey[k]
		if g == nil {
			g = &group{kind: f.Kind, endpoint: f.Endpoint, severity: f.Severity}
			byKey[k] = g
			groups = append(groups, g)
		}
		if Rank(f.Severity) > Rank(g.severity) {
			g.severity = f.Severity
		}
		g.items = append(g.items, f)
	}
	sort.SliceStable(groups, func(i, j int) bool {
		if Rank(groups[i].severity) != Rank(groups[j].severity) {
			return Rank(groups[i].severity) > Rank(groups[j].severity)
		}
		return groups[i].endpoint < groups[j].endpoint
	})

	s := r.Stats
	fmt.Fprintf(w, "\ncrossfire: %d identities, %d recorded requests, %d requests sent, %d ID swaps tried\n",
		s.Identities, s.Exchanges, s.Requests, s.SwapsTested)
	fmt.Fprintf(w, "  %d denied as expected, %d returned the caller's own or shared data", s.Enforced, s.Shared)
	if s.UnsafeSkip > 0 {
		fmt.Fprintf(w, ", %d state-changing requests skipped (use --unsafe)", s.UnsafeSkip)
	}
	if s.StaleSkip > 0 {
		fmt.Fprintf(w, ", %d skipped because the owner's own replay failed", s.StaleSkip)
	}
	if s.OutOfScope > 0 {
		fmt.Fprintf(w, ", %d out of scope", s.OutOfScope)
	}
	fmt.Fprintln(w)
	for _, wn := range r.Warnings {
		fmt.Fprintf(w, "  warning: %s\n", wn)
	}
	if len(groups) == 0 {
		fmt.Fprintln(w, "\n✓ No broken access control found in the recorded traffic.")
		return
	}
	fmt.Fprintf(w, "\n✗ %d broken authorization checks on %d endpoints (%d new)\n", len(r.Findings), len(groups), len(fresh))
	for _, g := range groups {
		best := g.items[0]
		for _, f := range g.items {
			if len(f.Signals) > len(best.Signals) || (f.Attacker == "anonymous" && best.Attacker != "anonymous") {
				best = f
			}
		}
		newTag := ""
		for _, f := range g.items {
			if isNew[f.Fingerprint] {
				newTag = "  NEW"
				break
			}
		}
		owasp := strings.SplitN(best.OWASP, " ", 2)[0]
		fmt.Fprintf(w, "\n[%s] %s %s  (%s)%s\n", strings.ToUpper(g.severity), g.kind, g.endpoint, owasp, newTag)
		for _, f := range g.items {
			loc := ""
			if f.Location != "" {
				loc = "  [" + f.Location + "]"
			}
			fmt.Fprintf(w, "    %-9s %s → %s's data%s\n", f.Technique, f.Attacker, f.Victim, loc)
		}
		fmt.Fprintln(w, "  why:")
		for _, sg := range best.Signals {
			fmt.Fprintf(w, "    - %s\n", sg)
		}
		fmt.Fprintf(w, "  evidence (%s → %s, %s):\n", best.Attacker, best.Victim, best.Technique)
		lines := strings.Split(strings.TrimRight(best.Evidence.Request, "\n"), "\n")
		if !verbose && len(lines) > 8 {
			lines = append(lines[:8], "…")
		}
		for _, l := range lines {
			fmt.Fprintf(w, "    > %s\n", l)
		}
		resp := best.Evidence.Response
		if !verbose && len(resp) > 300 {
			resp = resp[:300] + "…"
		}
		fmt.Fprintf(w, "    < HTTP %d\n    < %s\n", best.Evidence.Status, strings.ReplaceAll(strings.TrimSpace(resp), "\n", "\n    < "))
	}
	fmt.Fprintln(w)
}
