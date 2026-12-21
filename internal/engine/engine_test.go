package engine

import (
	"context"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"

	"github.com/denma98/crossfire/internal/config"
	"github.com/denma98/crossfire/internal/demo"
)

func setup(t *testing.T, unsafe bool) (*config.Config, string) {
	t.Helper()
	srv := httptest.NewServer(demo.New())
	t.Cleanup(srv.Close)
	files, err := demo.Traffic(srv.URL, unsafe)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	var idents []config.Identity
	markers := map[string][]string{"alice": {"alice@example.com"}, "bob": {"bob@example.com"}, "admin": {"admin@example.com"}}
	for _, name := range []string{"alice", "bob", "admin"} {
		p := filepath.Join(dir, name+".har")
		if err := files[name].Save(p); err != nil {
			t.Fatal(err)
		}
		role := "user"
		if name == "admin" {
			role = "admin"
		}
		idents = append(idents, config.Identity{Name: name, Role: role, HAR: []string{p}, Markers: markers[name]})
	}
	u, _ := url.Parse(srv.URL)
	cfg, err := config.New(config.Config{Allow: []string{u.Host}, Identities: idents})
	if err != nil {
		t.Fatal(err)
	}
	return cfg, srv.URL
}

type key struct{ kind, endpoint, attacker, victim, technique string }

func index(fs []Finding) map[key]Finding {
	m := map[key]Finding{}
	for _, f := range fs {
		m[key{f.Kind, f.Endpoint, f.Attacker, f.Victim, f.Technique}] = f
	}
	return m
}

func TestDemoFindings(t *testing.T) {
	cfg, _ := setup(t, false)
	res, err := Run(context.Background(), cfg, Options{RPS: 1000})
	if err != nil {
		t.Fatal(err)
	}
	got := index(res.Findings)
	for _, f := range res.Findings {
		t.Logf("%-6s %-4s %-30s %s→%s %s | %s", f.Severity, f.Kind, f.Endpoint, f.Attacker, f.Victim, f.Technique, strings.Join(f.Signals, "; "))
	}
	want := []key{
		{"BOLA", "GET /api/users/{id}", "bob", "alice", "replay"},
		{"BOLA", "GET /api/users/{id}", "alice", "bob", "id-swap"},
		{"BOLA", "GET /api/orders", "bob", "alice", "replay"},
		{"BOLA", "GET /api/orders", "alice", "bob", "id-swap"},
		{"BOLA", "GET /api/invoices/{id}", "anonymous", "alice", "replay"},
		{"BOLA", "GET /api/invoices/{id}", "alice", "bob", "id-swap"},
		{"BFLA", "GET /api/admin/users", "alice", "admin", "replay"},
	}
	for _, k := range want {
		if _, ok := got[k]; !ok {
			t.Errorf("missing finding %+v", k)
		}
	}
	// Correctly protected or public endpoints must not be reported.
	for _, f := range res.Findings {
		switch strings.SplitN(f.Endpoint, " ", 2)[1] {
		case "/api/me", "/api/orders/{id}", "/api/admin/stats", "/api/products":
			t.Errorf("false positive: %s %s→%s (%s)", f.Endpoint, f.Attacker, f.Victim, strings.Join(f.Signals, "; "))
		}
	}
	// POST is skipped without --unsafe; the lookup is found by swapping only
	// if allowed... it's a POST, so it must not have been sent.
	if res.Stats.UnsafeSkip == 0 {
		t.Error("POST should be skipped without Unsafe")
	}
	for _, f := range res.Findings {
		if strings.Contains(f.Evidence.Request, "demo-") {
			t.Errorf("token leaked into evidence: %s", f.Evidence.Request)
		}
	}
}

func TestUnsafeWrites(t *testing.T) {
	cfg, _ := setup(t, true)
	res, err := Run(context.Background(), cfg, Options{RPS: 1000, Unsafe: true})
	if err != nil {
		t.Fatal(err)
	}
	got := index(res.Findings)
	for _, k := range []key{
		{"BOLA", "PUT /api/users/{id}/email", "bob", "alice", "replay"},
		{"BOLA", "POST /api/orders/lookup", "alice", "bob", "id-swap"},
	} {
		f, ok := got[k]
		if !ok {
			t.Errorf("missing %+v", k)
			continue
		}
		if f.Severity != "high" {
			t.Errorf("%+v: severity %s", k, f.Severity)
		}
	}
}

func TestScopeRequired(t *testing.T) {
	cfg, _ := setup(t, false)
	cfg.Allow = nil
	if _, err := Run(context.Background(), cfg, Options{}); err == nil {
		t.Fatal("must refuse to run without an allow list")
	}
	cfg.Allow = []string{"example.invalid"}
	res, err := Run(context.Background(), cfg, Options{RPS: 1000})
	if err != nil {
		t.Fatal(err)
	}
	if res.Stats.Requests != 0 || res.Stats.OutOfScope == 0 {
		t.Fatalf("sent %d requests to a host not on the allow list", res.Stats.Requests)
	}
}
