// Package config loads crossfire's identity and scope configuration.
package config

import (
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// Identity is one user (or role) whose traffic was recorded.
type Identity struct {
	Name string `json:"name"`
	// Role is a label; Level orders privilege (anonymous 0, user 1, admin 10
	// by default). A request recorded by a higher level replayed by a lower
	// one that succeeds is a function-level finding.
	Role  string `json:"role"`
	Level *int   `json:"level,omitempty"`
	// HAR is the recorded traffic of this identity (optional for an
	// identity that only acts as an attacker).
	HAR []string `json:"har"`
	// Headers carry this identity's credentials. Values may reference env
	// vars as ${env:NAME}. When empty, the auth headers found in its HAR are
	// used.
	Headers map[string]string `json:"headers"`
	// Markers are values unique to this identity (email, username, account
	// number). Seeing them in another identity's response is strong
	// evidence of a leak.
	Markers []string `json:"markers"`
}

// Config is the whole file.
type Config struct {
	// Allow lists the hosts (host or host:port) crossfire may send requests
	// to. Requests to any other host are skipped.
	Allow      []string   `json:"allow"`
	Identities []Identity `json:"identities"`
	// AuthHeaders are stripped and replaced per identity (in addition to
	// Authorization and Cookie and every header named in an identity).
	AuthHeaders []string `json:"authHeaders"`
	// Ignore skips request paths matching any of these regexps.
	Ignore []string `json:"ignore"`
	// Public paths are expected to be readable by everyone (not findings).
	Public []string `json:"public"`
	// BaseURL, if set, rewrites recorded URLs onto another origin (e.g. a
	// staging copy of the app).
	BaseURL string `json:"baseURL"`

	dir      string
	ignoreRE []*regexp.Regexp
	publicRE []*regexp.Regexp
	baseURL  *url.URL
}

var envRef = regexp.MustCompile(`\$\{env:([A-Za-z_][A-Za-z0-9_]*)\}`)

// Load reads and validates a config file. HAR paths are relative to it.
func Load(path string) (*Config, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var c Config
	if err := json.Unmarshal(b, &c); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	c.dir = filepath.Dir(path)
	return &c, c.init()
}

func (c *Config) init() error {
	if len(c.Identities) < 1 {
		return fmt.Errorf("config: at least one identity is needed")
	}
	seen := map[string]bool{}
	for i := range c.Identities {
		id := &c.Identities[i]
		if id.Name == "" || id.Name == Anonymous {
			return fmt.Errorf("config: identity %d needs a name other than %q", i, Anonymous)
		}
		if seen[id.Name] {
			return fmt.Errorf("config: duplicate identity %q", id.Name)
		}
		seen[id.Name] = true
		for j, h := range id.HAR {
			if !filepath.IsAbs(h) && c.dir != "" {
				id.HAR[j] = filepath.Join(c.dir, h)
			}
		}
		for k, v := range id.Headers {
			var missing []string
			id.Headers[k] = envRef.ReplaceAllStringFunc(v, func(m string) string {
				name := envRef.FindStringSubmatch(m)[1]
				val, ok := os.LookupEnv(name)
				if !ok {
					missing = append(missing, name)
				}
				return val
			})
			if len(missing) > 0 {
				return fmt.Errorf("identity %s: header %s needs env var %s", id.Name, k, strings.Join(missing, ", "))
			}
		}
	}
	for _, p := range c.Ignore {
		re, err := regexp.Compile(p)
		if err != nil {
			return fmt.Errorf("ignore %q: %w", p, err)
		}
		c.ignoreRE = append(c.ignoreRE, re)
	}
	for _, p := range c.Public {
		re, err := regexp.Compile(p)
		if err != nil {
			return fmt.Errorf("public %q: %w", p, err)
		}
		c.publicRE = append(c.publicRE, re)
	}
	if c.BaseURL != "" {
		u, err := url.Parse(c.BaseURL)
		if err != nil || u.Host == "" {
			return fmt.Errorf("baseURL %q is not an absolute URL", c.BaseURL)
		}
		c.baseURL = u
	}
	return nil
}

// Anonymous is the built-in unauthenticated identity.
const Anonymous = "anonymous"

// LevelOf returns an identity's privilege level.
func (id *Identity) LevelOf() int {
	if id.Level != nil {
		return *id.Level
	}
	switch strings.ToLower(id.Role) {
	case Anonymous, "anon", "guest":
		return 0
	case "admin", "administrator", "superuser", "root":
		return 10
	}
	return 1
}

// Ignored reports whether a path is excluded.
func (c *Config) Ignored(path string) bool { return anyMatch(c.ignoreRE, path) }

// IsPublic reports whether a path is expected to be public.
func (c *Config) IsPublic(path string) bool { return anyMatch(c.publicRE, path) }

func anyMatch(res []*regexp.Regexp, s string) bool {
	for _, re := range res {
		if re.MatchString(s) {
			return true
		}
	}
	return false
}

// Rebase applies BaseURL to a recorded URL.
func (c *Config) Rebase(u *url.URL) *url.URL {
	if c.baseURL == nil {
		return u
	}
	out := *u
	out.Scheme = c.baseURL.Scheme
	out.Host = c.baseURL.Host
	if p := strings.TrimSuffix(c.baseURL.Path, "/"); p != "" {
		out.Path = p + u.Path
	}
	return &out
}

// Allowed reports whether crossfire may send a request to this URL.
func (c *Config) Allowed(u *url.URL) bool {
	host := strings.ToLower(u.Host)
	for _, a := range c.Allow {
		a = strings.ToLower(strings.TrimSpace(a))
		if a == host || a == u.Hostname() && !strings.Contains(a, ":") {
			return true
		}
	}
	return false
}

// IsAuthHeader reports whether a header carries credentials.
func (c *Config) IsAuthHeader(name string) bool {
	switch strings.ToLower(name) {
	case "authorization", "cookie", "x-api-key", "x-auth-token", "x-access-token", "x-csrf-token", "x-xsrf-token", "proxy-authorization":
		return true
	}
	for _, h := range c.AuthHeaders {
		if strings.EqualFold(h, name) {
			return true
		}
	}
	for _, id := range c.Identities {
		for h := range id.Headers {
			if strings.EqualFold(h, name) {
				return true
			}
		}
	}
	return false
}

// New validates a config built in code. HAR paths are used as given.
func New(c Config) (*Config, error) {
	return &c, c.init()
}
