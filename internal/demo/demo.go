// Package demo is a small, deliberately vulnerable API used to test and
// demonstrate crossfire. Never expose it beyond localhost.
//
// Vulnerable on purpose:
//
//	GET  /api/users/{id}            any user reads any profile          (BOLA)
//	GET  /api/orders?user_id=N      any user lists anyone's orders      (BOLA, query)
//	POST /api/orders/lookup         {"order_id":N}, no owner check      (BOLA, JSON body)
//	GET  /api/invoices/{uuid}       no authentication at all            (BOLA, unauthenticated)
//	GET  /api/admin/users           any logged-in user, not only admins (BFLA)
//	PUT  /api/users/{id}/email      any user changes anyone's email     (BOLA, write)
//
// Correct, and must not be reported:
//
//	GET /api/me, GET /api/orders/{id}, GET /api/admin/stats, GET /api/products
package demo

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"

	"github.com/denma98/crossfire/internal/har"
)

type user struct {
	ID      int    `json:"id"`
	Name    string `json:"username"`
	Email   string `json:"email"`
	Role    string `json:"role"`
	Phone   string `json:"phone"`
	Invoice string `json:"-"`
}

type order struct {
	ID     int     `json:"id"`
	UserID int     `json:"user_id"`
	Item   string  `json:"item"`
	Total  float64 `json:"total"`
}

// API is the demo server's state.
type API struct {
	mu     sync.Mutex
	users  map[int]*user
	tokens map[string]int
	orders map[int]order
}

// Tokens are the demo's bearer tokens (not secrets: demo data only).
var Tokens = map[string]string{"alice": "demo-alice-7f3a", "bob": "demo-bob-91c2", "admin": "demo-admin-5e8d"}

// New returns the API with seed data.
func New() *API {
	a := &API{
		users: map[int]*user{
			1: {1, "alice", "alice@example.com", "user", "+1-555-0101", "3f2b8c1e-6a4d-4e2b-9b7a-1c2d3e4f5a61"},
			2: {2, "bob", "bob@example.com", "user", "+1-555-0102", "9a8b7c6d-5e4f-4a3b-8c2d-1e0f9a8b7c62"},
			3: {3, "admin", "admin@example.com", "admin", "+1-555-0100", "0f1e2d3c-4b5a-4968-8776-5a4b3c2d1e03"},
		},
		tokens: map[string]int{Tokens["alice"]: 1, Tokens["bob"]: 2, Tokens["admin"]: 3},
		orders: map[int]order{
			101: {101, 1, "keyboard", 89.5}, 102: {102, 1, "monitor", 249},
			201: {201, 2, "headphones", 120},
		},
	}
	return a
}

func (a *API) caller(r *http.Request) *user {
	t := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	if id, ok := a.tokens[t]; ok {
		return a.users[id]
	}
	return nil
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}

func deny(w http.ResponseWriter, code int) {
	writeJSON(w, code, map[string]string{"error": http.StatusText(code)})
}

func (a *API) ordersOf(uid int) []order {
	var out []order
	for _, id := range []int{101, 102, 201} {
		if o := a.orders[id]; o.UserID == uid {
			out = append(out, o)
		}
	}
	return out
}

// ServeHTTP implements http.Handler.
func (a *API) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	a.mu.Lock()
	defer a.mu.Unlock()
	me := a.caller(r)
	parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
	route := r.Method + " " + r.URL.Path

	switch {
	case route == "GET /api/products":
		writeJSON(w, 200, []map[string]any{{"id": 1, "name": "keyboard"}, {"id": 2, "name": "monitor"}})
		return
	case len(parts) == 3 && parts[1] == "invoices" && r.Method == "GET":
		// VULNERABLE: no authentication check.
		for _, u := range a.users {
			if u.Invoice == parts[2] {
				writeJSON(w, 200, map[string]any{"invoice_id": u.Invoice, "username": u.Name, "email": u.Email, "amount": 42.0 * float64(u.ID)})
				return
			}
		}
		deny(w, 404)
		return
	}
	if me == nil {
		deny(w, 401)
		return
	}
	switch {
	case route == "GET /api/me":
		writeJSON(w, 200, map[string]any{"id": me.ID, "username": me.Name, "email": me.Email, "invoice_id": me.Invoice})
	case len(parts) == 3 && parts[1] == "users" && r.Method == "GET":
		id, _ := strconv.Atoi(parts[2])
		u := a.users[id] // VULNERABLE: no ownership check.
		if u == nil {
			deny(w, 404)
			return
		}
		writeJSON(w, 200, u)
	case len(parts) == 4 && parts[1] == "users" && parts[3] == "email" && r.Method == "PUT":
		id, _ := strconv.Atoi(parts[2])
		u := a.users[id] // VULNERABLE: no ownership check.
		var in struct{ Email string }
		if u == nil || json.NewDecoder(r.Body).Decode(&in) != nil {
			deny(w, 400)
			return
		}
		u.Email = in.Email
		writeJSON(w, 200, map[string]any{"id": u.ID, "email": u.Email, "updated": true})
	case route == "GET /api/orders":
		uid, _ := strconv.Atoi(r.URL.Query().Get("user_id"))
		if uid == 0 {
			uid = me.ID
		}
		writeJSON(w, 200, map[string]any{"user_id": uid, "orders": a.ordersOf(uid)}) // VULNERABLE
	case route == "POST /api/orders/lookup":
		var in struct {
			OrderID int `json:"order_id"`
		}
		json.NewDecoder(r.Body).Decode(&in)
		o, ok := a.orders[in.OrderID] // VULNERABLE: no ownership check.
		if !ok {
			deny(w, 404)
			return
		}
		writeJSON(w, 200, o)
	case len(parts) == 3 && parts[1] == "orders" && r.Method == "GET":
		id, _ := strconv.Atoi(parts[2])
		o, ok := a.orders[id]
		if !ok {
			deny(w, 404)
			return
		}
		if o.UserID != me.ID { // correct
			deny(w, 403)
			return
		}
		writeJSON(w, 200, o)
	case route == "GET /api/admin/users":
		// VULNERABLE: authenticated, but the role is never checked.
		var list []*user
		for _, id := range []int{1, 2, 3} {
			list = append(list, a.users[id])
		}
		writeJSON(w, 200, map[string]any{"users": list, "count": len(list)})
	case route == "GET /api/admin/stats":
		if me.Role != "admin" { // correct
			deny(w, 403)
			return
		}
		writeJSON(w, 200, map[string]any{"users": len(a.users), "orders": len(a.orders), "revenue": 458.5})
	default:
		deny(w, 404)
	}
}

// Traffic drives a realistic session for each demo user against base and
// returns what a browser's HAR export would hold. unsafe adds a PUT.
func Traffic(base string, unsafe bool) (map[string]*har.File, error) {
	out := map[string]*har.File{}
	for _, name := range []string{"alice", "bob", "admin"} {
		rec := &har.Recorder{}
		cl := &http.Client{Transport: rec}
		do := func(method, path, body string) error {
			var rd io.Reader
			if body != "" {
				rd = bytes.NewBufferString(body)
			}
			req, _ := http.NewRequest(method, base+path, rd)
			req.Header.Set("Authorization", "Bearer "+Tokens[name])
			req.Header.Set("Accept", "application/json")
			if body != "" {
				req.Header.Set("Content-Type", "application/json")
			}
			resp, err := cl.Do(req)
			if err != nil {
				return err
			}
			io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
			return nil
		}
		var steps [][3]string
		switch name {
		case "alice", "bob":
			uid := map[string]int{"alice": 1, "bob": 2}[name]
			oid := map[string]int{"alice": 101, "bob": 201}[name]
			inv := map[string]string{"alice": "3f2b8c1e-6a4d-4e2b-9b7a-1c2d3e4f5a61", "bob": "9a8b7c6d-5e4f-4a3b-8c2d-1e0f9a8b7c62"}[name]
			steps = [][3]string{
				{"GET", "/api/me", ""},
				{"GET", "/api/products", ""},
				{"GET", fmt.Sprintf("/api/users/%d", uid), ""},
				{"GET", fmt.Sprintf("/api/orders?user_id=%d", uid), ""},
				{"GET", fmt.Sprintf("/api/orders/%d", oid), ""},
				{"POST", "/api/orders/lookup", fmt.Sprintf(`{"order_id":%d}`, oid)},
				{"GET", "/api/invoices/" + inv, ""},
			}
			if unsafe {
				steps = append(steps, [3]string{"PUT", fmt.Sprintf("/api/users/%d/email", uid), fmt.Sprintf(`{"email":"%s@example.com"}`, name)})
			}
		case "admin":
			steps = [][3]string{{"GET", "/api/me", ""}, {"GET", "/api/admin/users", ""}, {"GET", "/api/admin/stats", ""}, {"GET", "/api/products", ""}}
		}
		for _, s := range steps {
			if err := do(s[0], s[1], s[2]); err != nil {
				return nil, err
			}
		}
		out[name] = rec.File()
	}
	return out, nil
}
