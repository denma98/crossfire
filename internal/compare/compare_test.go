package compare

import "testing"

func TestSimilarityIgnoresVolatile(t *testing.T) {
	a := []byte(`{"id": 1, "email": "a@x.io", "created_at": "2026-01-01T10:00:00Z", "request_id": "abc"}`)
	b := []byte(`{"email": "a@x.io", "id": 1, "created_at": "2026-12-22T09:00:00Z", "request_id": "def"}`)
	if s := Similarity(a, b); s != 1 {
		t.Fatalf("got %v", s)
	}
	c := []byte(`{"id": 2, "email": "b@x.io"}`)
	if s := Similarity(a, c); s != 0 {
		t.Fatalf("different users' data: got %v", s)
	}
	if s := Similarity([]byte(`{"error":"forbidden"}`), a); s > 0.1 {
		t.Fatalf("error vs data: got %v", s)
	}
}

func TestContainsValue(t *testing.T) {
	body := []byte(`{"id": 1234, "items": [{"id": 12}]}`)
	if !ContainsValue(body, "12") || !ContainsValue(body, "1234") || ContainsValue(body, "123") {
		t.Fatal("leaf matching")
	}
	if !ContainsValue([]byte("order 77 shipped"), "77") || ContainsValue([]byte("order 770"), "77") {
		t.Fatal("text matching")
	}
}

func TestShape(t *testing.T) {
	if Shape([]byte(`{"a":1,"b":[{"c":"x"}]}`)) != Shape([]byte(`{"b":[{"c":"y"}],"a":2}`)) {
		t.Fatal("same structure")
	}
	if Shape([]byte(`{"error":"no"}`)) == Shape([]byte(`{"a":1}`)) {
		t.Fatal("different structure")
	}
}
