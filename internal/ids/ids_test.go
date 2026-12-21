package ids

import (
	"net/url"
	"strings"
	"testing"
)

func TestShape(t *testing.T) {
	for v, want := range map[string]Shape{
		"42": Numeric, "3f2b8c1e-6a4d-4e2b-9b7a-1c2d3e4f5a61": UUID, "507f1f77bcf86cd799439011": Opaque,
		"a1B2c3D4e5": Opaque, "users": "", "v1": "", "profile-settings": "",
	} {
		if got := ShapeOf(v); got != want {
			t.Errorf("ShapeOf(%q) = %q, want %q", v, got, want)
		}
	}
}

func TestTemplate(t *testing.T) {
	tmpl, locs := Template("/api/v2/users/42/orders/3f2b8c1e-6a4d-4e2b-9b7a-1c2d3e4f5a61", nil)
	if tmpl != "/api/v2/users/{id}/orders/{id}" {
		t.Fatal(tmpl)
	}
	if len(locs) != 2 || locs[0].Kind != "user" || locs[1].Kind != "order" || locs[1].Shape != UUID {
		t.Fatalf("%+v", locs)
	}
	tmpl, locs = Template("/users/v1/cf_alice", map[string]bool{"cf_alice": true})
	if tmpl != "/users/v1/{id}" || locs[0].Shape != Name || locs[0].Kind != "user" {
		t.Fatalf("%s %+v", tmpl, locs)
	}
}

func TestQueryAndJSON(t *testing.T) {
	q, _ := url.ParseQuery("report_id=7&page=2&q=hello")
	locs := FromQuery(q, nil)
	if len(locs) != 1 || locs[0].Key != "report_id" || locs[0].Kind != "report" {
		t.Fatalf("%+v", locs)
	}
	body := []byte(`{"id": 5, "owner": {"userId": 12}, "orders": [{"id": 101, "total": 3}], "count": 9}`)
	locs = FromJSON(body, Resp, "account", nil)
	got := map[string]string{}
	for _, l := range locs {
		got[l.Key] = l.Kind + "=" + l.Value
	}
	want := map[string]string{"id": "account=5", "owner.userId": "user=12", "orders.0.id": "order=101"}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s: got %q want %q (all %v)", k, got[k], v, got)
		}
	}
	if _, ok := got["count"]; ok {
		t.Error("count is not an ID")
	}
}

func TestSet(t *testing.T) {
	b, ok := Set([]byte(`{"order_id": 101, "note": "x", "items": [{"sku": "a1b2c3d4e5"}]}`), []string{"order_id"}, "201")
	if !ok || !strings.Contains(string(b), `"order_id":201`) {
		t.Fatalf("%s", b)
	}
	b, ok = Set([]byte(`{"items": [{"sku": "a1b2c3d4e5"}]}`), []string{"items", "0", "sku"}, "zz9")
	if !ok || !strings.Contains(string(b), `"sku":"zz9"`) {
		t.Fatalf("%s", b)
	}
	if SetPath("/api/users/1/email", 3, "2") != "/api/users/2/email" {
		t.Fatal("SetPath")
	}
}

func TestNormKind(t *testing.T) {
	for in, want := range map[string]string{"orders": "order", "order_id": "order", "orderId": "order", "categories": "category", "id": "", "address": "address", "vehicle_uuid": "vehicle"} {
		if got := NormKind(in); got != want {
			t.Errorf("NormKind(%q) = %q, want %q", in, got, want)
		}
	}
}
