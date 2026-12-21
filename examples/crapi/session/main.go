// Command session signs up two users on a LOCAL OWASP crAPI instance
// (https://github.com/OWASP/crAPI), gives each a vehicle, a mechanic report
// and a shop order, then records an ordinary browsing session per user as
// a HAR file for crossfire.
//
//	go run ./examples/crapi/session -out examples/crapi
package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/denma98/crossfire/internal/har"
)

var (
	base    = flag.String("crapi", "http://127.0.0.1:8888", "crAPI web URL (local only)")
	mailhog = flag.String("mailhog", "http://127.0.0.1:8025", "crAPI's MailHog URL")
	out     = flag.String("out", "examples/crapi", "directory for the HAR files")
	suffix  = flag.String("suffix", fmt.Sprint(time.Now().Unix()%100000), "makes the test accounts unique")
)

type client struct {
	http  *http.Client
	token string
}

func (c *client) call(method, path string, body any, into any) (int, error) {
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, *base+path, rd)
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if into != nil {
		json.Unmarshal(b, into)
	}
	if resp.StatusCode >= 400 {
		return resp.StatusCode, fmt.Errorf("%s %s: %d %s", method, path, resp.StatusCode, strings.TrimSpace(string(b)))
	}
	return resp.StatusCode, nil
}

var (
	reVIN = regexp.MustCompile(`VIN:?\s*(?:<[^>]+>\s*)*([A-Z0-9]{17})`)
	rePin = regexp.MustCompile(`(?i)pincode:?\s*(?:<[^>]+>\s*)*(\d{4})`)
)

// vehicleEmail reads the VIN and pincode crAPI mailed to the user.
func vehicleEmail(email string) (vin, pin string, err error) {
	for i := 0; i < 20; i++ {
		resp, err := http.Get(*mailhog + "/api/v2/search?kind=to&query=" + email)
		if err == nil {
			// The HTML is in MIME parts, quoted-printable, inside JSON
			// strings: undo all three and search the whole message.
			raw, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			body := strings.NewReplacer(`\u003c`, "<", `\u003e`, ">", `=\r\n`, "", `\r\n`, "\n", "=3D", "=").Replace(string(raw))
			v, p := reVIN.FindStringSubmatch(body), rePin.FindStringSubmatch(body)
			if v != nil && p != nil {
				return v[1], p[1], nil
			}
		}
		time.Sleep(time.Second)
	}
	return "", "", fmt.Errorf("no vehicle email for %s in MailHog", email)
}

func setup(name string) (*client, map[string]any, error) {
	c := &client{http: &http.Client{Timeout: 30 * time.Second}}
	email := fmt.Sprintf("cf-%s-%s@example.com", name, *suffix)
	pass := "Cf-" + name + "-Passw0rd!"
	phone := fmt.Sprintf("9%09d", time.Now().UnixNano()%1_000_000_000)
	if _, err := c.call("POST", "/identity/api/auth/signup", map[string]string{"name": "cf " + name, "email": email, "number": phone, "password": pass}, nil); err != nil {
		return nil, nil, err
	}
	var login struct{ Token string }
	if _, err := c.call("POST", "/identity/api/auth/login", map[string]string{"email": email, "password": pass}, &login); err != nil {
		return nil, nil, err
	}
	c.token = login.Token
	// The vehicle's VIN and pincode arrive by email.
	c.call("POST", "/identity/api/v2/vehicle/resend_email", nil, nil)
	vin, pin, err := vehicleEmail(email)
	if err != nil {
		return nil, nil, err
	}
	if _, err := c.call("POST", "/identity/api/v2/vehicle/add_vehicle", map[string]string{"vin": vin, "pincode": pin}, nil); err != nil {
		return nil, nil, err
	}
	var vehicles []struct {
		UUID string `json:"uuid"`
		VIN  string `json:"vin"`
	}
	c.call("GET", "/identity/api/v2/vehicle/vehicles", nil, &vehicles)
	var mechanics struct {
		Mechanics []struct {
			Code string `json:"mechanic_code"`
		} `json:"mechanics"`
	}
	c.call("GET", "/workshop/api/mechanic/", nil, &mechanics)
	code := "TRAC_JHN"
	if len(mechanics.Mechanics) > 0 {
		code = mechanics.Mechanics[0].Code
	}
	var report struct {
		Response struct {
			ID         int    `json:"id"`
			ReportLink string `json:"report_link"`
		} `json:"response_from_mechanic_api"`
	}
	if _, err := c.call("POST", "/workshop/api/merchant/contact_mechanic", map[string]any{
		"mechanic_code": code, "problem_details": "crossfire test report", "vin": vin,
		"mechanic_api": "http://crapi-workshop:8000/workshop/api/mechanic/receive_report", "repeat_request_if_failed": false, "number_of_repeats": 1,
	}, &report); err != nil {
		return nil, nil, err
	}
	var order struct {
		ID int `json:"id"`
	}
	if _, err := c.call("POST", "/workshop/api/shop/orders", map[string]any{"product_id": 1, "quantity": 1}, &order); err != nil {
		log.Printf("%s: shop order: %v", name, err)
	}
	info := map[string]any{"email": email, "vin": vin, "report": report.Response.ID, "order": order.ID}
	if len(vehicles) > 0 {
		info["vehicle"] = vehicles[0].UUID
	}
	return c, info, nil
}

func main() {
	flag.Parse()
	if !strings.Contains(*base, "127.0.0.1") && !strings.Contains(*base, "localhost") {
		log.Fatal("this script only runs against a local crAPI")
	}
	markers := map[string][]string{}
	for _, name := range []string{"alice", "bob"} {
		c, info, err := setup(name)
		if err != nil {
			log.Fatalf("%s: %v", name, err)
		}
		log.Printf("%s: %v", name, info)
		// Record the session.
		rec := &har.Recorder{Next: http.DefaultTransport}
		c.http = &http.Client{Transport: rec, Timeout: 30 * time.Second}
		c.call("GET", "/identity/api/v2/user/dashboard", nil, nil)
		c.call("GET", "/identity/api/v2/vehicle/vehicles", nil, nil)
		if v, ok := info["vehicle"].(string); ok && v != "" {
			c.call("GET", "/identity/api/v2/vehicle/"+v+"/location", nil, nil)
		}
		c.call("GET", fmt.Sprintf("/workshop/api/mechanic/mechanic_report?report_id=%d", info["report"]), nil, nil)
		c.call("GET", "/workshop/api/shop/orders/all", nil, nil)
		if id, ok := info["order"].(int); ok && id > 0 {
			c.call("GET", fmt.Sprintf("/workshop/api/shop/orders/%d", id), nil, nil)
		}
		c.call("GET", "/workshop/api/shop/products", nil, nil)
		c.call("GET", "/community/api/v2/community/posts/recent", nil, nil)
		os.MkdirAll(*out, 0o755)
		p := filepath.Join(*out, name+".har")
		if err := rec.File().Save(p); err != nil {
			log.Fatal(err)
		}
		markers[name] = []string{info["email"].(string), info["vin"].(string)}
		fmt.Println("wrote", p)
	}
	cfg := map[string]any{
		"allow": []string{"127.0.0.1:8888"},
		"identities": []map[string]any{
			{"name": "alice", "role": "user", "har": []string{"alice.har"}, "markers": markers["alice"]},
			{"name": "bob", "role": "user", "har": []string{"bob.har"}, "markers": markers["bob"]},
		},
		"public": []string{"^/workshop/api/shop/products$", "^/community/api/v2/community/posts/recent$"},
	}
	b, _ := json.MarshalIndent(cfg, "", "  ")
	os.WriteFile(filepath.Join(*out, "crossfire.json"), append(b, '\n'), 0o644)
	fmt.Println("wrote", filepath.Join(*out, "crossfire.json"))
}
