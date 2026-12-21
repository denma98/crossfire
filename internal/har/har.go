// Package har reads and writes HTTP Archive (HAR 1.2) files and records
// live traffic into them.
package har

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"
)

// NV is a HAR name/value pair.
type NV struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// PostData is a request body.
type PostData struct {
	MimeType string `json:"mimeType"`
	Text     string `json:"text"`
}

// Request is a recorded request.
type Request struct {
	Method      string    `json:"method"`
	URL         string    `json:"url"`
	HTTPVersion string    `json:"httpVersion"`
	Headers     []NV      `json:"headers"`
	QueryString []NV      `json:"queryString"`
	Cookies     []NV      `json:"cookies"`
	PostData    *PostData `json:"postData,omitempty"`
	HeadersSize int       `json:"headersSize"`
	BodySize    int       `json:"bodySize"`
}

// Content is a response body.
type Content struct {
	Size     int    `json:"size"`
	MimeType string `json:"mimeType"`
	Text     string `json:"text,omitempty"`
	Encoding string `json:"encoding,omitempty"`
}

// Response is a recorded response.
type Response struct {
	Status      int     `json:"status"`
	StatusText  string  `json:"statusText"`
	HTTPVersion string  `json:"httpVersion"`
	Headers     []NV    `json:"headers"`
	Cookies     []NV    `json:"cookies"`
	Content     Content `json:"content"`
	RedirectURL string  `json:"redirectURL"`
	HeadersSize int     `json:"headersSize"`
	BodySize    int     `json:"bodySize"`
}

// Entry is one request/response exchange.
type Entry struct {
	StartedDateTime string   `json:"startedDateTime"`
	Time            float64  `json:"time"`
	Request         Request  `json:"request"`
	Response        Response `json:"response"`
	Cache           struct{} `json:"cache"`
	Timings         struct {
		Send    float64 `json:"send"`
		Wait    float64 `json:"wait"`
		Receive float64 `json:"receive"`
	} `json:"timings"`
}

// Log is a HAR log.
type Log struct {
	Version string `json:"version"`
	Creator struct {
		Name    string `json:"name"`
		Version string `json:"version"`
	} `json:"creator"`
	Entries []Entry `json:"entries"`
}

// File is a HAR document.
type File struct {
	Log Log `json:"log"`
}

// Load reads a HAR file.
func Load(path string) (*File, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	b = bytes.TrimPrefix(b, []byte("\xef\xbb\xbf"))
	var f File
	if err := json.Unmarshal(b, &f); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return &f, nil
}

// Save writes a HAR file.
func (f *File) Save(path string) error {
	if f.Log.Version == "" {
		f.Log.Version = "1.2"
	}
	if f.Log.Creator.Name == "" {
		f.Log.Creator.Name = "crossfire"
	}
	b, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, b, 0o600)
}

// Header returns a request header, case-insensitively.
func (r *Request) Header(name string) string {
	for _, h := range r.Headers {
		if strings.EqualFold(h.Name, name) {
			return h.Value
		}
	}
	return ""
}

// Body returns the request body text.
func (r *Request) Body() string {
	if r.PostData == nil {
		return ""
	}
	return r.PostData.Text
}

// Body returns the decoded response body.
func (r *Response) Body() []byte {
	if r.Content.Encoding == "base64" {
		b, err := base64.StdEncoding.DecodeString(r.Content.Text)
		if err == nil {
			return b
		}
	}
	return []byte(r.Content.Text)
}

// MimeType returns the response content type without parameters.
func (r *Response) MimeType() string {
	m := r.Content.MimeType
	for _, h := range r.Headers {
		if m == "" && strings.EqualFold(h.Name, "Content-Type") {
			m = h.Value
		}
	}
	m, _, _ = strings.Cut(m, ";")
	return strings.ToLower(strings.TrimSpace(m))
}

func nvs(h http.Header) []NV {
	var out []NV
	for k, vs := range h {
		for _, v := range vs {
			out = append(out, NV{k, v})
		}
	}
	return out
}

// FromExchange builds an entry from a request, its body and its response.
func FromExchange(req *http.Request, reqBody []byte, resp *http.Response, respBody []byte, started time.Time) Entry {
	var e Entry
	e.StartedDateTime = started.UTC().Format(time.RFC3339Nano)
	e.Time = float64(time.Since(started).Milliseconds())
	e.Request = Request{
		Method: req.Method, URL: req.URL.String(), HTTPVersion: "HTTP/1.1",
		Headers: nvs(req.Header), HeadersSize: -1, BodySize: len(reqBody),
	}
	for k, vs := range req.URL.Query() {
		for _, v := range vs {
			e.Request.QueryString = append(e.Request.QueryString, NV{k, v})
		}
	}
	if len(reqBody) > 0 {
		e.Request.PostData = &PostData{MimeType: req.Header.Get("Content-Type"), Text: string(reqBody)}
	}
	e.Response = Response{
		Status: resp.StatusCode, StatusText: http.StatusText(resp.StatusCode), HTTPVersion: "HTTP/1.1",
		Headers: nvs(resp.Header), HeadersSize: -1, BodySize: len(respBody),
		Content: Content{Size: len(respBody), MimeType: resp.Header.Get("Content-Type"), Text: string(respBody)},
	}
	if !isText(resp.Header.Get("Content-Type")) {
		e.Response.Content.Text = base64.StdEncoding.EncodeToString(respBody)
		e.Response.Content.Encoding = "base64"
	}
	return e
}

func isText(ct string) bool {
	ct = strings.ToLower(ct)
	return ct == "" || strings.HasPrefix(ct, "text/") || strings.Contains(ct, "json") || strings.Contains(ct, "xml") || strings.Contains(ct, "javascript") || strings.Contains(ct, "x-www-form-urlencoded")
}

// Recorder is an http.RoundTripper that records every exchange.
type Recorder struct {
	Next http.RoundTripper
	// OnEntry, if set, is called after each exchange is recorded.
	OnEntry func(*File)
	mu      sync.Mutex
	file    File
}

// File returns a copy of what has been recorded.
func (r *Recorder) File() *File {
	r.mu.Lock()
	defer r.mu.Unlock()
	f := r.file
	f.Log.Entries = append([]Entry(nil), r.file.Log.Entries...)
	return &f
}

// RoundTrip implements http.RoundTripper.
func (r *Recorder) RoundTrip(req *http.Request) (*http.Response, error) {
	next := r.Next
	if next == nil {
		next = http.DefaultTransport
	}
	var reqBody []byte
	if req.Body != nil {
		reqBody, _ = io.ReadAll(req.Body)
		req.Body.Close()
		req.Body = io.NopCloser(bytes.NewReader(reqBody))
	}
	started := time.Now()
	resp, err := next.RoundTrip(req)
	if err != nil {
		return nil, err
	}
	respBody, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil {
		return nil, err
	}
	resp.Body = io.NopCloser(bytes.NewReader(respBody))
	e := FromExchange(req, reqBody, resp, respBody, started)
	r.mu.Lock()
	r.file.Log.Entries = append(r.file.Log.Entries, e)
	r.mu.Unlock()
	if r.OnEntry != nil {
		r.OnEntry(r.File())
	}
	return resp, nil
}

// ParsedURL parses the entry's request URL.
func (e *Entry) ParsedURL() (*url.URL, error) { return url.Parse(e.Request.URL) }
