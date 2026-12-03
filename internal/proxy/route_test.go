package proxy

import (
	"bytes"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/robertt-smg/NoNaa-claude/internal/mask"
	"github.com/robertt-smg/NoNaa-claude/internal/route"
	"github.com/robertt-smg/NoNaa-claude/internal/vault"
)

// seenRequest is what a fake upstream received.
type seenRequest struct {
	path   string
	query  string
	header http.Header
	body   string
}

type fakeUpstream struct {
	srv  *httptest.Server
	mu   sync.Mutex
	seen []seenRequest
}

func newFakeUpstream(t *testing.T, respond func(w http.ResponseWriter, r *http.Request)) *fakeUpstream {
	f := &fakeUpstream{}
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		f.mu.Lock()
		f.seen = append(f.seen, seenRequest{r.URL.Path, r.URL.RawQuery, r.Header.Clone(), string(body)})
		f.mu.Unlock()
		respond(w, r)
	}))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeUpstream) requests() []seenRequest {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]seenRequest(nil), f.seen...)
}

func (f *fakeUpstream) url() *url.URL { u, _ := url.Parse(f.srv.URL); return u }

// routeSetup starts a fake Anthropic API, a fake magpie and NoNaa. The
// route can be changed between requests.
type routeSetup struct {
	front     *httptest.Server
	anthropic *fakeUpstream
	magpie    *fakeUpstream
	ph        string
	mu        sync.Mutex
	rt        route.Route
	log       *syncBuffer
}

func (s *routeSetup) setRoute(rt route.Route) { s.mu.Lock(); s.rt = rt; s.mu.Unlock() }

func (s *routeSetup) magpieRoute(model string) route.Route {
	return route.Route{Name: route.Magpie, Upstream: s.magpie.url(), Model: model, Key: "gateway-key"}
}

// syncBuffer is a log buffer that goroutines can share. NoNaa writes the
// request log line after it has sent the answer, so tests wait for it.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// waitFor waits up to 2 seconds until the log holds text.
func (b *syncBuffer) waitFor(text string) bool {
	for deadline := time.Now().Add(2 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		if strings.Contains(b.String(), text) {
			return true
		}
		if time.Now().After(deadline) {
			return false
		}
	}
}

func newRouteSetup(t *testing.T, respond func(w http.ResponseWriter, r *http.Request, ph string)) *routeSetup {
	t.Helper()
	s := &routeSetup{rt: route.Route{Name: route.Anthropic}, log: &syncBuffer{}}
	v := vault.New(bytes.Repeat([]byte{9}, 32))
	s.ph = v.Add(canary)
	handler := func(w http.ResponseWriter, r *http.Request) { respond(w, r, s.ph) }
	s.anthropic = newFakeUpstream(t, handler)
	s.magpie = newFakeUpstream(t, handler)
	srv := New(Config{Upstream: s.anthropic.url(), Masker: mask.New(canaryFinder{}, v), Log: log.New(s.log, "", 0),
		Owner: "me", AuthKey: testAuthKey, Version: "test",
		Route: func() route.Route { s.mu.Lock(); defer s.mu.Unlock(); return s.rt }})
	s.front = httptest.NewServer(srv)
	t.Cleanup(s.front.Close)
	return s
}

// jsonAnswer answers with the placeholder in a text block.
func jsonAnswer(w http.ResponseWriter, r *http.Request, ph string) {
	w.Header().Set("Content-Type", "application/json")
	io.WriteString(w, `{"type":"message","content":[{"type":"text","text":"key is `+ph+`"}]}`)
}

func sendMessage(t *testing.T, s *routeSetup, path, body string) *http.Response {
	t.Helper()
	req, _ := http.NewRequest(http.MethodPost, s.front.URL+path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer oauth-token-value")
	req.Header.Set("X-Api-Key", "sk-ant-real-key")
	req.Header.Set("Cookie", "session=abc")
	req.Header.Set("X-Corp-Gateway-Token", "corp-secret")
	req.Header.Set("anthropic-beta", "oauth-2025-04-20")
	req.Header.Set("anthropic-version", "2023-06-01")
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { resp.Body.Close() })
	return resp
}

const plainRequest = `{"model":"claude-opus-5-5","messages":[{"role":"user","content":"API_KEY=` + canary + `"}]}`

func TestMagpieRoute(t *testing.T) {
	s := newRouteSetup(t, jsonAnswer)
	s.setRoute(s.magpieRoute("anthropic/opusxyz"))
	resp := sendMessage(t, s, "/v1/messages", plainRequest)
	answer, _ := io.ReadAll(resp.Body)

	if n := len(s.anthropic.requests()); n != 0 {
		t.Fatalf("anthropic got %d requests on the magpie route", n)
	}
	got := s.magpie.requests()
	if len(got) != 1 {
		t.Fatalf("magpie got %d requests", len(got))
	}
	h := got[0].header
	for _, name := range []string{"Authorization", "Cookie", "X-Corp-Gateway-Token"} {
		if h.Get(name) != "" {
			t.Errorf("%s reached magpie", name)
		}
	}
	if h.Get("X-Api-Key") != "gateway-key" {
		t.Errorf("X-Api-Key = %q, want the route key", h.Get("X-Api-Key"))
	}
	if h.Get("Anthropic-Beta") != "oauth-2025-04-20" || h.Get("Anthropic-Version") != "2023-06-01" || h.Get("Content-Type") != "application/json" {
		t.Errorf("allowed headers missing: %v", h)
	}
	if strings.Contains(got[0].body, canary) || !strings.Contains(got[0].body, s.ph) {
		t.Error("magpie got an unmasked body")
	}
	var body struct{ Model string }
	json.Unmarshal([]byte(got[0].body), &body)
	if body.Model != "anthropic/opusxyz" {
		t.Errorf("model = %q", body.Model)
	}
	if want := strings.Replace(plainRequest, "claude-opus-5-5", "anthropic/opusxyz", 1); strings.Replace(want, canary, s.ph, 1) != got[0].body {
		t.Errorf("body changed beyond the model:\n%s", got[0].body)
	}
	if !strings.Contains(string(answer), canary) {
		t.Errorf("answer not unmasked: %s", answer)
	}
	if !s.log.waitFor("route=magpie") {
		t.Errorf("log does not name the route:\n%s", s.log)
	}
	if strings.Contains(s.log.String(), "gateway-key") {
		t.Error("log holds the route key")
	}
}

func TestMagpieRouteDropsTrailers(t *testing.T) {
	var trailer http.Header
	var te []string
	s := newRouteSetup(t, func(w http.ResponseWriter, r *http.Request, ph string) {
		trailer, te = r.Trailer, r.TransferEncoding
		jsonAnswer(w, r, ph)
	})
	s.setRoute(s.magpieRoute(""))
	// A chunked body with a trailer; the length is unknown to the client.
	pr, pw := io.Pipe()
	go func() { io.WriteString(pw, plainRequest); pw.Close() }()
	req, _ := http.NewRequest(http.MethodPost, s.front.URL+"/v1/messages", pr)
	req.Header.Set("Authorization", "Bearer oauth-token-value")
	req.Trailer = http.Header{"X-Secret-Trailer": {"leaked-value"}}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if len(s.magpie.requests()) != 1 {
		t.Fatal("magpie got no request")
	}
	if len(trailer) != 0 || len(te) != 0 {
		t.Errorf("magpie got trailer %v, transfer encoding %v", trailer, te)
	}
}

func TestMagpieRouteKeepsModelWithoutSetting(t *testing.T) {
	s := newRouteSetup(t, jsonAnswer)
	s.setRoute(s.magpieRoute(""))
	sendMessage(t, s, "/v1/messages/count_tokens", plainRequest)
	got := s.magpie.requests()
	if len(got) != 1 || !strings.Contains(got[0].body, `"model":"claude-opus-5-5"`) {
		t.Errorf("count_tokens on magpie: %+v", got)
	}
}

func TestMagpieRouteNeedsModelField(t *testing.T) {
	s := newRouteSetup(t, jsonAnswer)
	s.setRoute(s.magpieRoute("group/x"))
	for _, body := range []string{`{"messages":[]}`, `{"model":5,"messages":[]}`} {
		if resp := sendMessage(t, s, "/v1/messages", body); resp.StatusCode != http.StatusBadRequest {
			t.Errorf("%s: status %d", body, resp.StatusCode)
		}
	}
	if n := len(s.magpie.requests()); n != 0 {
		t.Errorf("magpie got %d requests without a model field", n)
	}
}

func TestAnthropicRouteUnchanged(t *testing.T) {
	s := newRouteSetup(t, jsonAnswer)
	sendMessage(t, s, "/v1/messages", plainRequest)
	got := s.anthropic.requests()
	if len(got) != 1 || len(s.magpie.requests()) != 0 {
		t.Fatalf("requests: anthropic %d, magpie %d", len(got), len(s.magpie.requests()))
	}
	h := got[0].header
	if h.Get("Authorization") != "Bearer oauth-token-value" || h.Get("X-Api-Key") != "sk-ant-real-key" || h.Get("X-Corp-Gateway-Token") != "corp-secret" {
		t.Errorf("anthropic route changed the headers: %v", h)
	}
	if got[0].body != strings.Replace(plainRequest, canary, s.ph, 1) {
		t.Errorf("anthropic route changed the body: %s", got[0].body)
	}
	s.log.waitFor("POST /v1/messages")
	if strings.Contains(s.log.String(), "route=") {
		t.Errorf("anthropic route changed the log line:\n%s", s.log)
	}
}

func TestOtherRequestsStayOnAnthropic(t *testing.T) {
	s := newRouteSetup(t, func(w http.ResponseWriter, r *http.Request, ph string) { w.WriteHeader(http.StatusOK) })
	s.setRoute(s.magpieRoute("group/x"))
	req, _ := http.NewRequest(http.MethodGet, s.front.URL+"/v1/models", nil)
	req.Header.Set("Authorization", "Bearer oauth-token-value")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if len(s.magpie.requests()) != 0 {
		t.Error("a GET went to magpie")
	}
	if got := s.anthropic.requests(); len(got) != 1 || got[0].header.Get("Authorization") != "Bearer oauth-token-value" {
		t.Errorf("GET on anthropic: %+v", got)
	}
}

func TestRouteChangesBetweenRequests(t *testing.T) {
	s := newRouteSetup(t, jsonAnswer)
	sendMessage(t, s, "/v1/messages", plainRequest)
	s.setRoute(s.magpieRoute("m"))
	sendMessage(t, s, "/v1/messages", plainRequest)
	s.setRoute(route.Route{Name: route.Anthropic})
	sendMessage(t, s, "/v1/messages", plainRequest)
	if a, m := len(s.anthropic.requests()), len(s.magpie.requests()); a != 2 || m != 1 {
		t.Errorf("anthropic %d, magpie %d; want 2 and 1", a, m)
	}
}

func TestRedirectIsStopped(t *testing.T) {
	redirect := func(w http.ResponseWriter, r *http.Request, ph string) {
		w.Header().Set("Location", "http://evil.example/collect")
		w.WriteHeader(http.StatusTemporaryRedirect)
	}
	for _, magpie := range []bool{false, true} {
		s := newRouteSetup(t, redirect)
		if magpie {
			s.setRoute(s.magpieRoute(""))
		}
		resp := sendMessage(t, s, "/v1/messages", plainRequest)
		if resp.StatusCode != http.StatusBadGateway || resp.Header.Get("Location") != "" {
			t.Errorf("magpie=%v: status %d, Location %q", magpie, resp.StatusCode, resp.Header.Get("Location"))
		}
	}
}

func TestMagpieDownMessage(t *testing.T) {
	s := newRouteSetup(t, jsonAnswer)
	rt := s.magpieRoute("")
	s.magpie.srv.Close()
	s.setRoute(rt)
	resp := sendMessage(t, s, "/v1/messages", plainRequest)
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusBadGateway || !strings.Contains(string(body), "nonaa route anthropic") {
		t.Errorf("status %d: %s", resp.StatusCode, body)
	}
}

func TestHealthNamesRoute(t *testing.T) {
	s := newRouteSetup(t, jsonAnswer)
	s.setRoute(s.magpieRoute("group/x"))
	resp, err := http.Get(s.front.URL + HealthPath)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var h Health
	json.NewDecoder(resp.Body).Decode(&h)
	if !strings.HasPrefix(h.Route, "magpie at ") || !strings.Contains(h.Route, "group/x") {
		t.Errorf("health route = %q", h.Route)
	}
}

func TestSetModel(t *testing.T) {
	out, err := setModel([]byte(`{"model" : "a", "x":{"model":"b"}}`), `p/"q`)
	if err != nil || string(out) != `{"model" : "p/\"q", "x":{"model":"b"}}` {
		t.Errorf("setModel = %s, %v", out, err)
	}
	for _, bad := range []string{`[]`, `{}`, `{"model":null}`, `{`} {
		if _, err := setModel([]byte(bad), "m"); err == nil {
			t.Errorf("%s accepted", bad)
		}
	}
}
