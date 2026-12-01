package proxy

import (
	"bytes"
	"context"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"

	"github.com/robertt-smg/NoNaa-claude/internal/detect"
	"github.com/robertt-smg/NoNaa-claude/internal/mask"
	"github.com/robertt-smg/NoNaa-claude/internal/vault"
)

const canary = "CANARY_7f3a9_value"

var testAuthKey = bytes.Repeat([]byte{5}, 32)

type canaryFinder struct{}

func (canaryFinder) Find(text string) []detect.Finding {
	if strings.Contains(text, canary) {
		return []detect.Finding{{RuleID: "test", Value: canary}}
	}
	return nil
}

type upstreamSeen struct {
	path, query, auth, beta, acceptEnc, body string
	contentLength                            int64
}

// newTestProxy starts a fake upstream and a NoNaa server in front of it.
func newTestProxy(t *testing.T, respond func(w http.ResponseWriter, ph string)) (*httptest.Server, *upstreamSeen, *bytes.Buffer, string) {
	t.Helper()
	v := vault.New(bytes.Repeat([]byte{9}, 32))
	ph := v.Add(canary)
	seen := &upstreamSeen{}
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		*seen = upstreamSeen{r.URL.Path, r.URL.RawQuery, r.Header.Get("Authorization"),
			r.Header.Get("anthropic-beta"), r.Header.Get("Accept-Encoding"), string(body), r.ContentLength}
		respond(w, ph)
	}))
	t.Cleanup(upstream.Close)
	target, _ := url.Parse(upstream.URL)
	var logBuf bytes.Buffer
	srv := New(Config{Upstream: target, Masker: mask.New(canaryFinder{}, v), Log: log.New(&logBuf, "", 0), Owner: "me", AuthKey: testAuthKey, Version: "test"})
	front := httptest.NewServer(srv)
	t.Cleanup(front.Close)
	return front, seen, &logBuf, ph
}

func post(t *testing.T, url, body string) *http.Response {
	t.Helper()
	req, _ := http.NewRequest(http.MethodPost, url, strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer oauth-token-value")
	req.Header.Set("anthropic-beta", "oauth-2025-04-20")
	req.Header.Set("Accept-Encoding", "br")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

const request = `{"model":"m","stream":true,"messages":[{"role":"user","content":"API_KEY=` + canary + `"}]}`

func TestStreamingRoundTrip(t *testing.T) {
	front, seen, logBuf, _ := newTestProxy(t, func(w http.ResponseWriter, ph string) {
		w.Header().Set("Content-Type", "text/event-stream")
		io.WriteString(w, "event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"text\",\"text\":\"\"}}\n\n")
		io.WriteString(w, "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"key: "+ph[:8]+"\"}}\n\n")
		io.WriteString(w, "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\""+ph[8:]+" end\"}}\n\n")
		io.WriteString(w, "event: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":0}\n\n")
	})
	resp := post(t, front.URL+"/v1/messages?beta=true", request)
	out, _ := io.ReadAll(resp.Body)
	resp.Body.Close()

	if strings.Contains(seen.body, canary) {
		t.Errorf("canary reached the upstream: %s", seen.body)
	}
	if seen.path != "/v1/messages" || seen.query != "beta=true" {
		t.Errorf("upstream path = %q ? %q", seen.path, seen.query)
	}
	if seen.auth != "Bearer oauth-token-value" || seen.beta != "oauth-2025-04-20" {
		t.Errorf("headers changed: auth=%q beta=%q", seen.auth, seen.beta)
	}
	if seen.acceptEnc == "br" {
		t.Error("client Accept-Encoding was forwarded")
	}
	if seen.contentLength != int64(len(seen.body)) {
		t.Errorf("Content-Length %d does not match body length %d", seen.contentLength, len(seen.body))
	}
	text := strings.ReplaceAll(string(out), "\"}}\n\nevent: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"", "")
	if !strings.Contains(text, "key: "+canary+" end") {
		t.Errorf("response not unmasked:\n%s", out)
	}
	if strings.Contains(logBuf.String(), canary) || strings.Contains(logBuf.String(), "oauth-token-value") {
		t.Errorf("log holds a secret:\n%s", logBuf.String())
	}
	if !strings.Contains(logBuf.String(), "masked=1/1 rules=[test:1]") {
		t.Errorf("log misses the mask summary:\n%s", logBuf.String())
	}
}

func TestJSONResponseIsUnmasked(t *testing.T) {
	front, _, _, _ := newTestProxy(t, func(w http.ResponseWriter, ph string) {
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"content":[{"type":"text","text":"is `+ph+`"}]}`)
	})
	resp := post(t, front.URL+"/v1/messages", request)
	out, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(out) != `{"content":[{"type":"text","text":"is `+canary+`"}]}` {
		t.Errorf("response = %s", out)
	}
	if resp.ContentLength != int64(len(out)) {
		t.Errorf("Content-Length %d, body %d", resp.ContentLength, len(out))
	}
}

func TestCountTokensIsMasked(t *testing.T) {
	front, seen, _, _ := newTestProxy(t, func(w http.ResponseWriter, ph string) {
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"input_tokens":12}`)
	})
	resp := post(t, front.URL+"/v1/messages/count_tokens?beta=true", request)
	resp.Body.Close()
	if strings.Contains(seen.body, canary) || seen.body == "" {
		t.Errorf("count_tokens body not masked: %q", seen.body)
	}
}

func TestInvalidBodyIsNotSent(t *testing.T) {
	front, seen, _, _ := newTestProxy(t, func(w http.ResponseWriter, ph string) {})
	resp := post(t, front.URL+"/v1/messages", `{"messages": [`+canary)
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest || seen.path != "" {
		t.Errorf("status=%d upstream path=%q", resp.StatusCode, seen.path)
	}
}

func TestUnknownPathWithBodyIsRejected(t *testing.T) {
	front, seen, _, _ := newTestProxy(t, func(w http.ResponseWriter, ph string) {})
	resp := post(t, front.URL+"/v1/files", "data "+canary)
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden || seen.path != "" {
		t.Errorf("status=%d upstream path=%q", resp.StatusCode, seen.path)
	}
}

func TestBodylessRequestsPassAndHealthAnswers(t *testing.T) {
	front, seen, _, _ := newTestProxy(t, func(w http.ResponseWriter, ph string) { w.WriteHeader(http.StatusOK) })
	req, _ := http.NewRequest(http.MethodHead, front.URL+"/api/hello", nil)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || seen.path != "/api/hello" {
		t.Errorf("HEAD status=%d upstream path=%q", resp.StatusCode, seen.path)
	}
	resp, err = http.Get(front.URL + HealthPath + "?nonce=abc")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	want := HealthProof(testAuthKey, "abc", 0, os.Getpid())
	if !strings.Contains(string(body), `"owner":"me"`) || !strings.Contains(string(body), want) {
		t.Errorf("health = %s, want proof %s", body, want)
	}
}

func TestBrowserAndAnonymousRequestsAreRejected(t *testing.T) {
	front, seen, _, _ := newTestProxy(t, func(w http.ResponseWriter, ph string) {})
	req, _ := http.NewRequest(http.MethodPost, front.URL+"/v1/messages", strings.NewReader(request))
	req.Header.Set("Authorization", "Bearer x")
	req.Header.Set("Origin", "https://evil.example")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Errorf("browser request: status=%d", resp.StatusCode)
	}
	resp, err = http.Post(front.URL+"/v1/messages", "application/json", strings.NewReader(request))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized || seen.path != "" {
		t.Errorf("anonymous request: status=%d upstream=%q", resp.StatusCode, seen.path)
	}
}

func TestForeignHostIsRejected(t *testing.T) {
	front, seen, _, _ := newTestProxy(t, func(w http.ResponseWriter, ph string) {})
	req, _ := http.NewRequest(http.MethodGet, front.URL+HealthPath, nil)
	req.Host = "attacker.example:80"
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden || seen.path != "" {
		t.Errorf("status=%d", resp.StatusCode)
	}
}

func TestCanceledRequestIsLoggedAsCanceled(t *testing.T) {
	target, _ := url.Parse("http://127.0.0.1:1")
	var logBuf bytes.Buffer
	srv := New(Config{Upstream: target, Log: log.New(&logBuf, "", 0), Owner: "me", AuthKey: testAuthKey})
	ctx, cancel := context.WithCancel(context.Background())
	cancel() // the client gave up, as Claude Code does with extra /api/hello checks
	req := httptest.NewRequest(http.MethodHead, "/api/hello", nil).WithContext(ctx)
	req.Host = "127.0.0.1:20001"
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	got := logBuf.String()
	if rec.Code != statusClientClosed || !strings.Contains(got, "status=499") ||
		!strings.Contains(got, "canceled by client") || strings.Contains(got, "upstream error") {
		t.Errorf("status=%d log=%q", rec.Code, got)
	}
}
