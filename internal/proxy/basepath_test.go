package proxy

import (
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/robertt-smg/NoNaa-claude/internal/install"
)

const selfCheckBody = `{"name":"magpie","self":"proof for nonce-1"}`

// selfCheckAnswer answers magpie's self-check on "/" and a message elsewhere.
func selfCheckAnswer(w http.ResponseWriter, r *http.Request, ph string) {
	if r.URL.Path == "/" {
		io.WriteString(w, selfCheckBody)
		return
	}
	jsonAnswer(w, r, ph)
}

func get(t *testing.T, s *routeSetup, path string) (*http.Response, string) {
	t.Helper()
	resp, err := http.Get(s.front.URL + path)
	if err != nil {
		t.Fatal(err)
	}
	out, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	return resp, string(out)
}

func TestBasePathKeepsMasking(t *testing.T) {
	s := newRouteSetup(t, jsonAnswer)
	s.setRoute(s.magpieRoute(""))
	resp := sendMessage(t, s, install.BasePath+"/v1/messages", plainRequest)
	out, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(out), canary) {
		t.Errorf("status=%d answer=%s", resp.StatusCode, out)
	}
	if got := s.magpie.requests(); len(got) != 1 || got[0].path != "/v1/messages" || strings.Contains(got[0].body, canary) {
		t.Errorf("magpie requests = %+v", got)
	}
}

func TestBasePathWithUnknownPathAndBodyIsRejected(t *testing.T) {
	s := newRouteSetup(t, jsonAnswer)
	resp := sendMessage(t, s, install.BasePath+"/v1/files", "data "+canary)
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden || len(s.anthropic.requests()) != 0 {
		t.Errorf("status=%d anthropic requests=%d", resp.StatusCode, len(s.anthropic.requests()))
	}
}

func TestRelayAnswersMagpieSelfCheck(t *testing.T) {
	s := newRouteSetup(t, selfCheckAnswer)
	s.setRoute(s.magpieRoute(""))
	resp, out := get(t, s, install.BasePath+"/?self=nonce-1")
	if resp.StatusCode != http.StatusOK || out != selfCheckBody {
		t.Errorf("status=%d answer=%s", resp.StatusCode, out)
	}
	got := s.magpie.requests()
	if len(got) != 1 || got[0].path != "/" || got[0].query != "self=nonce-1" {
		t.Errorf("magpie requests = %+v", got)
	}
	if len(s.anthropic.requests()) != 0 {
		t.Errorf("the relay asked the Anthropic API %d times", len(s.anthropic.requests()))
	}
	if !s.log.waitFor("GET " + install.BasePath + "/ status=200") {
		t.Errorf("log misses the relay line: %q", s.log.String())
	}
}

func TestRelayAnswers404OnAnthropicRoute(t *testing.T) {
	s := newRouteSetup(t, selfCheckAnswer)
	resp, out := get(t, s, install.BasePath+"/?self=nonce-1")
	if resp.StatusCode != http.StatusNotFound || out != "" {
		t.Errorf("status=%d answer=%s", resp.StatusCode, out)
	}
	if a, m := len(s.anthropic.requests()), len(s.magpie.requests()); a != m || a != 0 {
		t.Errorf("requests went out: anthropic %d, magpie %d", a, m)
	}
	if !s.log.waitFor("GET " + install.BasePath + "/ status=404") {
		t.Errorf("log misses the status of the relay: %q", s.log.String())
	}
}

func TestRelayRejectsWrongRequests(t *testing.T) {
	s := newRouteSetup(t, selfCheckAnswer)
	s.setRoute(s.magpieRoute(""))
	long := strings.Repeat("n", 129)
	resp := sendMessage(t, s, install.BasePath+"/?self=nonce-1", "{}")
	resp.Body.Close()
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("POST: status=%d", resp.StatusCode)
	}
	for name, path := range map[string]string{
		"no nonce":   install.BasePath + "/",
		"long nonce": install.BasePath + "/?self=" + long,
	} {
		if resp, out := get(t, s, path); resp.StatusCode != http.StatusBadRequest || out != "" {
			t.Errorf("%s: status=%d answer=%s", name, resp.StatusCode, out)
		}
	}
	if m := len(s.magpie.requests()); m != 0 {
		t.Errorf("rejected requests reached magpie %d times", m)
	}
}

func TestRelayRefusesForeignHost(t *testing.T) {
	s := newRouteSetup(t, selfCheckAnswer)
	s.setRoute(s.magpieRoute(""))
	req, _ := http.NewRequest(http.MethodGet, s.front.URL+install.BasePath+"/?self=nonce-1", nil)
	req.Host = "attacker.example:80"
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden || len(s.magpie.requests()) != 0 {
		t.Errorf("status=%d magpie requests=%d", resp.StatusCode, len(s.magpie.requests()))
	}
}
