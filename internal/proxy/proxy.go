// Package proxy is the HTTP side of NoNaa: it masks requests to the
// Anthropic API, forwards them, and unmasks the responses.
//
// Security notes:
//   - Only the paths in maskedPaths carry conversation content. They are
//     masked; a body that cannot be parsed is not sent (fail closed).
//   - Any other request with a body is rejected, so a new API path shows up
//     as an error instead of leaking unmasked content.
//   - Headers, including Authorization, pass through unchanged and are never
//     logged. Logs hold paths, counts and rule IDs, never values.
package proxy

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync/atomic"
	"time"

	"github.com/robertt-smg/NoNaa-claude/internal/jsontree"
	"github.com/robertt-smg/NoNaa-claude/internal/mask"
	"github.com/robertt-smg/NoNaa-claude/internal/stream"
)

// HealthPath answers with Health as JSON.
const HealthPath = "/nonaa/health"

// maxBody limits the request body that NoNaa reads (images can be large).
const maxBody = 256 << 20

// maskedPaths carry conversation content.
var maskedPaths = map[string]bool{
	"/v1/messages":              true,
	"/v1/messages/count_tokens": true,
}

// Health describes a running NoNaa server. Proof answers the nonce of the
// health request with the per-user key, so a client can tell its own NoNaa
// from a process that only claims to be it.
type Health struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	Owner   string `json:"owner"`
	PID     int    `json:"pid"`
	Proof   string `json:"proof,omitempty"`
}

// HealthProof is the expected Proof for nonce. It covers the port and the
// PID, so a process on one port cannot relay the proof of a NoNaa on
// another port, and "nonaa uninstall" never stops a wrong process.
func HealthProof(key []byte, nonce string, port, pid int) string {
	mac := hmac.New(sha256.New, key)
	fmt.Fprintf(mac, "nonaa-health:%s|%d|%d", nonce, port, pid)
	return hex.EncodeToString(mac.Sum(nil))
}

// Config configures a Server.
type Config struct {
	Upstream *url.URL
	Masker   *mask.Masker
	Log      *log.Logger
	Owner    string
	AuthKey  []byte // proves the server's identity in /nonaa/health
	Port     int    // the port NoNaa listens on, part of the health proof
	Version  string
	DumpDir  string // test only: write masked request bodies here
}

// Server is the NoNaa HTTP handler.
type Server struct {
	cfg     Config
	rp      *httputil.ReverseProxy
	seq     atomic.Int64
	started time.Time
	notes   noteCache
}

type seqKey struct{}

// statusClientClosed is the log status for requests that the client canceled
// (nginx uses the same code).
const statusClientClosed = 499

// New returns a Server.
func New(cfg Config) *Server {
	s := &Server{cfg: cfg, started: time.Now()}
	s.rp = &httputil.ReverseProxy{
		Rewrite: func(r *httputil.ProxyRequest) {
			r.SetURL(cfg.Upstream)
			// Without Accept-Encoding, Go's transport asks for gzip itself
			// and decodes it, so NoNaa can read the response.
			r.Out.Header.Del("Accept-Encoding")
		},
		FlushInterval:  -1,
		ModifyResponse: s.modifyResponse,
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			if r.Context().Err() != nil {
				// Claude Code starts several connection checks and cancels
				// the extra ones. The client is gone, so nobody reads this.
				w.WriteHeader(statusClientClosed)
				return
			}
			s.cfg.Log.Printf("#%d upstream error: %v", seqOf(r.Context()), err)
			writeError(w, http.StatusBadGateway, "api_error", "NoNaa could not reach the Anthropic API: "+err.Error())
		},
	}
	return s
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	seq := s.seq.Add(1)
	r = r.WithContext(context.WithValue(r.Context(), seqKey{}, seq))
	start := time.Now()
	rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
	note := ""

	switch {
	case !isLoopbackHost(r.Host):
		// Blocks DNS rebinding: a web page must not talk to NoNaa.
		writeError(rec, http.StatusForbidden, "permission_error", "NoNaa accepts only requests to 127.0.0.1")
		return
	case r.URL.Path == HealthPath && r.Method == http.MethodGet:
		s.health(rec, r.URL.Query().Get("nonce"))
		return
	case r.Header.Get("Origin") != "":
		// Browsers send Origin on every POST; Claude Code does not. This
		// keeps web pages from feeding the vault through no-cors requests.
		note = "rejected: browser request (Origin header)"
		writeError(rec, http.StatusForbidden, "permission_error", "NoNaa does not accept requests from web pages")
	case maskedPaths[r.URL.Path] && r.Method == http.MethodPost && !hasCredential(r):
		note = "rejected: no credential"
		writeError(rec, http.StatusUnauthorized, "authentication_error", "NoNaa forwards only requests with an API key or a login token")
	case maskedPaths[r.URL.Path] && r.Method == http.MethodPost:
		var ok bool
		if note, ok = s.maskRequest(rec, r, seq); !ok {
			break
		}
		s.rp.ServeHTTP(rec, r)
	case hasBody(r):
		note = "rejected: request with a body on an unknown path"
		writeError(rec, http.StatusForbidden, "permission_error",
			"NoNaa blocks requests with content to "+r.URL.Path+" because it cannot inspect them")
	default:
		s.rp.ServeHTTP(rec, r)
	}
	if rec.status == statusClientClosed {
		note = strings.TrimSpace(note + " canceled by client")
	}
	s.cfg.Log.Printf("#%d %s %s status=%d dur=%s %s", seq, r.Method, r.URL.Path, rec.status,
		time.Since(start).Round(time.Millisecond), note)
}

// maskRequest replaces the request body with its masked form. It writes an
// error response and returns false if the body cannot be masked.
func (s *Server) maskRequest(w http.ResponseWriter, r *http.Request, seq int64) (string, bool) {
	body, err := io.ReadAll(io.LimitReader(r.Body, maxBody+1))
	r.Body.Close()
	if err != nil || len(body) > maxBody {
		writeError(w, http.StatusBadRequest, "invalid_request_error", "NoNaa could not read this request")
		return "rejected: body unreadable or too large", false
	}
	masked, stats, err := s.cfg.Masker.MaskRequest(body)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request_error", "NoNaa could not inspect this request, so it was not sent")
		return "rejected: body is not valid JSON", false
	}
	note := describe(stats)
	if r.URL.Path == "/v1/messages" {
		facts := statusFacts{Seq: seq, Version: s.cfg.Version, Started: s.started, Now: time.Now(),
			Port: s.cfg.Port, Known: s.cfg.Masker.KnownSecrets(), Masked: stats.Changed}
		// Only the masked body goes in. On an error the masked body goes out
		// without the note.
		if withNote, added, err := addStatus(masked, s.notes.source(facts)); err != nil {
			note += " status note failed"
		} else if added {
			masked = withNote
			note += " status note added"
		}
	}
	if s.cfg.DumpDir != "" {
		s.dump(seq, masked)
	}
	r.Body = io.NopCloser(bytes.NewReader(masked))
	r.ContentLength = int64(len(masked))
	r.Header.Set("Content-Length", fmt.Sprint(len(masked)))
	return note, true
}

func (s *Server) modifyResponse(resp *http.Response) error {
	if resp.Request == nil || resp.Request.URL.Path != "/v1/messages" ||
		resp.StatusCode < 200 || resp.StatusCode > 299 {
		return nil
	}
	seq := seqOf(resp.Request.Context())
	ctype := resp.Header.Get("Content-Type")
	switch {
	case strings.HasPrefix(ctype, "text/event-stream"):
		src := resp.Body
		pr, pw := io.Pipe()
		go func() {
			err := stream.Transform(pw, nil, src, s.cfg.Masker, func(u stream.Usage) {
				s.cfg.Log.Printf("#%d usage input=%d cache_read=%d", seq, u.InputTokens, u.CacheReadTokens)
			})
			src.Close()
			pw.CloseWithError(err)
		}()
		resp.Body = pr
		resp.ContentLength = -1
		resp.Header.Del("Content-Length")
	case strings.HasPrefix(ctype, "application/json"):
		body, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil {
			return err
		}
		body = s.cfg.Masker.UnmaskResponse(body)
		resp.Body = io.NopCloser(bytes.NewReader(body))
		resp.ContentLength = int64(len(body))
		resp.Header.Set("Content-Length", fmt.Sprint(len(body)))
	}
	return nil
}

func (s *Server) health(w http.ResponseWriter, nonce string) {
	h := Health{Name: "nonaa", Version: s.cfg.Version, Owner: s.cfg.Owner, PID: os.Getpid()}
	if nonce != "" && len(nonce) <= 128 {
		h.Proof = HealthProof(s.cfg.AuthKey, nonce, s.cfg.Port, h.PID)
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(h)
}

func isLoopbackHost(hostport string) bool {
	host, _, err := net.SplitHostPort(hostport)
	if err != nil {
		host = hostport
	}
	return host == "127.0.0.1" || host == "localhost" || host == "::1"
}

func (s *Server) dump(seq int64, body []byte) {
	path := filepath.Join(s.cfg.DumpDir, fmt.Sprintf("%s-%04d.json", time.Now().Format("150405"), seq))
	if err := os.WriteFile(path, body, 0o600); err != nil {
		s.cfg.Log.Printf("#%d dump failed: %v", seq, err)
	}
}

// describe summarizes mask stats for the log, without values.
func describe(st mask.Stats) string {
	rules := make([]string, 0, len(st.Rules))
	for id, n := range st.Rules {
		rules = append(rules, fmt.Sprintf("%s:%d", id, n))
	}
	sort.Strings(rules)
	out := fmt.Sprintf("masked=%d/%d rules=[%s]", st.Changed, st.Strings, strings.Join(rules, ","))
	if len(st.UnknownBlocks) > 0 {
		out += " not-inspected=" + strings.Join(st.UnknownBlocks, ",")
	}
	return out
}

// hasCredential reports whether the request carries an API key or a login
// token. A browser cannot set these headers on a no-cors request.
func hasCredential(r *http.Request) bool {
	return r.Header.Get("X-Api-Key") != "" || r.Header.Get("Authorization") != ""
}

func hasBody(r *http.Request) bool {
	return r.ContentLength != 0 && r.Body != nil && r.Body != http.NoBody
}

func seqOf(ctx context.Context) int64 {
	seq, _ := ctx.Value(seqKey{}).(int64)
	return seq
}

func writeError(w http.ResponseWriter, status int, typ, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	fmt.Fprintf(w, `{"type":"error","error":{"type":%s,"message":%s}}`,
		jsontree.EncodeString(typ), jsontree.EncodeString(msg))
}

// statusRecorder keeps the response status. Unwrap gives the ReverseProxy
// access to the original Flush.
type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (r *statusRecorder) WriteHeader(code int) {
	r.status = code
	r.ResponseWriter.WriteHeader(code)
}

func (r *statusRecorder) Unwrap() http.ResponseWriter { return r.ResponseWriter }
