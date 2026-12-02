// Package route keeps the upstream that NoNaa forwards masked requests to:
// the Anthropic API, or a magpie gateway on this PC. The user switches it
// with "nonaa route", and the running proxy reads the change from a file.
//
// Security notes:
//   - The Anthropic URL is fixed in the program and never read from the file.
//   - A magpie URL must be an IP literal of this PC (127.0.0.1 or ::1), with a
//     port and no path, query, user info or fragment. A host name could
//     resolve elsewhere, and a path would make NoNaa skip unmasking.
//   - The key is never printed or logged.
package route

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Names of the routes.
const (
	Anthropic = "anthropic"
	Magpie    = "magpie"
)

// FileName is the route file in NoNaa's data folder.
const FileName = "route.json"

// Defaults of the magpie route, from magpie's README.
const (
	DefaultMagpieURL = "http://127.0.0.1:3425"
	DefaultMagpieKey = "magpie"
)

// File is the content of the route file. It keeps the magpie settings while
// the anthropic route is active, so a switch back keeps the model.
type File struct {
	Active string       `json:"active"`
	Magpie MagpieConfig `json:"magpie"`
}

// MagpieConfig configures the magpie route.
type MagpieConfig struct {
	URL   string `json:"url"`
	Model string `json:"model,omitempty"`
	Key   string `json:"key"`
}

// Route is a checked route. For the anthropic route, Upstream is nil and
// the proxy uses its own fixed upstream.
type Route struct {
	Name     string
	Upstream *url.URL
	Model    string // replaces the "model" field of requests; "" keeps it
	Key      string // sent as X-Api-Key on the magpie route
}

// upstream returns the upstream URL as text, or "" for the anthropic route.
func (r Route) upstream() string {
	if r.Upstream == nil {
		return ""
	}
	return r.Upstream.String()
}

// IsMagpie reports whether r sends requests to magpie.
func (r Route) IsMagpie() bool { return r.Name == Magpie }

// Describe returns the route for people: name, URL and model, never the key.
func (r Route) Describe() string {
	if !r.IsMagpie() {
		return Anthropic
	}
	s := Magpie + " at " + r.Upstream.Host
	if r.Model != "" {
		s += ", model " + r.Model
	}
	return s
}

// Default returns the file content without a route file: the anthropic
// route and the magpie defaults.
func Default() File {
	return File{Active: Anthropic, Magpie: MagpieConfig{URL: DefaultMagpieURL, Key: DefaultMagpieKey}}
}

// modelRe allows provider/model names such as "anthropic/claude-opus-5-5",
// "group/daily-coding" or "claude-opus-5-5[1m]".
var modelRe = regexp.MustCompile(`^[A-Za-z0-9._:/@~\[\]-]{1,200}$`)

// keyRe allows printable ASCII without blanks, so the key can't break a header.
var keyRe = regexp.MustCompile(`^[\x21-\x7e]{1,200}$`)

// Route checks f and returns the active route. ownPort is NoNaa's own port,
// which the magpie route must not use (NoNaa would forward to itself).
func (f File) Route(ownPort int) (Route, error) {
	switch f.Active {
	case Anthropic:
		return Route{Name: Anthropic}, nil
	case Magpie:
		u, err := CheckURL(f.Magpie.URL, ownPort)
		if err != nil {
			return Route{}, err
		}
		if f.Magpie.Model != "" && !modelRe.MatchString(f.Magpie.Model) {
			return Route{}, errors.New("the magpie model may only hold letters, digits and . _ : / @ ~ [ ] -")
		}
		if !keyRe.MatchString(f.Magpie.Key) {
			return Route{}, errors.New("the magpie key must be 1 to 200 printable characters without blanks")
		}
		return Route{Name: Magpie, Upstream: u, Model: f.Magpie.Model, Key: f.Magpie.Key}, nil
	}
	return Route{}, fmt.Errorf("unknown route %q; use %q or %q", f.Active, Anthropic, Magpie)
}

// CheckURL checks a magpie URL: http or https, host 127.0.0.1 or ::1 as
// written, a port other than ownPort, and nothing else.
func CheckURL(raw string, ownPort int) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("the magpie URL is not valid: %w", err)
	}
	switch {
	case u.Scheme != "http" && u.Scheme != "https":
		return nil, errors.New("the magpie URL must start with http:// or https://")
	case u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.Opaque != "":
		return nil, errors.New("the magpie URL must not hold a user, a query or a fragment")
	case u.Path != "" && u.Path != "/":
		return nil, errors.New("the magpie URL must not hold a path")
	}
	host, portText, err := net.SplitHostPort(u.Host)
	if err != nil {
		return nil, errors.New("the magpie URL needs a port, for example http://127.0.0.1:3425")
	}
	if host != "127.0.0.1" && host != "::1" {
		return nil, errors.New("the magpie URL must use the address 127.0.0.1 or [::1] of this PC")
	}
	port, err := strconv.Atoi(portText)
	if err != nil || port < 1 || port > 65535 || strconv.Itoa(port) != portText {
		return nil, errors.New("the magpie port must be a number from 1 to 65535")
	}
	if port == ownPort {
		return nil, fmt.Errorf("port %d is NoNaa's own port; NoNaa would send requests to itself", port)
	}
	return &url.URL{Scheme: u.Scheme, Host: u.Host}, nil
}

// Load reads the route file. A missing file gives Default. Missing magpie
// fields get the defaults.
func Load(path string) (File, error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return Default(), nil
	}
	if err != nil {
		return File{}, err
	}
	f := Default()
	f.Active = ""
	if err := json.Unmarshal(b, &f); err != nil {
		return File{}, fmt.Errorf("%s is not valid JSON: %w", path, err)
	}
	f.Active = strings.ToLower(strings.TrimSpace(f.Active))
	if f.Magpie.URL == "" {
		f.Magpie.URL = DefaultMagpieURL
	}
	if f.Magpie.Key == "" {
		f.Magpie.Key = DefaultMagpieKey
	}
	return f, nil
}

// Save checks f and writes it through a temporary file. On Windows, a
// rename fails while another process reads the file, so it is retried.
func Save(path string, f File, ownPort int) error {
	if _, err := f.Route(ownPort); err != nil {
		return err
	}
	b, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, append(b, '\n'), 0o600); err != nil {
		return err
	}
	for i := 0; ; i++ {
		err = os.Rename(tmp, path)
		if err == nil || i == 20 {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if err != nil {
		os.Remove(tmp)
	}
	return err
}
