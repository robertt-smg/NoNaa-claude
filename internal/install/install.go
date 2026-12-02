// Package install adds NoNaa to the Claude Code user settings and removes it
// again. It needs no admin rights.
//
// Install sets env.ANTHROPIC_BASE_URL to the local NoNaa address and adds a
// SessionStart hook that starts NoNaa when a session opens. The hook uses the
// exec form (command + args), so no shell is involved. Key order and all
// other settings stay as they are. Before the first change, the original
// file is saved as settings.json.nonaa-backup.
package install

import (
	"bytes"
	"errors"
	"fmt"
	"hash/fnv"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/robertt-smg/NoNaa-claude/internal/jsontree"
)

const baseURLKey = "ANTHROPIC_BASE_URL"

// Paths are the files NoNaa uses.
type Paths struct {
	DataDir  string // key and log
	ExeDir   string
	Exe      string
	Settings string // Claude Code user settings.json
	Key      string
	Log      string
}

// DefaultPaths returns the paths for the current user.
func DefaultPaths() (Paths, error) {
	local := os.Getenv("LOCALAPPDATA")
	if local == "" {
		dir, err := os.UserCacheDir()
		if err != nil {
			return Paths{}, err
		}
		local = dir
	}
	claudeDir := os.Getenv("CLAUDE_CONFIG_DIR")
	if claudeDir == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return Paths{}, err
		}
		claudeDir = filepath.Join(home, ".claude")
	}
	exeName := "nonaa"
	if filepath.Separator == '\\' {
		exeName += ".exe"
	}
	p := Paths{
		DataDir:  filepath.Join(local, "NoNaa"),
		ExeDir:   filepath.Join(local, "Programs", "NoNaa"),
		Settings: filepath.Join(claudeDir, "settings.json"),
	}
	p.Exe = filepath.Join(p.ExeDir, exeName)
	p.Key = filepath.Join(p.DataDir, "key")
	p.Log = filepath.Join(p.DataDir, "nonaa.log")
	return p, nil
}

// MinPort and MaxPort bound the NoNaa ports.
const (
	MinPort = 20000
	MaxPort = 29999
)

// Port returns the per-user port: 20000-29999, from a hash of the owner ID.
// Two users on one PC get different ports, so neither uses the other's proxy.
func Port(owner string) int {
	h := fnv.New32a()
	h.Write([]byte(owner))
	return 20000 + int(h.Sum32()%10000)
}

// BaseURL is the address Claude Code sends its requests to.
func BaseURL(port int) string { return fmt.Sprintf("http://127.0.0.1:%d", port) }

// HookArgs are the arguments of the SessionStart hook.
func HookArgs(port int) []string {
	return []string{"ensure", "-port", fmt.Sprint(port), "-hook"}
}

// CopyExe copies the running program to dst, unless it already runs from there.
func CopyExe(src, dst string) error {
	if same, _ := sameFile(src, dst); same {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	tmp := dst + ".new"
	out, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o755)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	if err := out.Close(); err != nil {
		return err
	}
	// Windows cannot overwrite a running exe, but it can rename it. Move the
	// old one aside, so an update works even if a hook started NoNaa again.
	// The old exe may still run, also from an earlier update, so each moved
	// copy gets its own name. Copies that no longer run are removed.
	if olds, _ := filepath.Glob(dst + ".old-*"); len(olds) > 0 {
		for _, o := range olds {
			os.Remove(o)
		}
	}
	old := fmt.Sprintf("%s.old-%d", dst, time.Now().UnixNano())
	if err := os.Rename(dst, old); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return os.Rename(tmp, dst)
}

// UpdateSettingsFile applies edit to the settings file. It writes a backup
// of the original file once (see BackupPath) and replaces the file
// atomically. It returns the backup path if this call wrote the backup.
func UpdateSettingsFile(path string, edit func([]byte) ([]byte, error)) (string, error) {
	// Write through a symlink (dotfiles) instead of replacing the link.
	if info, err := os.Lstat(path); err == nil && info.Mode()&os.ModeSymlink != 0 {
		target, err := filepath.EvalSymlinks(path)
		if err != nil {
			return "", fmt.Errorf("%s is a symlink to a missing file: %w", path, err)
		}
		path = target
	}
	old, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	updated, err := edit(old)
	if err != nil {
		return "", err
	}
	if string(updated) == string(old) {
		return "", nil
	}
	// One backup file: the settings as they were before NoNaa first changed
	// them. It is written once, so copies of settings (which may hold an API
	// key in env) don't pile up, and a later run never overwrites it.
	backup := ""
	if old != nil {
		_, err := os.Stat(BackupPath(path))
		switch {
		case errors.Is(err, os.ErrNotExist):
			if err := os.WriteFile(BackupPath(path), old, 0o600); err != nil {
				return "", err
			}
			backup = BackupPath(path)
		case err != nil:
			return "", fmt.Errorf("check backup: %w", err)
		}
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return "", err
	}
	tmp := path + ".nonaa-tmp"
	if err := os.WriteFile(tmp, updated, 0o600); err != nil {
		return "", err
	}
	if err := os.Rename(tmp, path); err != nil {
		os.Remove(tmp)
		return "", err
	}
	return backup, nil
}

// BackupPath is where the settings from before NoNaa are kept.
func BackupPath(settings string) string { return settings + ".nonaa-backup" }

// AddToSettings sets the base URL and adds the SessionStart hook.
func AddToSettings(data []byte, baseURL, exe string, args []string) ([]byte, error) {
	root, err := parseSettings(data)
	if err != nil {
		return nil, err
	}
	env := child(root, "env", jsontree.NewObject)
	hooks := child(root, "hooks", jsontree.NewObject)
	if env.Kind != jsontree.Object || hooks.Kind != jsontree.Object {
		return nil, errors.New(`"env" and "hooks" in settings.json must be JSON objects`)
	}
	sessionStart := child(hooks, "SessionStart", func() *jsontree.Node { return jsontree.NewArray() })
	if sessionStart.Kind != jsontree.Array {
		return nil, errors.New(`"hooks.SessionStart" in settings.json must be a JSON array`)
	}
	if current := env.GetString(baseURLKey); current != "" && current != baseURL && !isOurURL(current) {
		return nil, fmt.Errorf("%s is already set to %q; NoNaa cannot replace another gateway; disconnect Claude Code in that tool first. For a magpie gateway, use \"nonaa route magpie\" after the install", baseURLKey, current)
	}
	env.Set(baseURLKey, jsontree.NewString(baseURL))

	removeOurHooks(sessionStart, exe)
	argNodes := make([]*jsontree.Node, len(args))
	for i, a := range args {
		argNodes[i] = jsontree.NewString(a)
	}
	handler := jsontree.NewObject()
	handler.Set("type", jsontree.NewString("command"))
	handler.Set("command", jsontree.NewString(exe))
	handler.Set("args", jsontree.NewArray(argNodes...))
	handler.Set("timeout", &jsontree.Node{Kind: jsontree.Number, Raw: []byte("15")})
	entry := jsontree.NewObject()
	entry.Set("hooks", jsontree.NewArray(handler))
	sessionStart.Elems = append(sessionStart.Elems, entry)

	return encodeSettings(root), nil
}

// RemoveFromSettings removes what AddToSettings added.
func RemoveFromSettings(data []byte, exe string) ([]byte, error) {
	if len(strings.TrimSpace(string(data))) == 0 {
		return data, nil
	}
	root, err := parseSettings(data)
	if err != nil {
		return nil, err
	}
	changed := false
	if env := root.Get("env"); env != nil && env.Kind == jsontree.Object && isOurURL(env.GetString(baseURLKey)) {
		env.Delete(baseURLKey)
		changed = true
		if len(env.Members) == 0 {
			root.Delete("env")
		}
	}
	if hooks := root.Get("hooks"); hooks != nil && hooks.Kind == jsontree.Object {
		if ss := hooks.Get("SessionStart"); ss != nil && ss.Kind == jsontree.Array {
			if removeOurHooks(ss, exe) {
				changed = true
				if len(ss.Elems) == 0 {
					hooks.Delete("SessionStart")
				}
				if len(hooks.Members) == 0 {
					root.Delete("hooks")
				}
			}
		}
	}
	if !changed {
		return data, nil // nothing of NoNaa found: keep the file as it is
	}
	return encodeSettings(root), nil
}

// SettingsBaseURL returns ANTHROPIC_BASE_URL from the settings "env", or "".
func SettingsBaseURL(data []byte) string {
	root, err := parseSettings(data)
	if err != nil {
		return ""
	}
	if env := root.Get("env"); env != nil && env.Kind == jsontree.Object {
		return env.GetString(baseURLKey)
	}
	return ""
}

// IsInstalled reports whether the settings point Claude Code to NoNaa.
func IsInstalled(data []byte) bool {
	root, err := parseSettings(data)
	if err != nil {
		return false
	}
	env := root.Get("env")
	return env != nil && isOurURL(env.GetString(baseURLKey))
}

// InstalledPort returns the port in the NoNaa base URL of the settings.
func InstalledPort(data []byte) (int, bool) {
	root, err := parseSettings(data)
	if err != nil {
		return 0, false
	}
	env := root.Get("env")
	if env == nil {
		return 0, false
	}
	u := env.GetString(baseURLKey)
	if !isOurURL(u) {
		return 0, false
	}
	var port int
	fmt.Sscanf(strings.TrimPrefix(u, "http://127.0.0.1:"), "%d", &port)
	return port, true
}

// removeOurHooks removes NoNaa handlers from a SessionStart array, and
// entries that become empty. It reports whether it removed anything.
func removeOurHooks(sessionStart *jsontree.Node, exe string) bool {
	if sessionStart.Kind != jsontree.Array {
		return false
	}
	removed := false
	kept := sessionStart.Elems[:0]
	for _, entry := range sessionStart.Elems {
		handlers := entry.Get("hooks")
		if handlers == nil || handlers.Kind != jsontree.Array {
			kept = append(kept, entry)
			continue
		}
		before := len(handlers.Elems)
		others := handlers.Elems[:0]
		for _, h := range handlers.Elems {
			if !isOurHook(h, exe) {
				others = append(others, h)
			}
		}
		handlers.Elems = others
		removed = removed || len(others) < before
		if len(others) > 0 || before == 0 {
			kept = append(kept, entry)
		}
	}
	sessionStart.Elems = kept
	return removed
}

func isOurHook(h *jsontree.Node, exe string) bool {
	cmd := h.GetString("command")
	return strings.EqualFold(filepath.Clean(cmd), filepath.Clean(exe)) ||
		strings.EqualFold(filepath.Base(cmd), filepath.Base(exe)) && strings.Contains(strings.ToLower(cmd), "nonaa")
}

func isOurURL(u string) bool {
	if !strings.HasPrefix(u, "http://127.0.0.1:") {
		return false
	}
	var port int
	_, err := fmt.Sscanf(strings.TrimPrefix(u, "http://127.0.0.1:"), "%d", &port)
	return err == nil && port >= MinPort && port <= MaxPort
}

func parseSettings(data []byte) (*jsontree.Node, error) {
	data = bytes.TrimPrefix(data, []byte("\xef\xbb\xbf")) // UTF-8 BOM from PowerShell 5 or old editors
	if len(strings.TrimSpace(string(data))) == 0 {
		return jsontree.NewObject(), nil
	}
	root, err := jsontree.Parse(data)
	if err != nil {
		return nil, fmt.Errorf("settings.json is not valid JSON: %w", err)
	}
	if root.Kind != jsontree.Object {
		return nil, errors.New("settings.json does not hold a JSON object")
	}
	return root, nil
}

func encodeSettings(root *jsontree.Node) []byte {
	return append(root.Encode("  "), '\n')
}

// child returns the object member key, creating it if it is missing.
func child(n *jsontree.Node, key string, create func() *jsontree.Node) *jsontree.Node {
	if c := n.Get(key); c != nil {
		return c
	}
	c := create()
	n.Set(key, c)
	return c
}

func sameFile(a, b string) (bool, error) {
	sa, err := os.Stat(a)
	if err != nil {
		return false, err
	}
	sb, err := os.Stat(b)
	if err != nil {
		return false, err
	}
	return os.SameFile(sa, sb), nil
}
