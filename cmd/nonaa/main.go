// Command nonaa is NoNaaClaude, the grandmotherly proxy between your secrets
// and Claude. Run "nonaa help" for the commands.
package main

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/robertt-smg/NoNaa-claude/internal/detect"
	"github.com/robertt-smg/NoNaa-claude/internal/install"
	"github.com/robertt-smg/NoNaa-claude/internal/mask"
	"github.com/robertt-smg/NoNaa-claude/internal/proxy"
	"github.com/robertt-smg/NoNaa-claude/internal/route"
	"github.com/robertt-smg/NoNaa-claude/internal/userlist"
	"github.com/robertt-smg/NoNaa-claude/internal/vault"
)

// version is set at build time with -ldflags "-X main.version=...".
var version = "dev"

const upstreamURL = "https://api.anthropic.com"

const usage = `NoNaaClaude %s - the grandmotherly proxy between your secrets and Claude.

Usage:
  nonaa install      Set up NoNaa for Claude Code (no admin rights needed)
  nonaa uninstall    Remove NoNaa from Claude Code (turns protection off)
  nonaa status       Show whether NoNaa is set up and running
  nonaa check FILE   Show which secret keys in FILE would NOT be masked
                     (-no-lists ignores your word lists)
  nonaa route        Show or change the route: anthropic, or magpie [--model M]
  nonaa reconnect    Set ANTHROPIC_BASE_URL back to NoNaa ([-auto])
  nonaa serve        Run the proxy in the foreground
  nonaa ensure       Start the proxy if it is not running (used by the hook)
  nonaa version      Show the version
`

func main() {
	if len(os.Args) < 2 {
		fmt.Printf(usage, version)
		os.Exit(2)
	}
	cmd, args := os.Args[1], os.Args[2:]
	var err error
	switch cmd {
	case "serve":
		err = runServe(args)
	case "ensure":
		err = runEnsure(args)
	case "install":
		err = runInstall(args)
	case "uninstall":
		err = runUninstall()
	case "status":
		err = runStatus()
	case "check":
		err = runCheck(args)
	case "route":
		err = runRoute(args)
	case "reconnect":
		err = runReconnect(args)
	case "version":
		fmt.Println(version)
	case "help", "-h", "--help":
		fmt.Printf(usage, version)
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n"+usage, cmd, version)
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "NoNaa:", err)
		os.Exit(1)
	}
}

func owner() string {
	if u, err := user.Current(); err == nil {
		return u.Uid
	}
	return os.Getenv("USERNAME")
}

func portFlag(fs *flag.FlagSet) *int {
	return fs.Int("port", install.Port(owner()), "port on 127.0.0.1")
}

func runServe(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	port := portFlag(fs)
	dumpDir := fs.String("dump-dir", "", "test only: write masked request bodies to this folder")
	toStderr := fs.Bool("stderr", false, "log to stderr instead of the log file")
	fs.Parse(args)

	if *dumpDir != "" {
		if err := os.MkdirAll(*dumpDir, 0o700); err != nil {
			return err
		}
	}
	paths, err := install.DefaultPaths()
	if err != nil {
		return err
	}
	logger, err := openLog(paths.Log, *toStderr)
	if err != nil {
		return err
	}
	key, err := vault.LoadOrCreateKey(paths.Key)
	if err != nil {
		return err
	}
	det, err := detect.New()
	if err != nil {
		return err
	}
	upstream, _ := url.Parse(upstreamURL)
	routes := route.NewWatcher(routeFile(paths), *port, logger.Printf)
	reconnect := newReconnector(paths, *port, routes, logger.Printf)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		ticker := time.NewTicker(autoReconnectEvery)
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				reconnect.check()
			case <-ctx.Done():
				return
			}
		}
	}()
	masker := mask.New(det, vault.New(key))
	lists := newListReloader(paths.DataDir, det, masker, logger.Printf)
	srv := proxy.New(proxy.Config{
		Upstream:      upstream,
		Masker:        masker,
		Log:           logger,
		Owner:         owner(),
		AuthKey:       key,
		Port:          *port,
		Version:       version,
		DumpDir:       *dumpDir,
		Route:         routes.Current,
		AutoReconnect: reconnect.state,
		BeforeMask:    lists.check,
	})
	addr := fmt.Sprintf("127.0.0.1:%d", *port)
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return fmt.Errorf("cannot listen on %s: %w", addr, err)
	}
	logger.Printf("NoNaa %s listening on %s; messages follow the route, other requests go to %s", version, addr, upstreamURL)
	return http.Serve(ln, srv)
}

func runEnsure(args []string) error {
	fs := flag.NewFlagSet("ensure", flag.ExitOnError)
	port := portFlag(fs)
	hook := fs.Bool("hook", false, "on success, print the placeholder note as SessionStart hook output")
	fs.Parse(args)

	if err := startIfNeeded(*port); err != nil {
		return err
	}
	if *hook {
		note := hookNote(os.Getenv, *port)
		if note == placeholderNote {
			if exe, err := os.Executable(); err == nil {
				note += routingNote(exe)
			}
		}
		_, err := os.Stdout.Write(sessionStartOutput(note))
		return err
	}
	return nil
}

func startIfNeeded(port int) error {
	switch _, result := probe(port); result {
	case ours:
		return nil
	case foreign:
		return fmt.Errorf("port %d is used by another program that is not your NoNaa; "+
			"Claude Code would send your data there. Stop that program or run \"nonaa uninstall\"", port)
	}
	self, err := os.Executable()
	if err != nil {
		return err
	}
	cmd := exec.Command(self, "serve", "-port", fmt.Sprint(port))
	detach(cmd) // no shared stdio, so the hook does not wait for the server
	if err := cmd.Start(); err != nil {
		return err
	}
	cmd.Process.Release()
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(150 * time.Millisecond) {
		if _, result := probe(port); result == ours {
			return nil
		}
	}
	return fmt.Errorf("NoNaa did not start on port %d; see the log file", port)
}

func runInstall(args []string) error {
	fs := flag.NewFlagSet("install", flag.ExitOnError)
	port := portFlag(fs)
	fs.Parse(args)
	if *port < install.MinPort || *port > install.MaxPort {
		return fmt.Errorf("the port must be between %d and %d", install.MinPort, install.MaxPort)
	}

	paths, err := install.DefaultPaths()
	if err != nil {
		return err
	}
	stopServer(currentPort(paths))
	stopServer(*port)
	self, err := os.Executable()
	if err != nil {
		return err
	}
	if err := install.CopyExe(self, paths.Exe); err != nil {
		return fmt.Errorf("copy program: %w", err)
	}
	backup, err := install.UpdateSettingsFile(paths.Settings, func(b []byte) ([]byte, error) {
		return install.AddToSettings(b, install.BaseURL(*port), paths.Exe, install.HookArgs(*port))
	})
	if err != nil {
		return fmt.Errorf("update %s: %w", paths.Settings, err)
	}
	start := exec.Command(paths.Exe, install.HookArgs(*port)...)
	if out, err := start.CombinedOutput(); err != nil {
		return fmt.Errorf("start NoNaa: %v %s", err, out)
	}

	fmt.Println("NoNaa is installed and running.")
	fmt.Println("  Program:  ", paths.Exe)
	fmt.Println("  Settings: ", paths.Settings)
	if backup != "" {
		fmt.Println("  Backup:   ", backup)
	}
	fmt.Println("  Log:      ", paths.Log)
	fmt.Println()
	fmt.Println("Restart Claude Code (close VS Code windows and terminals) to use it.")
	fmt.Println("To turn it off: run \"" + paths.Exe + " uninstall\".")
	return nil
}

func runUninstall() error {
	paths, err := install.DefaultPaths()
	if err != nil {
		return err
	}
	stopServer(currentPort(paths))
	if _, err := install.UpdateSettingsFile(paths.Settings, func(b []byte) ([]byte, error) {
		return install.RemoveFromSettings(b, paths.Exe)
	}); err != nil {
		return fmt.Errorf("update %s: %w", paths.Settings, err)
	}
	// The backup holds the settings from before NoNaa. After a clean
	// removal it is no longer needed, and it may hold an old API key.
	os.Remove(install.BackupPath(paths.Settings))
	fmt.Println("NoNaa is removed from Claude Code. Restart Claude Code.")
	fmt.Println("You can delete these folders:", paths.ExeDir, "and", paths.DataDir)
	return nil
}

func runStatus() error {
	paths, err := install.DefaultPaths()
	if err != nil {
		return err
	}
	settings, _ := os.ReadFile(paths.Settings)
	port := currentPort(paths)
	fmt.Println("Version:   ", version)
	fmt.Println("Installed: ", install.IsInstalled(settings))
	if u := install.SettingsBaseURL(settings); u != "" && !install.IsInstalled(settings) {
		fmt.Println("WARNING:    Claude Code settings send requests to", route.SafeAddress(u), "and not to NoNaa.")
		fmt.Println("            Another tool, such as magpie, changed it. For a local gateway,")
		fmt.Println("            run \"nonaa reconnect\". Otherwise disconnect Claude Code there and run \"nonaa install\".")
	}
	switch h, result := probe(port); result {
	case ours:
		fmt.Printf("Running:    yes, version %s, pid %d, port %d\n", h.Version, h.PID, port)
		fmt.Println("Route:     ", h.Route)
		if h.AutoReconnect == "" {
			fmt.Println("Auto reconnect: not supported by the running NoNaa")
		} else {
			fmt.Println("Auto reconnect:", h.AutoReconnect)
		}
	case foreign:
		fmt.Printf("Running:    WARNING: port %d is used by a program that is not your NoNaa\n", port)
		fmt.Println("Auto reconnect: unavailable (another program uses the port)")
	default:
		fmt.Printf("Running:    no (port %d)\n", port)
		fmt.Println("Auto reconnect: not active (NoNaa is not running)")
	}
	if env := os.Getenv("ANTHROPIC_BASE_URL"); env != "" && !install.IsOurAddress(env) {
		fmt.Println("WARNING:    ANTHROPIC_BASE_URL is set to", route.SafeAddress(env), "in this environment; it overrides NoNaa")
	}
	if l, err := userlist.Load(paths.DataDir); err != nil {
		fmt.Println("Word lists:", err)
	} else {
		fmt.Println("Mask list: ", len(l.Mask), "entries in", filepath.Join(paths.DataDir, userlist.MaskFile))
		fmt.Println("Never list:", len(l.Never), "entries in", filepath.Join(paths.DataDir, userlist.NeverFile))
	}
	fmt.Println("Log:       ", paths.Log)
	fmt.Println("Note:       ANTHROPIC_BASE_URL in a project's .claude/settings.json also overrides NoNaa.")
	return nil
}

// currentPort returns the preserved hook port, the installed port, or the
// default port. The hook survives when another tool replaces the base URL.
func currentPort(paths install.Paths) int {
	settings, _ := os.ReadFile(paths.Settings)
	if port, err := reconnectPort(settings, paths.Exe, 0); err == nil {
		return port
	}
	return install.Port(owner())
}

// runCheck shows, per file, which secret-named keys would not be masked.
// It never prints values.
func runCheck(args []string) error {
	fs := flag.NewFlagSet("check", flag.ExitOnError)
	noLists := fs.Bool("no-lists", false, "ignore mask-words.txt and never-mask.txt")
	fs.Parse(args)
	files := fs.Args()
	if len(files) == 0 {
		return errors.New("usage: nonaa check [-no-lists] FILE...")
	}
	det, err := detect.New()
	if err != nil {
		return err
	}
	var never []string
	if !*noLists {
		if paths, err := install.DefaultPaths(); err == nil {
			l, err := userlist.Load(paths.DataDir)
			if err != nil {
				return err
			}
			det.SetLists(l.Mask, l.Never)
			never = l.Never
			if len(l.Mask)+len(l.Never) > 0 {
				fmt.Println("Word lists:", len(l.Mask), "to mask,", len(l.Never), "never to mask (-no-lists ignores them)")
			}
		}
	}
	key := make([]byte, 32)
	total, missed, refs := 0, 0, 0
	for _, file := range files {
		data, err := os.ReadFile(file)
		if err != nil {
			fmt.Printf("%s: %v\n", file, err)
			continue
		}
		m := mask.New(det, vault.New(key))
		m.SetNever(never)
		masked, rules := m.MaskText(string(data))
		var unmasked []string
		secretKeys := 0
		for _, a := range detect.FindAssignments(string(data)) {
			if !detect.IsSecretName(a.Name) {
				continue
			}
			if !detect.IsSecretValue(a.Value) || detect.IsDirectory(a) {
				refs++ // a reference like {{ var }}, an empty value, or PWD=/path
				continue
			}
			secretKeys++
			if containsAssignment(masked, a) {
				unmasked = append(unmasked, a.Name)
			}
		}
		total += secretKeys
		missed += len(unmasked)
		fmt.Printf("%s: %d findings %s, secret keys %d, not masked %d\n", file, sum(rules), formatRules(rules), secretKeys, len(unmasked))
		for _, name := range unmasked {
			fmt.Println("    not masked:", name)
		}
	}
	fmt.Printf("Total: %d secret keys, %d not masked; %d references, empty values, or directories skipped\n", total, missed, refs)
	return nil
}

// containsAssignment reports whether the value of a still follows its name.
func containsAssignment(masked string, a detect.Assignment) bool {
	for _, b := range detect.FindAssignments(masked) {
		if b.Name == a.Name && b.Value == a.Value {
			return true
		}
	}
	return false
}

// probeResult says who answers on a port.
type probeResult int

const (
	notRunning probeResult = iota
	ours                   // NoNaa with this user's key
	foreign                // something else, or NoNaa of another user
)

// probe asks the port for /nonaa/health with a random nonce and checks the
// proof with this user's key file. Only "ours" may be trusted or stopped.
func probe(port int) (proxy.Health, probeResult) {
	var h proxy.Health
	paths, err := install.DefaultPaths()
	if err != nil {
		return h, notRunning
	}
	key, err := vault.LoadOrCreateKey(paths.Key)
	if err != nil {
		return h, notRunning
	}
	nonceBytes := make([]byte, 16)
	rand.Read(nonceBytes)
	nonce := hex.EncodeToString(nonceBytes)

	client := http.Client{Timeout: 700 * time.Millisecond}
	resp, err := client.Get(fmt.Sprintf("http://127.0.0.1:%d%s?nonce=%s", port, proxy.HealthPath, nonce))
	if err != nil {
		return h, notRunning
	}
	defer resp.Body.Close()
	if err := json.NewDecoder(resp.Body).Decode(&h); err != nil || h.Name != "nonaa" {
		return h, foreign
	}
	if !hmac.Equal([]byte(h.Proof), []byte(proxy.HealthProof(key, nonce, port, h.PID))) {
		return h, foreign
	}
	return h, ours
}

// stopServer stops this user's running NoNaa server, if any.
func stopServer(port int) {
	h, result := probe(port)
	if result != ours {
		return
	}
	if p, err := os.FindProcess(h.PID); err == nil {
		p.Kill()
	}
	for i := 0; i < 30; i++ {
		if _, r := probe(port); r == notRunning {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func openLog(path string, toStderr bool) (*log.Logger, error) {
	if toStderr {
		return log.New(os.Stderr, "", log.LstdFlags), nil
	}
	w, err := newRotatingFile(path, 5<<20)
	if err != nil {
		return nil, err
	}
	return log.New(w, "", log.LstdFlags), nil
}

func formatRules(rules map[string]int) string {
	parts := make([]string, 0, len(rules))
	for id, n := range rules {
		parts = append(parts, fmt.Sprintf("%s:%d", id, n))
	}
	sort.Strings(parts)
	return "[" + strings.Join(parts, ",") + "]"
}

func sum(m map[string]int) int {
	n := 0
	for _, v := range m {
		n += v
	}
	return n
}
