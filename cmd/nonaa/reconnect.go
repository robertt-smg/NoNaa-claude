package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/robertt-smg/NoNaa-claude/internal/install"
	"github.com/robertt-smg/NoNaa-claude/internal/proxy"
	"github.com/robertt-smg/NoNaa-claude/internal/route"
)

type reconnectOptions struct {
	port    int
	auto    bool
	autoSet bool
}

func parseReconnectOptions(args []string) (reconnectOptions, error) {
	var opts reconnectOptions
	fs := flag.NewFlagSet("reconnect", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.IntVar(&opts.port, "port", 0, "port on 127.0.0.1; default: the installed port")
	fs.BoolVar(&opts.auto, "auto", false, "repair the base URL automatically")
	if err := fs.Parse(args); err != nil {
		return opts, fmt.Errorf("%v; usage: nonaa reconnect [-port N] [-auto]", err)
	}
	if fs.NArg() > 0 {
		return opts, fmt.Errorf("unexpected argument %q", fs.Arg(0))
	}
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "auto" {
			opts.autoSet = true
		}
	})
	if opts.port != 0 && (opts.port < install.MinPort || opts.port > install.MaxPort) {
		return opts, fmt.Errorf("the port must be between %d and %d", install.MinPort, install.MaxPort)
	}
	return opts, nil
}

// reconnectPort keeps the installed port. The flag has priority, then the
// hook, then the installed base URL. The default port is the last resort.
func reconnectPort(data []byte, exe string, flagPort int) (int, error) {
	port := flagPort
	if port == 0 {
		if hooked, ok := install.HookPort(data, exe); ok {
			port = hooked
		} else if installed, ok := install.InstalledPort(data); ok {
			port = installed
		} else {
			port = install.Port(owner())
		}
	}
	if port < install.MinPort || port > install.MaxPort {
		return 0, fmt.Errorf("the port must be between %d and %d", install.MinPort, install.MaxPort)
	}
	return port, nil
}

type reconnectResult struct {
	Previous      string
	Gateway       string
	SettingsReady bool // the settings step completed; the route may have failed
}

// repairConnection points Claude Code to NoNaa and keeps a local gateway as
// the magpie route. It first saves that gateway as pending without activating
// it. A retry can therefore finish the route after a later step fails.
func repairConnection(paths install.Paths, port int) (reconnectResult, error) {
	return repairConnectionWithUpdate(paths, port, route.Update)
}

func repairConnectionWithUpdate(paths install.Paths, port int,
	updateRoute func(string, int, func(*route.File) error) error) (reconnectResult, error) {
	for attempt := 0; attempt < 2; attempt++ {
		result, err := repairConnectionOnce(paths, port, updateRoute)
		if !errors.Is(err, install.ErrSettingsChanged) || attempt == 1 {
			return result, err
		}
	}
	panic("unreachable")
}

func repairConnectionOnce(paths install.Paths, port int,
	updateRoute func(string, int, func(*route.File) error) error) (reconnectResult, error) {
	var result reconnectResult
	data, err := os.ReadFile(paths.Settings)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return result, err
	}
	result.Previous = install.SettingsBaseURL(data)
	pending := pendingGateway(paths)
	_, err = install.UpdateSettingsFile(paths.Settings, func(old []byte) ([]byte, error) {
		updated, gateway, err := install.ReconnectSettings(old, port, paths.Exe, install.HookArgs(port))
		if err != nil {
			return nil, err
		}
		if gateway != "" {
			if err := prepareGatewayRoute(paths, gateway, port, updateRoute); err != nil {
				return nil, fmt.Errorf("prepare the magpie route: %w", err)
			}
		} else if pending != "" {
			current := install.SettingsBaseURL(old)
			if current != pending && current != install.BaseURL(port) {
				if err := clearPendingRoute(paths, port, updateRoute); err != nil {
					return nil, fmt.Errorf("discard the previous magpie route: %w", err)
				}
				pending = ""
			}
		}
		result.Gateway = gateway
		return updated, nil
	})
	if err != nil {
		return result, err
	}
	result.SettingsReady = true
	if result.Gateway == "" {
		result.Gateway = pending
	}
	if result.Gateway != "" {
		if err := useGatewayRoute(paths, result.Gateway, port, updateRoute); err != nil {
			return result, fmt.Errorf("Claude Code points to NoNaa again, but the magpie route could not be saved: %w", err)
		}
	}
	return result, nil
}

func prepareGatewayRoute(paths install.Paths, gateway string, port int,
	updateRoute func(string, int, func(*route.File) error) error) error {
	return updateRoute(routeFile(paths), port, func(f *route.File) error {
		f.ReconnectPending = true
		f.ReconnectGateway = gateway
		return nil
	})
}

func useGatewayRoute(paths install.Paths, gateway string, port int,
	updateRoute func(string, int, func(*route.File) error) error) error {
	return updateRoute(routeFile(paths), port, func(f *route.File) error {
		f.Active = route.Magpie
		f.Magpie.URL = gateway
		f.ReconnectPending = false
		f.ReconnectGateway = ""
		return nil
	})
}

func clearPendingRoute(paths install.Paths, port int,
	updateRoute func(string, int, func(*route.File) error) error) error {
	return updateRoute(routeFile(paths), port, func(f *route.File) error {
		f.ReconnectPending = false
		f.ReconnectGateway = ""
		return nil
	})
}

func pendingGateway(paths install.Paths) string {
	f, err := route.Load(routeFile(paths))
	if err != nil || !f.ReconnectPending {
		return ""
	}
	return f.ReconnectGateway
}

func setAutoReconnect(paths install.Paths, port int, enabled bool) error {
	if !enabled {
		backup, err := route.DisableAutoReconnect(routeFile(paths), port)
		if backup != "" {
			fmt.Println("An invalid route file was saved as", backup+". The route is anthropic.")
		}
		return err
	}
	return route.Update(routeFile(paths), port, func(f *route.File) error {
		f.AutoReconnect = true
		return nil
	})
}

// runReconnect restores NoNaa in the Claude Code user settings.
func runReconnect(args []string) error {
	return runReconnectWith(args, probe, startIfNeeded)
}

func runReconnectWith(args []string, probeFn func(int) (proxy.Health, probeResult),
	startFn func(int) error) error {
	opts, err := parseReconnectOptions(args)
	if err != nil {
		return err
	}
	paths, err := install.DefaultPaths()
	if err != nil {
		return err
	}
	data, err := os.ReadFile(paths.Settings)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	port, err := reconnectPort(data, paths.Exe, opts.port)
	if err != nil {
		return err
	}
	if opts.autoSet && !opts.auto {
		if err := setAutoReconnect(paths, port, false); err != nil {
			return fmt.Errorf("save the automatic reconnect setting: %w", err)
		}
		fmt.Println("Automatic reconnect is off.")
	}
	if _, _, err := install.ReconnectSettings(data, port, paths.Exe, install.HookArgs(port)); err != nil {
		return err
	}
	if _, probed := probeFn(port); probed == foreign {
		return fmt.Errorf("another process uses port %d; NoNaa cannot use that port", port)
	}
	if opts.autoSet && opts.auto {
		if err := setAutoReconnect(paths, port, opts.auto); err != nil {
			return fmt.Errorf("save the automatic reconnect setting: %w", err)
		}
	}

	result, err := repairConnection(paths, port)
	if err != nil {
		return err
	}
	if err := startFn(port); err != nil {
		return err
	}
	h, probed := probeFn(port)
	if opts.autoSet && opts.auto {
		switch {
		case probed == ours && h.AutoReconnect == "on":
			fmt.Println("Automatic reconnect is on.")
		case probed == ours && h.AutoReconnect == "paused":
			fmt.Println("Automatic reconnect is saved as on, but the running NoNaa is paused until NoNaa restarts.")
		default:
			fmt.Println("Automatic reconnect is saved as on, but the running NoNaa has not confirmed it.")
		}
	}
	if probed == ours && h.Version != version {
		fmt.Printf("NoNaa %s runs. Run nonaa install to update it to %s.\n", h.Version, version)
		if opts.autoSet && opts.auto {
			fmt.Println("A NoNaa of an older version does not use the automatic reconnect setting.")
		}
	}
	if result.Previous == install.BaseURL(port) {
		fmt.Println("Claude Code settings already point to NoNaa.")
	} else {
		fmt.Println("Claude Code settings point to NoNaa again.")
	}
	if f, err := route.Load(routeFile(paths)); err != nil {
		fmt.Println("Route file:", err)
	} else if rt, err := f.Route(port); err != nil {
		fmt.Println("Route file:", err)
	} else {
		fmt.Println("Requests go to", rt.Describe()+".")
	}
	fmt.Println("Start a new Claude Code session. Sessions that are open stay unmasked.")
	fmt.Println("On the magpie route, magpie keeps this address when you change Claude Code settings there.")
	fmt.Println("On the anthropic route, magpie sets ANTHROPIC_BASE_URL again. Then run nonaa reconnect again, or use nonaa reconnect -auto.")
	return nil
}
