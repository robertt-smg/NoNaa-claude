package main

import (
	"crypto/sha256"
	"errors"
	"os"
	"sync/atomic"
	"time"

	"github.com/robertt-smg/NoNaa-claude/internal/install"
	"github.com/robertt-smg/NoNaa-claude/internal/route"
)

const (
	autoReconnectEvery      = 5 * time.Second
	autoReconnectWindow     = 10 * time.Minute
	autoReconnectWindowMax  = 3
	autoReconnectProcessMax = 20
)

type settingsStamp struct {
	exists bool
	sum    [sha256.Size]byte
}

// reconnector repairs the Claude Code base URL from a timer. A request-driven
// check would never run while sessions bypass NoNaa.
type reconnector struct {
	paths   install.Paths
	port    int
	enabled func() bool
	repair  func() (reconnectResult, error)
	logf    func(format string, args ...any)
	now     func() time.Time

	seenStamp   bool
	stamp       settingsStamp
	failedStamp settingsStamp
	failedValid bool
	repairs     []time.Time
	total       int
	off         atomic.Bool
}

func newReconnector(paths install.Paths, port int, routes *route.Watcher,
	logf func(string, ...any)) *reconnector {
	r := &reconnector{
		paths: paths,
		port:  port,
		logf:  logf,
		now:   time.Now,
	}
	r.enabled = func() bool {
		routes.Current() // reload a changed route file before reading the flag
		return routes.AutoReconnect()
	}
	r.repair = func() (reconnectResult, error) { return repairConnection(paths, port) }
	return r
}

// state is reported in the health reply and by "nonaa status".
func (r *reconnector) state() string {
	if !r.enabled() {
		return "off"
	}
	if r.off.Load() {
		return "paused"
	}
	return "on"
}

func (r *reconnector) check() {
	if !r.enabled() || r.off.Load() {
		return
	}
	data, st, err := r.readSettings()
	if err != nil {
		r.logFailure(st, err)
		return
	}
	pending := r.routePending()
	if r.seenStamp && st == r.stamp && !pending {
		return
	}
	installedPort, installed := install.InstalledPort(data)
	needsRepair := pending || !installed || installedPort != r.port
	if !needsRepair {
		hookPort, ok := install.HookPort(data, r.paths.Exe)
		needsRepair = !ok || hookPort != r.port
	}
	if !needsRepair {
		r.stamp, r.seenStamp, r.failedValid = st, true, false
		return
	}
	if r.loopLimitReached() {
		r.pause()
		return
	}
	result, err := r.repair()
	if err != nil {
		if result.SettingsReady {
			r.recordRepair()
			if r.loopLimitReached() {
				r.pause()
			}
		}
		r.logFailure(st, err)
		return
	}
	r.repaired(result.Gateway)
}

func (r *reconnector) repaired(gateway string) {
	// The next check must read the repaired file. Storing the pre-repair hash
	// would hide an identical bypass that is written again before that check.
	r.seenStamp, r.failedValid = false, false
	r.recordRepair()
	if gateway == "" {
		r.logf("automatic reconnect: Claude Code settings and the SessionStart hook are ready for NoNaa")
	} else {
		r.logf("automatic reconnect: ANTHROPIC_BASE_URL was set to %s; NoNaa is set again and the route is magpie at that address", gateway)
	}
	if r.loopLimitReached() {
		r.pause()
	}
}

func (r *reconnector) recordRepair() {
	r.repairs = append(r.repairs, r.now())
	r.total++
}

// loopLimitReached limits both a fast fight and a slow, endless fight over
// the settings file. Restarting NoNaa resets both limits.
func (r *reconnector) loopLimitReached() bool {
	cutoff := r.now().Add(-autoReconnectWindow)
	kept := r.repairs[:0]
	for _, at := range r.repairs {
		if at.After(cutoff) {
			kept = append(kept, at)
		}
	}
	r.repairs = kept
	return len(r.repairs) >= autoReconnectWindowMax || r.total >= autoReconnectProcessMax
}

func (r *reconnector) pause() {
	if !r.off.Swap(true) {
		r.logf("automatic reconnect is off until NoNaa restarts: another program sets ANTHROPIC_BASE_URL again and again. Disconnect Claude Code in that program")
	}
}

func (r *reconnector) logFailure(st settingsStamp, err error) {
	if r.failedValid && r.failedStamp == st {
		return
	}
	r.failedStamp, r.failedValid = st, true
	r.logf("automatic reconnect: %v", err)
}

func (r *reconnector) readSettings() ([]byte, settingsStamp, error) {
	data, err := os.ReadFile(r.paths.Settings)
	if errors.Is(err, os.ErrNotExist) {
		return nil, settingsStamp{}, nil
	}
	if err != nil {
		return nil, settingsStamp{}, err
	}
	return data, settingsStamp{exists: true, sum: sha256.Sum256(data)}, nil
}

func (r *reconnector) routePending() bool {
	return pendingGateway(r.paths) != ""
}
