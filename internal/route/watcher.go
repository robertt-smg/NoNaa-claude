package route

import (
	"os"
	"sync"
	"sync/atomic"
	"time"
)

// checkEvery limits how often the watcher looks at the route file.
const checkEvery = time.Second

// Watcher holds the current route of a running proxy and reads the route
// file again when it changes. It is safe for concurrent use.
type Watcher struct {
	path    string
	ownPort int
	logf    func(format string, args ...any)
	now     func() time.Time

	mu      sync.Mutex // guards checked and stamp
	checked time.Time
	stamp   fileStamp
	cur     atomic.Pointer[Route]
	auto    atomic.Bool
}

type fileStamp struct {
	exists bool
	size   int64
	mod    time.Time
}

// NewWatcher loads the route file at path. If the file is not valid, the
// anthropic route is used and the error is logged.
func NewWatcher(path string, ownPort int, logf func(format string, args ...any)) *Watcher {
	w := &Watcher{path: path, ownPort: ownPort, logf: logf, now: time.Now}
	w.cur.Store(&Route{Name: Anthropic})
	w.stamp = w.stat()
	w.checked = w.now()
	if r, auto, err := w.load(); err != nil {
		w.logf("route file not used, so the route is %s: %v", Anthropic, err)
	} else {
		w.cur.Store(&r)
		w.auto.Store(auto)
	}
	w.logf("route: %s", w.Current().Describe())
	return w
}

// Current returns the route. It looks at the file at most once a second
// and reloads it after a change. A file that can't be read or checked keeps
// the route that was active before.
func (w *Watcher) Current() Route {
	w.mu.Lock()
	if now := w.now(); now.Sub(w.checked) >= checkEvery || now.Before(w.checked) {
		w.checked = now
		if st := w.stat(); st != w.stamp {
			w.stamp = st
			old := *w.cur.Load()
			if r, auto, err := w.load(); err != nil {
				w.logf("route file not used, so the route stays %s: %v", old.Describe(), err)
			} else {
				w.auto.Store(auto)
				if r.Describe() != old.Describe() || r.Key != old.Key || r.upstream() != old.upstream() {
					w.cur.Store(&r)
					w.logf("route changed from %s to %s", old.Describe(), r.Describe())
				}
			}
		}
	}
	w.mu.Unlock()
	return *w.cur.Load()
}

// AutoReconnect reports whether NoNaa should repair the Claude Code base URL.
func (w *Watcher) AutoReconnect() bool { return w.auto.Load() }

func (w *Watcher) load() (Route, bool, error) {
	f, err := Load(w.path)
	if err != nil {
		return Route{}, false, err
	}
	r, err := f.Route(w.ownPort)
	return r, f.AutoReconnect, err
}

func (w *Watcher) stat() fileStamp {
	fi, err := os.Stat(w.path)
	if err != nil {
		return fileStamp{}
	}
	return fileStamp{exists: true, size: fi.Size(), mod: fi.ModTime()}
}
