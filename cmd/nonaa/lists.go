package main

import (
	"sync"
	"time"

	"github.com/robertt-smg/NoNaa-claude/internal/detect"
	"github.com/robertt-smg/NoNaa-claude/internal/mask"
	"github.com/robertt-smg/NoNaa-claude/internal/userlist"
)

// listCheckEvery limits how often the proxy looks at the word list files.
const listCheckEvery = 2 * time.Second

// listReloader loads the user's word lists into the detector and the
// masker, and loads them again when a file changes. A file that can't be
// read keeps the lists that were active before.
type listReloader struct {
	dir  string
	det  *detect.Detector
	m    *mask.Masker
	logf func(format string, args ...any)
	now  func() time.Time
	read func(dir string) (userlist.Lists, error) // userlist.Load; tests replace it

	mu      sync.Mutex
	checked time.Time
	stamp   userlist.Stamp // state of the files that is loaded
	failed  userlist.Stamp // state of the files whose error is logged
}

func newListReloader(dir string, det *detect.Detector, m *mask.Masker, logf func(string, ...any)) *listReloader {
	return newListReloaderWith(dir, det, m, logf, userlist.Load)
}

func newListReloaderWith(dir string, det *detect.Detector, m *mask.Masker, logf func(string, ...any),
	read func(string) (userlist.Lists, error)) *listReloader {
	r := &listReloader{dir: dir, det: det, m: m, logf: logf, now: time.Now, read: read}
	r.checked = r.now()
	st := userlist.StampOf(dir)
	if err := r.load("loaded"); err != nil {
		// stamp stays empty, so check tries again.
		r.failed = st
		r.logf("word lists not loaded, so no list is used: %v", err)
		return r
	}
	r.stamp = st
	return r
}

// check reloads the lists if a file changed. It looks at most every
// listCheckEvery.
func (r *listReloader) check() {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.now()
	if now.Sub(r.checked) < listCheckEvery && !now.Before(r.checked) {
		return
	}
	r.checked = now
	st := userlist.StampOf(r.dir)
	if st == r.stamp {
		return
	}
	if err := r.load("reloaded"); err != nil {
		// The next check tries again, because an editor may still hold
		// the file. The error is logged once for each state of the files.
		if st != r.failed {
			r.failed = st
			r.logf("word lists not reloaded, the old lists stay: %v", err)
		}
		return
	}
	r.stamp = st
}

// load reads the lists and applies them. The log names counts and line
// numbers, never entries.
func (r *listReloader) load(verb string) error {
	l, err := r.read(r.dir)
	if err != nil {
		return err
	}
	r.m.SetNever(l.Never)
	r.det.SetLists(l.Mask, l.Never)
	r.logf("word lists %s: %d to mask, %d never to mask", verb, len(l.Mask), len(l.Never))
	for _, n := range l.Notes {
		r.logf("word lists: %s", n)
	}
	return nil
}
