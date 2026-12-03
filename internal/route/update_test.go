package route

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestUpdateRecoversStaleLock(t *testing.T) {
	path := filepath.Join(t.TempDir(), FileName)
	lock := path + ".lock"
	if err := os.Mkdir(lock, 0o700); err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-time.Minute)
	if err := os.Chtimes(lock, old, old); err != nil {
		t.Fatal(err)
	}
	if err := Update(path, ownPort, func(f *File) error {
		f.AutoReconnect = true
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(lock); !os.IsNotExist(err) {
		t.Errorf("lock remains after update: %v", err)
	}
	got, err := Load(path)
	if err != nil || !got.AutoReconnect {
		t.Errorf("stale lock recovery did not save the update: %+v, %v", got, err)
	}
}
func TestUpdateSerializesReadModifyWrite(t *testing.T) {
	path := filepath.Join(t.TempDir(), FileName)
	if err := Save(path, Default(), ownPort); err != nil {
		t.Fatal(err)
	}
	entered := make(chan struct{})
	release := make(chan struct{})
	secondEntered := make(chan struct{})
	firstDone := make(chan error, 1)
	secondDone := make(chan error, 1)
	go func() {
		firstDone <- Update(path, ownPort, func(f *File) error {
			close(entered)
			<-release
			f.AutoReconnect = false
			return nil
		})
	}()
	<-entered
	go func() {
		secondDone <- Update(path, ownPort, func(f *File) error {
			close(secondEntered)
			f.Active = Magpie
			return nil
		})
	}()
	select {
	case <-secondEntered:
		close(release)
		<-firstDone
		<-secondDone
		t.Fatal("the second update read the file while the first update was pending")
	case <-time.After(100 * time.Millisecond):
	}
	close(release)
	if err := <-firstDone; err != nil {
		t.Fatal(err)
	}
	if err := <-secondDone; err != nil {
		t.Fatal(err)
	}
	got, err := Load(path)
	if err != nil || got.Active != Magpie || got.AutoReconnect {
		t.Errorf("an update was lost: %+v, %v", got, err)
	}
}
