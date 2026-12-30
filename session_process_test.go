//go:build linux || darwin || windows

package main

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

// A store for test helper processes only. Rename makes reads see a complete
// JSON record; coordination of compare-and-mutate is entirely production code.
type processStore string

func (s processStore) path(origin string) string {
	return filepath.Join(string(s), fmt.Sprintf("%x.json", sha256.Sum256([]byte(origin))))
}

func (s processStore) Lookup(origin string) (*Record, error) {
	raw, err := os.ReadFile(s.path(origin))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return parseRecordJSON(raw)
}

func (s processStore) Save(origin string, rec *Record) error {
	f, err := os.CreateTemp(string(s), "record-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	encodeErr := json.NewEncoder(f).Encode(rec)
	closeErr := f.Close()
	if encodeErr != nil {
		return encodeErr
	}
	if closeErr != nil {
		return closeErr
	}
	return os.Rename(f.Name(), s.path(origin))
}

func (s processStore) Delete(origin string) error {
	err := os.Remove(s.path(origin))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

// Signal only the first snapshot so the parent can release a blocked refresh
// knowing both helpers saw the original record. Never send the record itself.
type notifyingStore struct {
	processStore
	notified bool
}

func (s *notifyingStore) Lookup(origin string) (*Record, error) {
	rec, err := s.processStore.Lookup(origin)
	if !s.notified && err == nil && rec != nil {
		s.notified = true
		fmt.Fprintln(os.Stderr, "snapshot")
	}
	return rec, err
}

func setTestLockDirectory(root string) {
	sessionLockDirectory = func() (string, error) { return filepath.Join(root, "locks"), nil }
}

// Every test, including existing tests with a memoryStore, uses private,
// disposable locks. A child opens the same namespace as its test's siblings.
func TestMain(m *testing.M) {
	if len(os.Args) >= 4 && os.Args[1] == "credential-test-helper" {
		root, args := os.Args[2], os.Args[3:]
		setTestLockDirectory(root)
		if args[0] == "hold-until-exit" {
			err := withKeyringLock(args[1], func() error {
				fmt.Fprintln(os.Stdout, "locked")
				if _, err := io.Copy(io.Discard, os.Stdin); err != nil {
					return err
				}
				os.Exit(0) // No defers run: the OS, not release(), must drop the lock.
				return nil
			})
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		h := &Helper{Store: processStore(root), Getenv: envMap(map[string]string{"R2WARE_GIT_NO_BROWSER": "1"})}
		if args[0] == "notify-lookup" {
			h.Store = &notifyingStore{processStore: processStore(root)}
			args = args[1:]
		}
		os.Exit(h.run(args))
	}
	root, err := os.MkdirTemp("", "git-credential-r2ware-test-")
	if err != nil {
		panic(err)
	}
	setTestLockDirectory(root)
	code := m.Run()
	os.RemoveAll(root)
	os.Exit(code)
}

func helperProcessCommand(t *testing.T, root string, args ...string) *exec.Cmd {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	t.Cleanup(cancel)
	return exec.CommandContext(ctx, os.Args[0], append([]string{"credential-test-helper", root}, args...)...)
}
