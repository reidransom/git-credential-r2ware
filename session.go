package main

import (
	"context"
	"crypto/sha256"
	"fmt"
	"os"
	"sync"
)

var (
	errSessionLock    = &CredentialError{Message: "unable to lock Git credential"}
	errSessionChanged = &CredentialError{Message: "Git session changed; retry"}
	errSessionInvalid = &CredentialError{Message: "session is no longer valid; retry to sign in"}
	// Resolve the per-user namespace once. Tests use a temporary namespace.
	sessionLockDirectory = sync.OnceValues(userSessionLockDirectory)
)

// A stable, empty lock file per canonical origin. Never unlink a lock file:
// waiters may still hold its inode when the next helper opens the path.
func withOriginLock(origin string, apply func() error) error {
	dir, err := sessionLockDirectory()
	if err != nil {
		return err
	}
	if err := os.Mkdir(dir, 0700); err != nil && !os.IsExist(err) {
		return errSessionLock
	}
	name := fmt.Sprintf("%x.lock", sha256.Sum256([]byte(origin)))
	release, err := acquireSessionLock(dir, name)
	if err != nil {
		return errSessionLock
	}
	defer release()
	return apply()
}

func (h *Helper) lookupSnapshot(origin string) (rec *Record, err error) {
	err = withOriginLock(origin, func() error {
		var lookupErr error
		rec, lookupErr = h.Store.Lookup(origin)
		return lookupErr
	})
	return rec, err
}

// expected == nil means insert only if absent. Optional identity fields are
// cache data, not part of a credential's identity. A nil apply only checks.
func (h *Helper) withSnapshot(origin string, expected *Record, apply func(current *Record) error) error {
	return withOriginLock(origin, func() error {
		current, err := h.Store.Lookup(origin)
		if err != nil {
			return err
		}
		if current == nil && expected != nil {
			return &CredentialError{Message: "not signed in"}
		}
		if current != nil && (expected == nil || current.SessionID != expected.SessionID ||
			current.RefreshToken != expected.RefreshToken || current.AccessToken != expected.AccessToken ||
			current.ExpiresAt != expected.ExpiresAt) {
			return errSessionChanged
		}
		if apply == nil {
			return nil
		}
		return apply(current)
	})
}

func (h *Helper) saveFreshRecord(origin string, expected, next *Record) error {
	return h.withSnapshot(origin, expected, func(*Record) error {
		if next.ExpiresAt <= h.now().Unix() {
			return &CredentialError{Message: "server returned an expired credential"}
		}
		return h.Store.Save(origin, next)
	})
}

func (h *Helper) refreshRecord(origin string, existing *Record) (*Record, error) {
	next, err := h.fetchRefreshedRecord(context.Background(), origin, existing)
	if err != nil {
		return nil, err
	}
	if err := h.saveFreshRecord(origin, existing, next); err != nil {
		return nil, err
	}
	return next, nil
}

func (h *Helper) invalidateSession(origin string, expected *Record) error {
	err := h.withSnapshot(origin, expected, func(*Record) error { return h.Store.Delete(origin) })
	if err != nil {
		return err
	}
	return errSessionInvalid
}
