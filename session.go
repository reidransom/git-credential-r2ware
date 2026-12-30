package main

import (
	"crypto/sha256"
	"fmt"
	"os"
	"sync"
)

var (
	errSessionLock    = &CredentialError{Message: "unable to lock Git credential"}
	errSignedOut      = &CredentialError{Message: "not signed in"}
	errSessionChanged = &CredentialError{Message: "Git session changed; retry"}
	errSessionInvalid = &CredentialError{Message: "session is no longer valid; retry to sign in"}
	// Resolve the per-user namespace once. Tests use a temporary namespace.
	sessionLockDirectory = sync.OnceValues(userSessionLockDirectory)
)

// Never unlink a lock file: waiters may still hold its inode. A refresh
// may take the short keyring lock, never the reverse.
func lockOrigin(origin, prefix string) (func(), error) {
	dir, err := sessionLockDirectory()
	if err != nil {
		return nil, err
	}
	if err := os.Mkdir(dir, 0700); err != nil && !os.IsExist(err) {
		return nil, errSessionLock
	}
	name := fmt.Sprintf("%s%x.lock", prefix, sha256.Sum256([]byte(origin)))
	release, err := acquireSessionLock(dir, name)
	if err != nil {
		return nil, errSessionLock
	}
	return release, nil
}

func withKeyringLock(origin string, apply func() error) error {
	release, err := lockOrigin(origin, "")
	if err != nil {
		return err
	}
	defer release()
	return apply()
}

func (h *Helper) lookupSnapshot(origin string) (rec *Record, err error) {
	err = h.withRecord(origin, func(current *Record) error {
		rec = current
		return nil
	})
	return rec, err
}

func (h *Helper) withRecord(origin string, apply func(*Record) error) error {
	return withKeyringLock(origin, func() error {
		current, err := h.Store.Lookup(origin)
		if err != nil {
			return err
		}
		return apply(current)
	})
}

// expected == nil means insert only if absent. Compare the whole record so
// neither a token rotation nor an account change can be overwritten.
func (h *Helper) withSnapshot(origin string, expected *Record, apply func(current *Record) error) error {
	return h.withRecord(origin, func(current *Record) error {
		if current == nil && expected != nil {
			return errSignedOut
		}
		if current != nil && (expected == nil || *current != *expected) {
			return errSessionChanged
		}
		return apply(current)
	})
}

func (h *Helper) saveFreshRecord(origin string, expected, next *Record) error {
	if !isValidRecord(next) {
		return &CredentialError{Message: "invalid credential payload"}
	}
	return h.withSnapshot(origin, expected, func(*Record) error {
		if next.ExpiresAt <= h.now().Unix() {
			return &CredentialError{Message: "server returned an expired credential"}
		}
		return h.Store.Save(origin, next)
	})
}

func (h *Helper) invalidateSession(origin string, expected *Record) error {
	err := h.withSnapshot(origin, expected, func(*Record) error { return h.Store.Delete(origin) })
	if err != nil {
		return err
	}
	return errSessionInvalid
}
