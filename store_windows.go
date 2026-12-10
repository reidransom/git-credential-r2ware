package main

import (
	"encoding/json"
	"errors"

	"github.com/danieljoos/wincred"
)

// CRED_MAX_CREDENTIAL_BLOB_SIZE (wincred.h) is in bytes, not characters.
const maxWindowsCredentialBlob = 5 * 512

var errWindowsKeyring = &CredentialError{Message: "OS keyring operation failed"}

type windowsStore struct {
	read func(string) (*wincred.GenericCredential, error)
}

func newDefaultStore(func(string) string) Store {
	return windowsStore{read: wincred.GetGenericCredential}
}

func windowsTarget(origin string) string { return keychainService + ":" + origin }

func (s windowsStore) Lookup(origin string) (*Record, error) {
	cred, err := s.read(windowsTarget(origin))
	if errors.Is(err, wincred.ErrElementNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, errWindowsKeyring
	}
	return parseRecordJSON(cred.CredentialBlob)
}

func (windowsStore) Save(origin string, rec *Record) error {
	if !isValidRecord(rec) {
		return &CredentialError{Message: "invalid credential payload"}
	}
	blob, err := json.Marshal(rec)
	if err != nil {
		return &CredentialError{Message: "invalid credential payload"}
	}
	if len(blob) > maxWindowsCredentialBlob {
		return &CredentialError{Message: "credential is too large for Windows Credential Manager"}
	}
	// NewGenericCredential uses PersistLocalMachine: current user, across
	// logons on this machine, without roaming to other computers.
	cred := wincred.NewGenericCredential(windowsTarget(origin))
	cred.CredentialBlob = blob
	if err := cred.Write(); err != nil {
		return errWindowsKeyring
	}
	return nil
}

func (windowsStore) Delete(origin string) error {
	err := wincred.NewGenericCredential(windowsTarget(origin)).Delete()
	if err != nil && !errors.Is(err, wincred.ErrElementNotFound) {
		return errWindowsKeyring
	}
	return nil
}
