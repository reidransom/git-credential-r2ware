package main

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/danieljoos/wincred"
	"golang.org/x/sys/windows"
)

// Only access our two unique .invalid targets, never enumerate the vault.
func TestWindowsCredentialManager(t *testing.T) {
	id := strings.ToLower(rand.Text())
	first := "https://a-" + id + ".invalid"
	second := "https://b-" + id + ".invalid"
	store := newDefaultStore(nil)
	for _, origin := range []string{first, second} {
		t.Cleanup(func() {
			if err := store.Delete(origin); err != nil {
				t.Errorf("clean up synthetic credential: %v", err)
			}
		})
	}
	check := func(origin string, want *Record) {
		t.Helper()
		got, err := newDefaultStore(nil).Lookup(origin)
		if err != nil || (got == nil) != (want == nil) || (got != nil && *got != *want) {
			t.Fatalf("credential lookup mismatch (error: %v)", err)
		}
	}
	save := func(origin string, rec *Record) {
		t.Helper()
		if err := store.Save(origin, rec); err != nil {
			t.Fatalf("save synthetic credential: %v", err)
		}
	}

	check(first, nil)
	a := &Record{SessionID: "session-a", RefreshToken: "refresh-a", AccessToken: "access-a", ExpiresAt: 1800000000}
	b := &Record{SessionID: "session-b", RefreshToken: "refresh-b", AccessToken: "access-b", ExpiresAt: 1800000001}
	save(first, a)
	save(second, b)
	check(first, a)

	// Exercise the actual API boundary on the serialized bytes, including
	// an escaped character whose JSON representation is longer than 1 byte.
	fit := *a
	fit.AccessToken = "<&>"
	blob, err := json.Marshal(fit)
	if err != nil {
		t.Fatal(err)
	}
	fit.AccessToken += strings.Repeat("x", 2560-len(blob))
	save(first, &fit)
	check(first, &fit)
	oversize := fit
	oversize.AccessToken += "x"
	if err := store.Save(first, &oversize); err == nil || err.Error() != "credential is too large for Windows Credential Manager" {
		t.Fatal("expected a fixed oversize error")
	}
	check(first, &fit)

	cred := wincred.NewGenericCredential(windowsTarget(first))
	cred.CredentialBlob = []byte(`{"access_token":"synthetic"}`)
	if err := cred.Write(); err != nil {
		t.Fatalf("write malformed test credential: %v", err)
	}
	if got, err := store.Lookup(first); got != nil || err == nil || err.Error() != "invalid credential payload" {
		t.Fatal("malformed credential must be an error, not a miss")
	}
	for range 2 {
		if err := store.Delete(first); err != nil {
			t.Fatalf("delete synthetic credential: %v", err)
		}
	}
	check(first, nil)
	check(second, b)
}

func TestWindowsLookupDenied(t *testing.T) {
	store := windowsStore{read: func(string) (*wincred.GenericCredential, error) {
		return nil, windows.ERROR_ACCESS_DENIED
	}}
	if got, err := store.Lookup("https://denied.invalid"); got != nil || err == nil || err.Error() != "OS keyring operation failed" {
		t.Fatal("access denied must be a scrubbed error, not a miss")
	}
}

func TestWindowsBrowserHandoff(t *testing.T) {
	const rawURL = "https://browser.invalid/auth/git/approve#ABCD-EFGH"
	for _, result := range []error{nil, errors.New("private error detail")} {
		called := false
		browser := windowsBrowser{execute: func(hwnd windows.Handle, verb, file, args, cwd *uint16, show int32) error {
			called = true
			if windows.UTF16PtrToString(file) != rawURL || args != nil {
				t.Fatal("expected the entire approval URL as the file, without command-line arguments")
			}
			return result
		}}
		err := browser.Open(rawURL)
		if !called || (result == nil) != (err == nil) || (err != nil && err.Error() != "unable to open sign-in page in browser") {
			t.Fatal("unexpected browser handoff result")
		}
	}
}
