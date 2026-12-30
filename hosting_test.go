package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestHostingTokenRefreshAndReuse(t *testing.T) {
	store := newMemoryStore()
	rec := whoamiTestRecord()
	rec.Name, rec.Email = "Sam", "sam@example.com"
	store.records[whoamiOrigin] = &rec
	var out, diag bytes.Buffer
	var refreshes, checks int
	h := Helper{Store: store, Now: func() time.Time { return time.Unix(200, 0) }, Stdout: &out, Stderr: &diag, Getenv: envMap(nil)}
	h.HTTPClient = &http.Client{Transport: whoamiTransport(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method + " " + r.URL.String() {
		case "POST " + whoamiOrigin + "/auth/git/refresh":
			refreshes++
			var body map[string]string
			if r.Header.Get("Authorization") != "" || json.NewDecoder(r.Body).Decode(&body) != nil || len(body) != 1 || body["refresh_token"] != rec.RefreshToken {
				t.Fatal("incorrect refresh request")
			}
			fmt.Fprintf(w, `{"access_token":"gitat_FRESH","hosting_token":%q,"expires_at":500,"name":"Sam","email":"sam@example.com"}`, freshHostingToken)
		case "GET " + whoamiOrigin + "/auth/git/whoami":
			checks++
			if r.Header.Get("Authorization") != "Bearer gitat_FRESH" || store.records[whoamiOrigin].HostingToken != freshHostingToken {
				t.Fatal("identity not checked with stored Git credential")
			}
			fmt.Fprint(w, `{"name":"Sam","email":"sam@example.com"}`)
		default:
			t.Fatal("unexpected network request")
		}
	})}
	for range 2 {
		out.Reset()
		var got map[string]any
		if h.run([]string{"hosting-token", whoamiOrigin}) != 0 || diag.Len() != 0 || json.Unmarshal(out.Bytes(), &got) != nil ||
			len(got) != 5 || got["origin"] != whoamiOrigin || got["name"] != rec.Name || got["email"] != rec.Email ||
			got["token"] != freshHostingToken || got["expires_at"] != float64(500) {
			t.Fatal("expected only the verified private hosting credential")
		}
	}
	out.Reset()
	h.Stdin = strings.NewReader("protocol=https\nhost=r2ware.dev\n\n")
	if h.run([]string{"get"}) != 0 || out.String() != "username=r2ware\npassword=gitat_FRESH\npassword_expiry_utc=500\n" || diag.Len() != 0 {
		t.Fatal("Git did not receive only the rotated Git credential")
	}
	if refreshes != 1 || checks != 2 || store.saveCalls != 1 {
		t.Fatal("unexpected rotation or verification count")
	}
}

func TestHostingRefreshFailureReleasesLockForGit(t *testing.T) {
	store := newMemoryStore()
	rec := whoamiTestRecord()
	store.records[whoamiOrigin] = &rec
	var out, diag bytes.Buffer
	h := Helper{Store: store, Now: func() time.Time { return time.Unix(200, 0) }, Stdout: &out, Stderr: &diag, Getenv: envMap(nil)}
	attempts := 0
	h.HTTPClient = &http.Client{Transport: whoamiTransport(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/auth/git/refresh" {
			t.Fatal("unexpected request after refresh failure")
		}
		attempts++
		if attempts == 1 {
			http.Error(w, "PRIVATE_BODY", http.StatusServiceUnavailable)
			return
		}
		fmt.Fprintf(w, `{"access_token":"gitat_FRESH","hosting_token":%q,"expires_at":500}`, freshHostingToken)
	})}
	if h.run([]string{"hosting-token", whoamiOrigin}) != 1 || out.Len() != 0 || diag.String() != "r2ware: Git credential refresh failed\n" ||
		attempts != 1 || store.saveCalls != 0 || store.deleteCalls != 0 {
		t.Fatal("failed exchange leaked credentials or changed the session")
	}
	// Retry in the same process: a leaked lock can't be hidden by process exit.
	diag.Reset()
	h.Stdin = strings.NewReader("protocol=https\nhost=r2ware.dev\n\n")
	if h.run([]string{"get"}) != 0 || diag.Len() != 0 || attempts != 2 ||
		out.String() != "username=r2ware\npassword=gitat_FRESH\npassword_expiry_utc=500\n" {
		t.Fatal("Git could not refresh after a failed hosting exchange")
	}
}

func TestHostingTokenRequiresExactSignedInOrigin(t *testing.T) {
	store := newMemoryStore()
	rec := whoamiTestRecord()
	store.records[whoamiOrigin] = &rec
	var out, diag bytes.Buffer
	h := Helper{Store: store, Stdout: &out, Stderr: &diag, Getenv: envMap(map[string]string{"R2WARE_GIT_ORIGIN": whoamiOrigin}),
		HTTPClient: &http.Client{Transport: whoamiTransport(func(http.ResponseWriter, *http.Request) { t.Fatal("unexpected HTTP request") })}}
	reject := func(args ...string) {
		t.Helper()
		diag.Reset()
		if h.run(append([]string{"hosting-token"}, args...)) != 1 || out.Len() != 0 || diag.Len() == 0 || strings.Contains(diag.String(), "PRIVATE") || strings.Contains(diag.String(), testHostingToken) {
			t.Fatal("credential read did not fail safely")
		}
	}
	reject()
	reject("--json", whoamiOrigin)
	reject("https://PRIVATE@r2ware.dev")
	reject(whoamiOrigin + "/path")
	reject(whoamiOrigin + ":8443")
	if diag.String() != "r2ware: not signed in\n" {
		t.Fatal("wrong origin was not signed out")
	}
	rec.HostingToken = ""
	reject(whoamiOrigin)
	if diag.String() != "r2ware: not signed in\n" {
		t.Fatal("legacy session was not signed out")
	}
	store.lookupErr = errors.New("PRIVATE keyring error")
	reject(whoamiOrigin)
	if store.saveCalls != 0 || store.deleteCalls != 0 {
		t.Fatal("failed lookup changed credential storage")
	}
}

func TestHostingTokenFailsClosed(t *testing.T) {
	for _, scenario := range []string{"revoked", "save failed", "missing token", "invalid token", "swapped credentials", "account changed", "session changed", "expired during verification", "replaced during verification"} {
		t.Run(scenario, func(t *testing.T) {
			store := newMemoryStore()
			rec := whoamiTestRecord()
			rec.Email, rec.Name = "sam@example.com", "Sam"
			store.records[whoamiOrigin] = &rec
			now := int64(200)
			if strings.HasSuffix(scenario, "during verification") {
				now--
			}
			var out, diag bytes.Buffer
			h := Helper{Store: store, Now: func() time.Time { return time.Unix(now, 0) }, Stdout: &out, Stderr: &diag, Getenv: envMap(nil)}
			h.HTTPClient = &http.Client{Transport: whoamiTransport(func(w http.ResponseWriter, r *http.Request) {
				if now < rec.ExpiresAt && r.URL.Path == "/auth/git/whoami" {
					if scenario == "expired during verification" {
						now++
					} else {
						replacement := rec
						replacement.HostingToken = freshHostingToken
						store.records[whoamiOrigin] = &replacement
					}
					fmt.Fprint(w, `{"name":"Sam","email":"sam@example.com"}`)
					return
				}
				if r.URL.Path != "/auth/git/refresh" {
					t.Fatal("used unverified refresh")
				}
				next := rec
				next.AccessToken, next.HostingToken, next.ExpiresAt = "gitat_FRESH", freshHostingToken, 500
				switch scenario {
				case "revoked":
					http.Error(w, "PRIVATE", http.StatusUnauthorized)
					return
				case "save failed":
					store.saveErr = errors.New("PRIVATE")
				case "missing token":
					next.HostingToken = ""
				case "invalid token":
					next.HostingToken = testHostingToken[:47] + "+"
				case "swapped credentials":
					next.AccessToken = testHostingToken
				case "account changed":
					next.Email = "changed@example.com"
				case "session changed":
					next.SessionID = "changed"
				}
				json.NewEncoder(w).Encode(next)
			})}
			if h.run([]string{"hosting-token", whoamiOrigin}) != 1 || out.Len() != 0 || diag.Len() == 0 || strings.Contains(diag.String(), "PRIVATE") || strings.Contains(diag.String(), "host_") {
				t.Fatal("credential read did not fail safely")
			}
			got := store.records[whoamiOrigin]
			if scenario == "revoked" {
				if got != nil || diag.String() != "r2ware: not signed in\n" {
					t.Fatal("revoked session retained")
				}
			} else {
				if scenario == "replaced during verification" {
					rec.HostingToken = freshHostingToken
				}
				if got == nil || *got != rec {
					t.Fatal("failed credential read changed the keyring")
				}
			}
		})
	}
}
