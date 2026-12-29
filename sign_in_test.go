package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestSignInNeverWritesGitCredentials(t *testing.T) {
	store := newMemoryStore()
	rec := Record{SessionID: "synthetic-session", RefreshToken: "refresh-secret", AccessToken: "access-secret", HostingToken: testHostingToken, ExpiresAt: time.Now().Unix() + 300}
	var calls atomic.Int32
	service := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		switch r.URL.Path {
		case "/auth/git/device":
			_, _ = w.Write([]byte(`{"device_code":"private-device-code","user_code":"ABCD-EFGH"}`))
		case "/auth/git/token":
			_ = json.NewEncoder(w).Encode(rec)
		default:
			t.Error("unexpected path")
			http.NotFound(w, r)
		}
	}))
	defer service.Close()
	var out, diag bytes.Buffer
	h := Helper{Store: store, HTTPClient: service.Client(), Getenv: envMap(map[string]string{"R2WARE_GIT_NO_BROWSER": "1"}), Stdout: &out, Stderr: &diag}
	for i := 0; i < 2; i++ {
		if h.run([]string{"sign-in", "--json", service.URL}) != 0 || out.String() != "{\"signed_in\":true}\n" {
			t.Fatal("missing or unexpected sign-in acknowledgement")
		}
		for _, secret := range []string{rec.SessionID, rec.RefreshToken, rec.AccessToken, rec.HostingToken, "private-device-code"} {
			if strings.Contains(diag.String(), secret) {
				t.Fatal("credential in diagnostics")
			}
		}
		out.Reset()
	}
	if calls.Load() != 2 {
		t.Fatal("device flow repeated for a cached login")
	}
	got, err := store.Lookup(service.URL)
	if err != nil || got == nil || *got != rec {
		t.Fatal("session not saved")
	}
	for _, args := range [][]string{{"sign-in"}, {"sign-in", service.URL}, {"sign-in", "--json", service.URL, "extra"}, {"sign-in", "--json", "https://user:secret@example.org"}} {
		if h.run(args) == 0 || out.Len() != 0 {
			t.Fatal("accepted malformed sign-in")
		}
	}
}
