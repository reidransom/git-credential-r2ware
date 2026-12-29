//go:build linux || darwin || windows

package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestConcurrentGetProcesses(t *testing.T) {
	for _, flow := range []string{"refresh", "device"} {
		t.Run(flow, func(t *testing.T) {
			arrived := make(chan struct{}, 2)
			release := make(chan struct{})
			var requests atomic.Int32
			expiry := time.Now().Add(time.Hour).Unix()
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if flow == "device" && r.URL.Path == "/auth/git/device" {
					fmt.Fprint(w, `{"device_code":"challenge","user_code":"APPROVE"}`)
					return
				}
				if (flow == "device" && r.URL.Path != "/auth/git/token") || (flow == "refresh" && r.URL.Path != "/auth/git/refresh") {
					http.NotFound(w, r)
					return
				}
				n := requests.Add(1)
				arrived <- struct{}{}
				select {
				case <-release:
				case <-r.Context().Done():
					return
				}
				fmt.Fprintf(w, `{"session_id":"session","refresh_token":"refresh","access_token":"candidate%d","hosting_token":%q,"expires_at":%d}`, n, freshHostingToken, expiry)
			}))
			defer srv.Close()
			releaseResponses := sync.OnceFunc(func() { close(release) })
			defer releaseResponses() // Also unblock the server on an early failure.

			dir := t.TempDir()
			store := processStore(dir)
			if flow == "refresh" {
				err := store.Save(srv.URL, &Record{SessionID: "session", RefreshToken: "refresh", AccessToken: "old", HostingToken: testHostingToken, ExpiresAt: 1})
				if err != nil {
					t.Fatal(err)
				}
			}
			scheme, host := serverProtocolHost(t, srv.URL)
			var children [2]*exec.Cmd
			var stdout, stderr [2]bytes.Buffer
			for i := range children {
				c := helperProcessCommand(t, dir, "get")
				c.Stdin = strings.NewReader(fmt.Sprintf("protocol=%s\nhost=%s\n\n", scheme, host))
				c.Stdout, c.Stderr = &stdout[i], &stderr[i]
				if err := c.Start(); err != nil {
					t.Fatal(err)
				}
				children[i] = c
			}
			for range children {
				select {
				case <-arrived:
				case <-time.After(10 * time.Second):
					t.Fatal("helpers did not reach the network barrier with the same snapshot")
				}
			}
			// Both have already taken the same snapshot. Let their commits race.
			releaseResponses()
			winners := 0
			var winningOutput string
			for i, child := range children {
				if err := child.Wait(); err == nil {
					winners++
					winningOutput = stdout[i].String()
				} else if child.ProcessState.ExitCode() != 1 || stdout[i].Len() != 0 || !strings.HasSuffix(stderr[i].String(), "r2ware: Git session changed; retry\n") {
					t.Fatalf("losing get: %v, stdout %q, stderr %q", err, &stdout[i], &stderr[i])
				}
			}
			rec, err := store.Lookup(srv.URL)
			if err != nil || rec == nil || winners != 1 || (rec.AccessToken != "candidate1" && rec.AccessToken != "candidate2") {
				t.Fatalf("%d winners, final record %+v, error %v", winners, rec, err)
			}
			want := fmt.Sprintf("username=r2ware\npassword=%s\npassword_expiry_utc=%d\n", rec.AccessToken, expiry)
			if winningOutput != want {
				t.Fatalf("winning output %q does not match stored credential", winningOutput)
			}
		})
	}
}

func TestWhoamiConcurrentSessionChange(t *testing.T) {
	const identity = "GET /auth/git/whoami"
	const refresh = "POST /auth/git/refresh"
	for _, tc := range []struct {
		name     string
		requests []string // Pause the final response until sign-out or replacement finishes.
		status   int
		replace  bool
	}{
		{"metadata after sign-out", []string{identity}, http.StatusOK, false},
		{"terminal GET 401 after replacement", []string{refresh, identity}, http.StatusUnauthorized, true},
		{"refresh 401 after replacement", []string{identity, refresh}, http.StatusUnauthorized, true},
		{"successful refresh after replacement", []string{identity, refresh}, http.StatusOK, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			initial := Record{SessionID: "session", RefreshToken: "refresh", AccessToken: "old", HostingToken: testHostingToken, ExpiresAt: time.Now().Add(time.Hour).Unix()}
			// Only the access token distinguishes the replacement from the in-flight snapshot.
			replacement := initial
			replacement.AccessToken = "replacement"
			if tc.requests[0] == refresh {
				initial.ExpiresAt = 1 // Force refresh before the terminal GET.
			}
			arrived, release := make(chan struct{}), make(chan struct{})
			resume := sync.OnceFunc(func() { close(release) })
			var calls atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				request := r.Method + " " + r.URL.Path
				switch request {
				case "POST /auth/git/device":
					fmt.Fprint(w, `{"device_code":"challenge","user_code":"APPROVE"}`)
					return
				case "POST /auth/git/token":
					json.NewEncoder(w).Encode(replacement)
					return
				}
				i := int(calls.Add(1)) - 1
				if i >= len(tc.requests) || request != tc.requests[i] {
					t.Errorf("unexpected request %d: %s", i+1, request)
					http.NotFound(w, r)
					return
				}
				status := http.StatusOK
				if i == len(tc.requests)-1 {
					close(arrived)
					select {
					case <-release:
					case <-r.Context().Done():
						return
					}
					status = tc.status
				} else if request == identity {
					status = http.StatusUnauthorized // Trigger a refresh.
				}
				w.WriteHeader(status)
				if status == http.StatusOK {
					if request == refresh {
						fmt.Fprintf(w, `{"access_token":"refreshed","hosting_token":%q,"expires_at":%d}`, freshHostingToken, replacement.ExpiresAt)
					} else {
						fmt.Fprint(w, `{"name":"New","email":"new@example.com"}`)
					}
				}
			}))
			defer srv.Close()
			dir := t.TempDir()
			store := processStore(dir)
			if err := store.Save(srv.URL, &initial); err != nil {
				t.Fatal(err)
			}
			var stdout, stderr bytes.Buffer
			whoami := helperProcessCommand(t, dir, "whoami", "--json", srv.URL)
			whoami.Stdout, whoami.Stderr = &stdout, &stderr
			done := make(chan struct{})
			var whoamiErr error
			go func() {
				whoamiErr = whoami.Run()
				close(done)
			}()
			defer func() { resume(); <-done }()
			select {
			case <-arrived:
			case <-done:
				t.Fatalf("whoami exited before HTTP barrier: %v, stderr %q", whoamiErr, &stderr)
			}
			if out, err := helperProcessCommand(t, dir, "sign-out", srv.URL).CombinedOutput(); err != nil {
				t.Fatalf("concurrent sign-out: %v, output %q", err, out)
			}
			wantDiag := "r2ware: not signed in\n"
			if tc.replace {
				// Sign in again through the real get path while whoami is still blocked.
				scheme, host := serverProtocolHost(t, srv.URL)
				get := helperProcessCommand(t, dir, "get")
				get.Stdin = strings.NewReader(fmt.Sprintf("protocol=%s\nhost=%s\n\n", scheme, host))
				if out, err := get.CombinedOutput(); err != nil {
					t.Fatalf("replacement get: %v, output %q", err, out)
				}
				wantDiag = "r2ware: Git session changed; retry\n"
			}
			resume()
			<-done
			var exit *exec.ExitError
			if !errors.As(whoamiErr, &exit) || exit.ExitCode() != 1 || stdout.Len() != 0 || stderr.String() != wantDiag {
				t.Fatalf("stale whoami: %v, stdout %q, stderr %q; want %q", whoamiErr, &stdout, &stderr, wantDiag)
			}
			rec, err := store.Lookup(srv.URL)
			if err != nil || (tc.replace && (rec == nil || *rec != replacement)) || (!tc.replace && rec != nil) {
				t.Fatalf("stale whoami changed final record: %+v, %v", rec, err)
			}
		})
	}
}

func TestProcessLockLifetime(t *testing.T) {
	const held = "https://one.example"
	const other = "https://two.example"
	dir := t.TempDir()
	store := processStore(dir)
	for _, origin := range []string{held, other} {
		if err := store.Save(origin, &Record{SessionID: "session", RefreshToken: "refresh", AccessToken: "token", ExpiresAt: 1}); err != nil {
			t.Fatal(err)
		}
	}
	holder := helperProcessCommand(t, dir, "hold-until-exit", held)
	stdin, err := holder.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	defer stdin.Close()
	stdout, err := holder.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := holder.Start(); err != nil {
		t.Fatal(err)
	}
	if line, err := bufio.NewReader(stdout).ReadString('\n'); line != "locked\n" || err != nil {
		t.Fatalf("lock barrier: %q, %v", line, err)
	}
	waiter := helperProcessCommand(t, dir, "sign-out", held)
	if err := waiter.Start(); err != nil {
		t.Fatal(err)
	}
	if out, err := helperProcessCommand(t, dir, "sign-out", other).CombinedOutput(); err != nil {
		t.Fatalf("unrelated sign-out: %v, %q", err, out)
	}
	if rec, err := store.Lookup(held); err != nil || rec == nil {
		t.Fatalf("waiting sign-out deleted the locked record: %+v, %v", rec, err)
	}
	if rec, err := store.Lookup(other); err != nil || rec != nil {
		t.Fatalf("unrelated sign-out failed to delete record: %+v, %v", rec, err)
	}
	stdin.Close() // The holder exits without running its unlock callback.
	if err := holder.Wait(); err != nil {
		t.Fatal(err)
	}
	if err := waiter.Wait(); err != nil {
		t.Fatalf("sign-out following lock owner's exit: %v", err)
	}
	if rec, err := store.Lookup(held); err != nil || rec != nil {
		t.Fatalf("sign-out after holder exit left record: %+v, %v", rec, err)
	}
}

func TestSnapshotProtectsCredentialFields(t *testing.T) {
	const origin = "https://git.example"
	expected := Record{SessionID: "session", RefreshToken: "refresh", AccessToken: "access", HostingToken: testHostingToken, ExpiresAt: 1}
	for _, tc := range []struct {
		name   string
		change func(*Record)
	}{
		{"session", func(r *Record) { r.SessionID = "other-session" }},
		{"refresh", func(r *Record) { r.RefreshToken = "other-refresh" }},
		{"access", func(r *Record) { r.AccessToken = "other-access" }},
		{"hosting", func(r *Record) { r.HostingToken = freshHostingToken }},
		{"account", func(r *Record) { r.Email = "other@example.com" }},
		{"expiry", func(r *Record) { r.ExpiresAt++ }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			replacement := expected
			tc.change(&replacement)
			store := newMemoryStore()
			store.records[origin] = &replacement
			err := (&Helper{Store: store}).invalidateSession(origin, &expected)
			if err == nil || err.Error() != "Git session changed; retry" || store.records[origin] != &replacement {
				t.Fatalf("invalidating stale snapshot: %v, remaining record %+v", err, store.records[origin])
			}
		})
	}
	store := newMemoryStore()
	h := &Helper{Store: store}
	if err := h.invalidateSession(origin, &expected); err == nil || err.Error() != "not signed in" || store.deleteCalls != 0 {
		t.Fatalf("invalidating missing snapshot: %v, %d deletions", err, store.deleteCalls)
	}
	backendErr := errors.New("backend failure")
	store.lookupErr = backendErr
	for _, snapshot := range []*Record{nil, &expected} {
		err := h.withSnapshot(origin, snapshot, func(*Record) error { return store.Save(origin, &expected) })
		if !errors.Is(err, backendErr) || store.saveCalls != 0 {
			t.Fatalf("failed guarded lookup: %v, %d writes", err, store.saveCalls)
		}
	}
}

func TestLockFailurePreventsSignOut(t *testing.T) {
	const origin = "https://git.example"
	dir := t.TempDir()
	store := processStore(dir)
	if err := os.WriteFile(store.path(origin), []byte("undecodable"), 0600); err != nil {
		t.Fatal(err)
	}
	badPath := filepath.Join(dir, "locks")
	if err := os.WriteFile(badPath, nil, 0600); err != nil {
		t.Fatal(err)
	}
	cmd := helperProcessCommand(t, dir, "sign-out", origin)
	if out, err := cmd.CombinedOutput(); err == nil || cmd.ProcessState.ExitCode() != 1 || string(out) != "r2ware: unable to lock Git credential\n" {
		t.Fatalf("sign-out with unusable lock: %v, %q", err, out)
	}
	if raw, err := os.ReadFile(store.path(origin)); err != nil || string(raw) != "undecodable" {
		t.Fatalf("sign-out modified the record without a lock: %q, %v", raw, err)
	}
	if err := os.Remove(badPath); err != nil {
		t.Fatal(err)
	}
	if out, err := helperProcessCommand(t, dir, "sign-out", origin).CombinedOutput(); err != nil {
		t.Fatalf("sign-out of malformed credential: %v, %q", err, out)
	}
	if _, err := os.Stat(store.path(origin)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected malformed credential to be removed, stat error %v", err)
	}
}

// Hold the poll response until another helper has signed out. The late
// approval must not escape, even if Dash approved the original session.
func TestPublishSignOutDuringPoll(t *testing.T) {
	arrived, release := make(chan struct{}), make(chan struct{})
	resume := sync.OnceFunc(func() { close(release) })
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/auth/git/publish":
			w.WriteHeader(http.StatusAccepted)
			fmt.Fprint(w, strings.ReplaceAll(publishChallenge, "ORIGIN", "http://"+r.Host))
		case "/auth/git/publish/poll":
			close(arrived)
			select {
			case <-release:
				fmt.Fprint(w, onceGrant)
			case <-r.Context().Done():
			}
		default:
			t.Errorf("unexpected request %s", r.URL.Path)
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	defer resume()
	dir := t.TempDir()
	store := processStore(dir)
	if err := store.Save(srv.URL, &Record{SessionID: "session", RefreshToken: "refresh", AccessToken: "access", ExpiresAt: time.Now().Add(time.Hour).Unix(), HostingToken: testHostingToken}); err != nil {
		t.Fatal(err)
	}
	var out, stderr bytes.Buffer
	cmd := helperProcessCommand(t, dir, "approve-publish", "--json", srv.URL)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = strings.NewReader(publishPlan), &out, &stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-arrived:
	case <-time.After(10 * time.Second):
		t.Fatal("helper did not reach poll")
	}
	if err := helperProcessCommand(t, dir, "sign-out", srv.URL).Run(); err != nil {
		t.Fatal(err)
	}
	resume()
	if err := cmd.Wait(); err == nil || out.Len() != 0 || !strings.Contains(stderr.String(), "not signed in") {
		t.Fatalf("expected sign-out before approval, got %v, %q, %q", err, &out, &stderr)
	}
}
