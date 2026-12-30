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
	arrived := make(chan struct{}, 2)
	release := make(chan struct{})
	var requests atomic.Int32
	expiry := time.Now().Add(time.Hour).Unix()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/auth/git/device":
			fmt.Fprint(w, `{"device_code":"challenge","user_code":"APPROVE"}`)
		case "/auth/git/token":
			n := requests.Add(1)
			arrived <- struct{}{}
			select {
			case <-release:
			case <-r.Context().Done():
				return
			}
			fmt.Fprintf(w, `{"session_id":"session","refresh_token":"refresh","access_token":"candidate%d","hosting_token":%q,"expires_at":%d}`, n, freshHostingToken, expiry)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	releaseResponses := sync.OnceFunc(func() { close(release) })
	defer releaseResponses()

	dir := t.TempDir()
	store := processStore(dir)
	var children [2]*exec.Cmd
	var stdout, stderr [2]bytes.Buffer
	for i := range children {
		c := getProcess(t, dir, srv.URL)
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
			t.Fatal("device approvals did not proceed independently")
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
			t.Fatalf("unexpected result from losing get: %v", err)
		}
	}
	rec, err := store.Lookup(srv.URL)
	if err != nil || rec == nil || winners != 1 || (rec.AccessToken != "candidate1" && rec.AccessToken != "candidate2") {
		t.Fatalf("%d winners, invalid final record or error %v", winners, err)
	}
	want := fmt.Sprintf("username=r2ware\npassword=%s\npassword_expiry_utc=%d\n", rec.AccessToken, expiry)
	if winningOutput != want {
		t.Fatal("winning output does not match stored credential")
	}
}

func getProcess(t *testing.T, dir, origin string) *exec.Cmd {
	t.Helper()
	scheme, host := serverProtocolHost(t, origin)
	cmd := helperProcessCommand(t, dir, "get")
	cmd.Stdin = strings.NewReader(fmt.Sprintf("protocol=%s\nhost=%s\n\n", scheme, host))
	return cmd
}

func TestConcurrentRefreshProcesses(t *testing.T) {
	for _, trigger := range []string{"expired", "rejected"} {
		t.Run(trigger, func(t *testing.T) {
			initial := whoamiTestRecord()
			expiry := time.Now().Add(time.Hour).Unix()
			if trigger == "rejected" {
				initial.ExpiresAt = expiry
			}
			// A refresh invalidates both credentials from *every* earlier generation.
			pair := func(generation int32) Record {
				rec := initial
				rec.AccessToken = fmt.Sprintf("gitat_%d", generation)
				rec.HostingToken = fmt.Sprintf("host_%043d", generation)
				rec.ExpiresAt = expiry
				rec.Name, rec.Email = "Sam", "sam@example.com"
				return rec
			}
			arrived, release := make(chan struct{}), make(chan struct{})
			resume := sync.OnceFunc(func() { close(release) })
			var rotations, rejected atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				generation := rotations.Load()
				current := pair(generation)
				switch r.Method + " " + r.URL.Path {
				case "POST /auth/git/refresh":
					var body map[string]string
					if json.NewDecoder(r.Body).Decode(&body) != nil || len(body) != 1 || body["refresh_token"] != initial.RefreshToken {
						t.Error("invalid refresh request")
						w.WriteHeader(http.StatusUnauthorized)
						return
					}
					n := rotations.Add(1)
					if n == 1 && trigger == "expired" {
						close(arrived)
						<-release
					}
					json.NewEncoder(w).Encode(pair(n))
					return
				case "GET /auth/git/whoami":
					if r.Header.Get("Authorization") == "Bearer "+initial.AccessToken {
						if rejected.Add(1) == 1 && trigger == "rejected" {
							close(arrived)
							<-release
						}
					} else if generation > 0 && r.Header.Get("Authorization") == "Bearer "+current.AccessToken {
						fmt.Fprintf(w, `{"name":%q,"email":%q}`, current.Name, current.Email)
						return
					}
				case "GET /git/site.git/info/refs":
					user, password, ok := r.BasicAuth()
					if ok && generation > 0 && user == gitUsername && password == current.AccessToken {
						w.WriteHeader(http.StatusNoContent)
						return
					}
				case "GET /hosting":
					if generation > 0 && r.Header.Get("Authorization") == "Bearer "+current.HostingToken {
						w.WriteHeader(http.StatusNoContent)
						return
					}
				default:
					t.Error("unexpected credential request")
				}
				w.WriteHeader(http.StatusUnauthorized)
			}))
			defer srv.Close()
			defer resume()
			dir := t.TempDir()
			store := processStore(dir)
			if err := store.Save(srv.URL, &initial); err != nil {
				t.Fatal(err)
			}
			var git, identity, hosting, diag bytes.Buffer
			var first *exec.Cmd
			if trigger == "expired" {
				first = getProcess(t, dir, srv.URL)
				first.Stdout = &git
			} else {
				first = helperProcessCommand(t, dir, "whoami", "--json", srv.URL)
				first.Stdout = &identity
			}
			first.Stderr = &diag
			if err := first.Start(); err != nil {
				t.Fatal(err)
			}
			select {
			case <-arrived:
			case <-time.After(10 * time.Second):
				t.Fatal("first helper did not reach the network barrier")
			}

			second := helperProcessCommand(t, dir, "notify-lookup", "hosting-token", srv.URL)
			second.Stdout = &hosting
			stderr, err := second.StderrPipe()
			if err != nil {
				t.Fatal(err)
			}
			if err := second.Start(); err != nil {
				t.Fatal(err)
			}
			lines := bufio.NewScanner(stderr)
			if !lines.Scan() || lines.Text() != "snapshot" {
				t.Fatal("hosting helper did not read the original pair")
			}
			if trigger == "expired" {
				resume() // Both looked up the expired record before the first response.
			}
			if lines.Scan() || lines.Err() != nil {
				t.Error("unexpected hosting diagnostic")
			}
			if err := second.Wait(); err != nil {
				t.Fatalf("hosting helper failed: %v", err)
			}
			// Deliver the first cached token's 401 only after the second helper
			// has already refreshed and verified the replacement.
			resume()
			if err := first.Wait(); err != nil || diag.Len() != 0 {
				t.Fatalf("first helper failed or emitted diagnostics: %v", err)
			}
			want := pair(1)
			if trigger == "rejected" {
				live, err := json.Marshal(WhoamiResult{Origin: srv.URL, Name: want.Name, Email: want.Email})
				if err != nil || rejected.Load() != 2 || identity.String() != string(live)+"\n" {
					t.Fatal("overlapping rejections did not yield just the verified identity")
				}
				get := getProcess(t, dir, srv.URL)
				get.Stdout, get.Stderr = &git, &diag
				if err := get.Run(); err != nil || diag.Len() != 0 {
					t.Fatalf("Git lookup after rejection: %v", err)
				}
			}
			saved, err := store.Lookup(srv.URL)
			if err != nil || saved == nil || *saved != want || rotations.Load() != 1 {
				t.Fatalf("wanted one stored rotation, got %d exchanges", rotations.Load())
			}
			authenticatePair(t, srv.URL, want, &git, &hosting)
			locks, err := os.ReadDir(filepath.Join(dir, "locks"))
			if err != nil {
				t.Fatal(err)
			}
			for _, lock := range locks {
				info, err := lock.Info()
				if err != nil || info.Size() != 0 || strings.Contains(lock.Name(), "PRIVATE") ||
					strings.Contains(lock.Name(), "gitat_") || strings.Contains(lock.Name(), "host_") {
					t.Fatal("lock contained credential data")
				}
			}
		})
	}
}

func authenticatePair(t *testing.T, origin string, want Record, git, hosting *bytes.Buffer) {
	t.Helper()
	var private map[string]any
	if json.Unmarshal(hosting.Bytes(), &private) != nil || len(private) != 5 || private["token"] != want.HostingToken ||
		private["origin"] != origin || private["name"] != want.Name || private["email"] != want.Email || private["expires_at"] != float64(want.ExpiresAt) {
		t.Fatal("expected only the private hosting credential and identity")
	}
	if git.String() != fmt.Sprintf("username=r2ware\npassword=%s\npassword_expiry_utc=%d\n", want.AccessToken, want.ExpiresAt) {
		t.Fatal("expected only the Git credential")
	}
	fields, err := parseCredentialFields(git)
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"/git/site.git/info/refs", "/hosting"} {
		req, err := http.NewRequest("GET", origin+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		if path == "/hosting" {
			req.Header.Set("Authorization", "Bearer "+private["token"].(string))
		} else {
			req.SetBasicAuth(fields.username, fields.password)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusNoContent {
			t.Fatalf("returned credential was not accepted at %s", path)
		}
	}
}

func TestWhoamiConcurrentSessionChange(t *testing.T) {
	const identity = "GET /auth/git/whoami"
	const refresh = "POST /auth/git/refresh"
	for _, tc := range []struct {
		name     string
		requests []string // Pause the final response until sign-out or replacement finishes.
		status   int
		replace  string
	}{
		{"metadata after sign-out", []string{identity}, http.StatusOK, ""},
		{"session replaced before refresh", []string{identity}, http.StatusUnauthorized, "session"},
		{"refresh token replaced before refresh", []string{identity}, http.StatusUnauthorized, "token"},
		{"account replaced before refresh", []string{identity}, http.StatusUnauthorized, "account"},
		{"terminal GET 401 after replacement", []string{refresh, identity}, http.StatusUnauthorized, "session"},
		{"refresh 401 after replacement", []string{identity, refresh}, http.StatusUnauthorized, "account"},
		{"successful refresh after replacement", []string{identity, refresh}, http.StatusOK, "session"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			initial := Record{SessionID: "session", RefreshToken: "refresh", AccessToken: "old", HostingToken: testHostingToken, ExpiresAt: time.Now().Add(time.Hour).Unix()}
			initial.Email = "new@example.com"
			replacement := initial
			replacement.AccessToken, replacement.HostingToken = "replacement", freshHostingToken
			switch tc.replace {
			case "session":
				replacement.SessionID = "replacement-session"
			case "token":
				replacement.RefreshToken = "replacement-refresh"
			case "account":
				replacement.Email = "other@example.com"
			}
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
			if tc.replace != "" {
				// Sign in again through the real get path while whoami is still blocked.
				if err := getProcess(t, dir, srv.URL).Run(); err != nil {
					t.Fatalf("replacement get: %v", err)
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
			if err != nil || (tc.replace != "" && (rec == nil || *rec != replacement)) || (tc.replace == "" && rec != nil) {
				t.Fatal("stale whoami changed final record")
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

func TestHostingSignOutDuringRefresh(t *testing.T) {
	arrived, release := make(chan struct{}), make(chan struct{})
	resume := sync.OnceFunc(func() { close(release) })
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" || r.URL.Path != "/auth/git/refresh" {
			t.Errorf("unexpected request %s", r.URL.Path)
			http.NotFound(w, r)
			return
		}
		close(arrived)
		select {
		case <-release:
			fmt.Fprintf(w, `{"access_token":"new-access","hosting_token":%q,"expires_at":%d}`, freshHostingToken, time.Now().Add(time.Hour).Unix())
		case <-r.Context().Done():
		}
	}))
	defer srv.Close()
	defer resume()
	dir := t.TempDir()
	store := processStore(dir)
	if err := store.Save(srv.URL, &Record{SessionID: "session", RefreshToken: "refresh", AccessToken: "access", ExpiresAt: 1, HostingToken: testHostingToken}); err != nil {
		t.Fatal(err)
	}
	var out, stderr bytes.Buffer
	cmd := helperProcessCommand(t, dir, "hosting-token", srv.URL)
	cmd.Stdout, cmd.Stderr = &out, &stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-arrived:
	case <-time.After(10 * time.Second):
		t.Fatal("helper did not reach refresh")
	}
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" || r.URL.Path != "/auth/git/refresh" {
			t.Error("unexpected request to other origin")
			http.NotFound(w, r)
			return
		}
		fmt.Fprintf(w, `{"access_token":"other-access","hosting_token":%q,"expires_at":%d}`, freshHostingToken, time.Now().Add(time.Hour).Unix())
	}))
	defer other.Close()
	expired := whoamiTestRecord()
	if err := store.Save(other.URL, &expired); err != nil {
		t.Fatal(err)
	}
	if err := getProcess(t, dir, other.URL).Run(); err != nil {
		t.Fatalf("unrelated Git refresh: %v", err)
	}
	if got, err := store.Lookup(other.URL); err != nil || got == nil || got.AccessToken != "other-access" {
		t.Fatal("unrelated origin did not rotate while hosting refresh was blocked")
	}
	if err := helperProcessCommand(t, dir, "sign-out", srv.URL).Run(); err != nil {
		t.Fatal(err)
	}
	resume()
	if err := cmd.Wait(); err == nil || out.Len() != 0 || stderr.String() != "r2ware: not signed in\n" {
		t.Fatal("late credential escaped after sign-out")
	}
	if got, err := store.Lookup(srv.URL); err != nil || got != nil {
		t.Fatal("late refresh restored access after sign-out")
	}
}
