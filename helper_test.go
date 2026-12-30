package main

import (
	"bytes"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/iotest"
	"time"
)

const (
	testHostingToken  = "host_0123456789012345678901234567890123456789_-a"
	freshHostingToken = "host_0123456789012345678901234567890123456789_-b"
)

type memoryStore struct {
	mu          sync.Mutex
	records     map[string]*Record
	lookupErr   error
	saveErr     error
	deleteErr   error
	lookupCalls int
	saveCalls   int
	deleteCalls int
}

func newMemoryStore() *memoryStore {
	return &memoryStore{records: make(map[string]*Record)}
}

func (s *memoryStore) Lookup(origin string) (*Record, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.lookupCalls++
	if s.lookupErr != nil {
		return nil, s.lookupErr
	}
	rec, ok := s.records[origin]
	if !ok {
		return nil, nil
	}
	copyRec := *rec
	return &copyRec, nil
}

func (s *memoryStore) Save(origin string, rec *Record) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.saveCalls++
	if s.saveErr != nil {
		return s.saveErr
	}
	copyRec := *rec
	s.records[origin] = &copyRec
	return nil
}

func (s *memoryStore) Delete(origin string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.deleteCalls++
	if s.deleteErr != nil {
		return s.deleteErr
	}
	delete(s.records, origin)
	return nil
}

type mockBrowser struct {
	opened []string
	err    error
}

func (b *mockBrowser) Open(rawURL string) error {
	b.opened = append(b.opened, rawURL)
	return b.err
}

func envMap(m map[string]string) func(string) string {
	return func(k string) string {
		return m[k]
	}
}

func serverProtocolHost(t *testing.T, rawURL string) (string, string) {
	t.Helper()
	u, err := url.Parse(rawURL)
	if err != nil {
		t.Fatalf("parse server URL: %v", err)
	}
	return u.Scheme, u.Host
}

func TestGetDeviceFlowSuccess(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	var tokenPolls atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/auth/git/device":
			if r.Method != http.MethodPost {
				t.Errorf("expected POST, got %s", r.Method)
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"device_code":      "gitd_device123",
				"user_code":        "ABCD-EFGH",
				"verification_uri": "https://example.invalid/auth/git/approve",
				"expires_in":       600,
			})
		case "/auth/git/token":
			var body map[string]string
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				t.Fatalf("decode token body: %v", err)
			}
			if body["device_code"] != "gitd_device123" {
				t.Errorf("unexpected device_code %q", body["device_code"])
			}
			n := tokenPolls.Add(1)
			w.Header().Set("Content-Type", "application/json")
			if n < 3 {
				w.WriteHeader(http.StatusAccepted)
				_ = json.NewEncoder(w).Encode(map[string]string{"status": "pending"})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"session_id":    "sess_abc123",
				"refresh_token": "gitr_refresh123",
				"access_token":  "gitat_access123",
				"hosting_token": testHostingToken,
				"expires_at":    now.Add(5 * time.Minute).Unix(),
			})
		default:
			t.Errorf("unexpected path %s", r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	proto, host := serverProtocolHost(t, srv.URL)
	store := newMemoryStore()
	browser := &mockBrowser{}
	var stdout, stderr bytes.Buffer

	helper := &Helper{
		Store:         store,
		Browser:       browser,
		Getenv:        envMap(map[string]string{}),
		Now:           func() time.Time { return now },
		Sleep:         func(time.Duration) {},
		PollInterval:  time.Millisecond,
		DeviceTimeout: 10 * time.Second,
		Stdin:         strings.NewReader(fmt.Sprintf("protocol=%s\nhost=%s\n\n", proto, host)),
		Stdout:        &stdout,
		Stderr:        &stderr,
	}

	code := helper.run([]string{"get"})
	if code != 0 {
		t.Fatalf("expected exit 0, got %d; stderr=%q", code, stderr.String())
	}
	if tokenPolls.Load() != 3 {
		t.Fatalf("expected 3 token polls, got %d", tokenPolls.Load())
	}

	wantApprovalURL := srv.URL + "/auth/git/approve#ABCD-EFGH"
	if len(browser.opened) != 1 || browser.opened[0] != wantApprovalURL {
		t.Fatalf("browser opened %v, want [%q]", browser.opened, wantApprovalURL)
	}
	if !strings.Contains(stderr.String(), "Approve this Git sign-in in your browser using code: ABCD-EFGH") {
		t.Fatalf("stderr missing approval prompt: %q", stderr.String())
	}
	if !strings.Contains(stderr.String(), wantApprovalURL) {
		t.Fatalf("stderr missing approval URL: %q", stderr.String())
	}
	if strings.Contains(stderr.String(), "gitd_device123") || strings.Contains(stderr.String(), "gitr_refresh123") || strings.Contains(stderr.String(), "gitat_access123") || strings.Contains(stderr.String(), testHostingToken) {
		t.Fatalf("stderr leaked secret token: %q", stderr.String())
	}

	wantStdout := fmt.Sprintf("username=r2ware\npassword=gitat_access123\npassword_expiry_utc=%d\n", now.Add(5*time.Minute).Unix())
	if stdout.String() != wantStdout {
		t.Fatalf("stdout = %q, want %q", stdout.String(), wantStdout)
	}

	saved, err := store.Lookup(srv.URL)
	if err != nil || saved == nil {
		t.Fatalf("expected stored record for %s, got rec=%v err=%v", srv.URL, saved, err)
	}
	if saved.SessionID != "sess_abc123" || saved.RefreshToken != "gitr_refresh123" || saved.AccessToken != "gitat_access123" || saved.HostingToken != testHostingToken {
		t.Fatalf("unexpected saved record: %+v", saved)
	}
}

func TestGitSessionLifecycle(t *testing.T) {
	for _, initial := range []string{"new", "legacy"} {
		t.Run(initial, func(t *testing.T) {
			granted := Record{SessionID: "session", RefreshToken: "refresh", AccessToken: "access", ExpiresAt: 200,
				Name: "Lee", Email: "lee@example.com", HostingToken: testHostingToken}
			updated := granted
			updated.Name = "Lee Smith"
			identities := []Record{granted, updated}
			var gets atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.Method + " " + r.URL.Path {
				case "POST /auth/git/device":
					fmt.Fprint(w, `{"device_code":"challenge","user_code":"APPROVE"}`)
				case "POST /auth/git/token":
					json.NewEncoder(w).Encode(granted)
				case "GET /auth/git/whoami":
					i := gets.Add(1) - 1
					if i >= int32(len(identities)) || r.Header.Get("Authorization") != "Bearer "+granted.AccessToken {
						t.Error("unexpected identity request")
						w.WriteHeader(http.StatusUnauthorized)
						return
					}
					id := identities[i]
					fmt.Fprintf(w, `{"name":%q,"email":%q}`, id.Name, id.Email)
				default:
					t.Errorf("unexpected request: %s %s", r.Method, r.URL.Path)
					http.NotFound(w, r)
				}
			}))
			defer srv.Close()
			scheme, host := serverProtocolHost(t, srv.URL)
			store := newMemoryStore()
			if initial == "legacy" {
				store.records[srv.URL] = &Record{SessionID: "old", RefreshToken: "old-refresh", AccessToken: "old-access", ExpiresAt: 200}
			}
			var out, diag bytes.Buffer
			h := Helper{
				Store: store, Browser: &mockBrowser{}, Getenv: envMap(nil),
				Now:    func() time.Time { return time.Unix(100, 0) },
				Stdin:  strings.NewReader(fmt.Sprintf("protocol=%s\nhost=%s\n\n", scheme, host)),
				Stdout: &out, Stderr: &diag,
			}
			run := func(args ...string) int {
				out.Reset()
				diag.Reset()
				return h.run(args)
			}
			requireCached := func(want Record) {
				t.Helper()
				if got, err := store.Lookup(srv.URL); err != nil || got == nil || *got != want {
					t.Fatalf("cached record: %+v, %v; want %+v", got, err, want)
				}
			}
			if code := run("get"); code != 0 || out.String() != "username=r2ware\npassword=access\npassword_expiry_utc=200\n" {
				t.Fatalf("get: exit %d, stdout %q, stderr %q", code, &out, &diag)
			}
			requireCached(granted)
			for _, id := range identities {
				var got WhoamiResult
				want := WhoamiResult{Origin: srv.URL, Name: id.Name, Email: id.Email}
				if code := run("whoami", "--json", srv.URL); code != 0 || diag.Len() != 0 || json.Unmarshal(out.Bytes(), &got) != nil || got != want {
					t.Fatalf("whoami: exit %d, stdout %q, stderr %q; want %+v", code, &out, &diag, want)
				}
				requireCached(id)
			}
			if code := run("sign-out", srv.URL); code != 0 {
				t.Fatalf("sign-out: exit %d, stderr %q", code, &diag)
			}
			if got, err := store.Lookup(srv.URL); err != nil || got != nil {
				t.Fatalf("record after sign-out: %+v, %v", got, err)
			}
			if code := run("whoami", "--json", srv.URL); code != 1 || out.Len() != 0 || diag.String() != "r2ware: not signed in\n" {
				t.Fatalf("whoami after sign-out: exit %d, stdout %q, stderr %q", code, &out, &diag)
			}
		})
	}
}

func TestGetDeviceFlowNoBrowserEnv(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/auth/git/device":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"device_code": "gitd_headless",
				"user_code":   "WXYZ-2345",
			})
		case "/auth/git/token":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"session_id":    "sess_nb",
				"refresh_token": "gitr_nb",
				"access_token":  "gitat_nb",
				"hosting_token": testHostingToken,
				"expires_at":    now.Add(5 * time.Minute).Unix(),
			})
		}
	}))
	defer srv.Close()

	proto, host := serverProtocolHost(t, srv.URL)
	store := newMemoryStore()
	browser := &mockBrowser{err: errors.New("browser should not be called")}
	var stdout, stderr bytes.Buffer

	helper := &Helper{
		Store:   store,
		Browser: browser,
		Getenv:  envMap(map[string]string{"R2WARE_GIT_NO_BROWSER": "1"}),
		Now:     func() time.Time { return now },
		Sleep:   func(time.Duration) {},
		Stdin:   strings.NewReader(fmt.Sprintf("protocol=%s\nhost=%s\n", proto, host)),
		Stdout:  &stdout,
		Stderr:  &stderr,
	}

	if code := helper.run([]string{"get"}); code != 0 {
		t.Fatalf("expected exit 0, got %d; stderr=%q", code, stderr.String())
	}
	if len(browser.opened) != 0 {
		t.Fatalf("expected browser not to open when R2WARE_GIT_NO_BROWSER=1, got %v", browser.opened)
	}
	if !strings.Contains(stderr.String(), "WXYZ-2345") {
		t.Fatalf("expected user_code on stderr, got %q", stderr.String())
	}
}

func TestGetDeviceFlowTimeout(t *testing.T) {
	current := time.Unix(1_800_000_000, 0)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/auth/git/device":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"device_code": "gitd_timeout",
				"user_code":   "TIME-OUT1",
			})
		case "/auth/git/token":
			w.WriteHeader(http.StatusAccepted)
			_ = json.NewEncoder(w).Encode(map[string]string{"status": "pending"})
		}
	}))
	defer srv.Close()

	proto, host := serverProtocolHost(t, srv.URL)
	store := newMemoryStore()
	var stdout, stderr bytes.Buffer

	helper := &Helper{
		Store:         store,
		Browser:       &mockBrowser{},
		Getenv:        envMap(map[string]string{"R2WARE_GIT_NO_BROWSER": "1"}),
		Now:           func() time.Time { return current },
		Sleep:         func(d time.Duration) { current = current.Add(d) },
		PollInterval:  time.Second,
		DeviceTimeout: 2 * time.Second,
		Stdin:         strings.NewReader(fmt.Sprintf("protocol=%s\nhost=%s\n", proto, host)),
		Stdout:        &stdout,
		Stderr:        &stderr,
	}

	if code := helper.run([]string{"get"}); code != 1 {
		t.Fatalf("expected exit 1 on timeout, got %d", code)
	}
	if stdout.Len() != 0 {
		t.Fatalf("expected empty stdout on failure, got %q", stdout.String())
	}
	if !strings.Contains(stderr.String(), "r2ware: Git sign-in timed out") {
		t.Fatalf("unexpected stderr: %q", stderr.String())
	}
}

func TestGetReturnsCachedUnexpiredTokenWithoutNetwork(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	var networkHits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		networkHits.Add(1)
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()

	proto, host := serverProtocolHost(t, srv.URL)
	store := newMemoryStore()
	exp := now.Add(2 * time.Minute).Unix()
	_ = store.Save(srv.URL, &Record{
		SessionID:    "sess_cached",
		RefreshToken: "gitr_cached",
		AccessToken:  "gitat_cached",
		HostingToken: testHostingToken,
		ExpiresAt:    exp,
	})
	store.saveCalls = 0

	var stdout, stderr bytes.Buffer
	helper := &Helper{
		Store:   store,
		Browser: &mockBrowser{},
		Getenv:  envMap(map[string]string{}),
		Now:     func() time.Time { return now },
		Stdin:   strings.NewReader(fmt.Sprintf("protocol=%s\nhost=%s\nusername=r2ware\n", proto, host)),
		Stdout:  &stdout,
		Stderr:  &stderr,
	}

	if code := helper.run([]string{"get"}); code != 0 {
		t.Fatalf("expected exit 0, got %d; stderr=%q", code, stderr.String())
	}
	if networkHits.Load() != 0 {
		t.Fatalf("expected zero network requests for cached token, got %d", networkHits.Load())
	}
	if store.saveCalls != 0 {
		t.Fatalf("expected zero store Save calls for cached token, got %d", store.saveCalls)
	}
	wantStdout := fmt.Sprintf("username=r2ware\npassword=gitat_cached\npassword_expiry_utc=%d\n", exp)
	if stdout.String() != wantStdout {
		t.Fatalf("stdout = %q, want %q", stdout.String(), wantStdout)
	}
}

func TestGetRefreshesExpiredAccessToken(t *testing.T) {
	now := time.Unix(1_800_000_500, 0)
	newExp := now.Add(5 * time.Minute).Unix()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/auth/git/refresh" {
			t.Fatalf("unexpected path %s", r.URL.Path)
		}
		var body map[string]string
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Fatalf("decode refresh body: %v", err)
		}
		if body["refresh_token"] != "gitr_keepme" {
			t.Fatalf("unexpected refresh_token %q", body["refresh_token"])
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token":  "gitat_fresh",
			"expires_at":    newExp,
			"name":          "Renée",
			"hosting_token": freshHostingToken,
		})
	}))
	defer srv.Close()

	proto, host := serverProtocolHost(t, srv.URL)
	store := newMemoryStore()
	_ = store.Save(srv.URL, &Record{
		SessionID:    "sess_keepme",
		RefreshToken: "gitr_keepme",
		AccessToken:  "gitat_stale",
		ExpiresAt:    now.Add(-1 * time.Second).Unix(),
		Name:         "Old Name",
		Email:        "retained@example.com",
		HostingToken: testHostingToken,
	})

	var stdout, stderr bytes.Buffer
	helper := &Helper{
		Store:   store,
		Browser: &mockBrowser{},
		Getenv:  envMap(map[string]string{}),
		Now:     func() time.Time { return now },
		Stdin:   strings.NewReader(fmt.Sprintf("protocol=%s\nhost=%s\n", proto, host)),
		Stdout:  &stdout,
		Stderr:  &stderr,
	}

	if code := helper.run([]string{"get"}); code != 0 {
		t.Fatalf("expected exit 0, got %d; stderr=%q", code, stderr.String())
	}
	wantStdout := fmt.Sprintf("username=r2ware\npassword=gitat_fresh\npassword_expiry_utc=%d\n", newExp)
	if stdout.String() != wantStdout {
		t.Fatalf("stdout = %q, want %q", stdout.String(), wantStdout)
	}
	updated, _ := store.Lookup(srv.URL)
	if updated == nil || updated.AccessToken != "gitat_fresh" || updated.ExpiresAt != newExp {
		t.Fatalf("expected updated record in store, got %+v", updated)
	}
	if updated.SessionID != "sess_keepme" || updated.RefreshToken != "gitr_keepme" {
		t.Fatalf("refresh must preserve session_id and refresh_token, got %+v", updated)
	}
	if updated.Name != "Renée" || updated.Email != "retained@example.com" || updated.HostingToken != freshHostingToken {
		t.Fatal("refresh must update supplied metadata and retain omitted fields")
	}
}

func TestGetRevokedRefreshClearsKeyringWithoutLeakingSecrets(t *testing.T) {
	now := time.Unix(1_800_000_500, 0)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"error":"invalid_refresh_token","debug":"SUPER_SECRET_BODY_LEAK"}`))
	}))
	defer srv.Close()

	proto, host := serverProtocolHost(t, srv.URL)
	store := newMemoryStore()
	_ = store.Save(srv.URL, &Record{
		SessionID:    "sess_revoked",
		RefreshToken: "gitr_SECRET_REFRESH",
		AccessToken:  "gitat_SECRET_ACCESS",
		HostingToken: testHostingToken,
		ExpiresAt:    now.Add(-10 * time.Second).Unix(),
	})

	var stdout, stderr bytes.Buffer
	helper := &Helper{
		Store:   store,
		Browser: &mockBrowser{},
		Getenv:  envMap(map[string]string{}),
		Now:     func() time.Time { return now },
		Stdin:   strings.NewReader(fmt.Sprintf("protocol=%s\nhost=%s\n", proto, host)),
		Stdout:  &stdout,
		Stderr:  &stderr,
	}

	if code := helper.run([]string{"get"}); code != 1 {
		t.Fatalf("expected exit 1, got %d", code)
	}
	if stdout.Len() != 0 {
		t.Fatalf("expected empty stdout, got %q", stdout.String())
	}
	if stderr.String() != "r2ware: session is no longer valid; retry to sign in\n" {
		t.Fatalf("unexpected stderr: %q", stderr.String())
	}
	for _, secret := range []string{"SUPER_SECRET_BODY_LEAK", "gitr_SECRET_REFRESH", "gitat_SECRET_ACCESS", "sess_revoked"} {
		if strings.Contains(stderr.String(), secret) {
			t.Fatalf("stderr leaked %q: %q", secret, stderr.String())
		}
	}
	if rec, _ := store.Lookup(srv.URL); rec != nil {
		t.Fatalf("expected keyring cleared on 401 refresh, got %+v", rec)
	}
}

func TestStoreIsNoOpAndPreservesRefreshToken(t *testing.T) {
	origin := "https://r2ware.dev"
	store := newMemoryStore()
	orig := &Record{
		SessionID:    "sess_keep",
		RefreshToken: "gitr_keep",
		AccessToken:  "gitat_keep",
		ExpiresAt:    1_800_000_500,
	}
	_ = store.Save(origin, orig)
	store.saveCalls = 0
	store.lookupCalls = 0
	store.deleteCalls = 0

	var stdout, stderr bytes.Buffer
	helper := &Helper{
		Store:   store,
		Browser: &mockBrowser{},
		Getenv:  envMap(map[string]string{}),
		Stdin:   strings.NewReader("protocol=https\nhost=r2ware.dev\nusername=r2ware\npassword=gitk_headless_key\n"),
		Stdout:  &stdout,
		Stderr:  &stderr,
	}

	if code := helper.run([]string{"store"}); code != 0 {
		t.Fatalf("expected exit 0, got %d; stderr=%q", code, stderr.String())
	}
	if store.saveCalls != 0 || store.lookupCalls != 0 || store.deleteCalls != 0 {
		t.Fatalf("store must be a no-op, got save=%d lookup=%d delete=%d", store.saveCalls, store.lookupCalls, store.deleteCalls)
	}
	got, _ := store.Lookup(origin)
	if got == nil || *got != *orig {
		t.Fatalf("stored session was modified: got %+v, want %+v", got, orig)
	}
}

func TestEraseBehavior(t *testing.T) {
	now := time.Unix(1_800_000_500, 0)
	origin := "https://r2ware.dev"

	t.Run("ignores mismatched password", func(t *testing.T) {
		store := newMemoryStore()
		_ = store.Save(origin, &Record{
			SessionID:    "sess_1",
			RefreshToken: "gitr_1",
			AccessToken:  "gitat_active",
			ExpiresAt:    now.Add(5 * time.Minute).Unix(),
		})
		helper := &Helper{
			Store:  store,
			Getenv: envMap(map[string]string{}),
			Now:    func() time.Time { return now },
			Stdin:  strings.NewReader("protocol=https\nhost=r2ware.dev\nusername=r2ware\npassword=gitk_other\n"),
			Stdout: &bytes.Buffer{},
			Stderr: &bytes.Buffer{},
		}
		if code := helper.run([]string{"erase"}); code != 0 {
			t.Fatalf("expected exit 0, got %d", code)
		}
		if rec, _ := store.Lookup(origin); rec == nil {
			t.Fatalf("expected stored session to remain intact on mismatched password")
		}
	})

	t.Run("preserves refresh token when matched access token is already expired", func(t *testing.T) {
		store := newMemoryStore()
		_ = store.Save(origin, &Record{
			SessionID:    "sess_2",
			RefreshToken: "gitr_2",
			AccessToken:  "gitat_expired",
			ExpiresAt:    now.Add(-1 * time.Second).Unix(),
		})
		helper := &Helper{
			Store:  store,
			Getenv: envMap(map[string]string{}),
			Now:    func() time.Time { return now },
			Stdin:  strings.NewReader("protocol=https\nhost=r2ware.dev\nusername=r2ware\npassword=gitat_expired\n"),
			Stdout: &bytes.Buffer{},
			Stderr: &bytes.Buffer{},
		}
		if code := helper.run([]string{"erase"}); code != 0 {
			t.Fatalf("expected exit 0, got %d", code)
		}
		if rec, _ := store.Lookup(origin); rec == nil {
			t.Fatalf("expected expired access token erase to preserve refresh token")
		}
	})

	t.Run("deletes session when active access token is rejected", func(t *testing.T) {
		store := newMemoryStore()
		_ = store.Save(origin, &Record{
			SessionID:    "sess_3",
			RefreshToken: "gitr_3",
			AccessToken:  "gitat_active",
			ExpiresAt:    now.Add(5 * time.Minute).Unix(),
		})
		helper := &Helper{
			Store:  store,
			Getenv: envMap(map[string]string{}),
			Now:    func() time.Time { return now },
			Stdin:  strings.NewReader("protocol=https\nhost=r2ware.dev\nusername=r2ware\npassword=gitat_active\n"),
			Stdout: &bytes.Buffer{},
			Stderr: &bytes.Buffer{},
		}
		if code := helper.run([]string{"erase"}); code != 0 {
			t.Fatalf("expected exit 0, got %d", code)
		}
		if rec, _ := store.Lookup(origin); rec != nil {
			t.Fatalf("expected active rejected token to clear keyring, got %+v", rec)
		}
	})

	t.Run("deletes session when password is omitted", func(t *testing.T) {
		store := newMemoryStore()
		_ = store.Save(origin, &Record{
			SessionID:    "sess_4",
			RefreshToken: "gitr_4",
			AccessToken:  "gitat_any",
			ExpiresAt:    now.Add(-60 * time.Second).Unix(),
		})
		helper := &Helper{
			Store:  store,
			Getenv: envMap(map[string]string{}),
			Now:    func() time.Time { return now },
			Stdin:  strings.NewReader("protocol=https\nhost=r2ware.dev\n"),
			Stdout: &bytes.Buffer{},
			Stderr: &bytes.Buffer{},
		}
		if code := helper.run([]string{"erase"}); code != 0 {
			t.Fatalf("expected exit 0, got %d", code)
		}
		if rec, _ := store.Lookup(origin); rec != nil {
			t.Fatalf("expected omitted password erase to clear keyring, got %+v", rec)
		}
	})
}

func TestSignOut(t *testing.T) {
	const defaultOrigin = "https://r2ware.dev"
	const customOrigin = "https://git.example.com:8443"
	for _, tc := range []struct {
		name      string
		args      []string
		pinned    string
		deleted   string
		wantError string
	}{
		{name: "default origin", deleted: defaultOrigin},
		{name: "configured origin", pinned: "https://GIT.EXAMPLE.COM:8443/", deleted: customOrigin},
		{name: "explicit origin", args: []string{customOrigin}, pinned: defaultOrigin, deleted: customOrigin},
		{name: "invalid origin", args: []string{defaultOrigin + "/git"}, wantError: "invalid Git origin"},
		{name: "extra argument", args: []string{defaultOrigin, customOrigin}, wantError: "usage:"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store := newMemoryStore()
			store.records[defaultOrigin] = &Record{}
			store.records[customOrigin] = &Record{}
			var stderr bytes.Buffer
			helper := &Helper{
				Store:  store,
				Getenv: envMap(map[string]string{"R2WARE_GIT_ORIGIN": tc.pinned}),
				Stdin:  iotest.ErrReader(errors.New("sign-out must not read stdin")),
				Stderr: &stderr,
			}
			code := helper.run(append([]string{"sign-out"}, tc.args...))
			if tc.wantError == "" {
				if code != 0 {
					t.Fatalf("sign-out exited %d: %s", code, &stderr)
				}
			} else if code != 1 || !strings.Contains(stderr.String(), tc.wantError) {
				t.Fatalf("sign-out exited %d with %q, want exit 1 and %q", code, &stderr, tc.wantError)
			}
			for _, origin := range []string{defaultOrigin, customOrigin} {
				_, present := store.records[origin]
				if present != (origin != tc.deleted) {
					t.Errorf("session for %s present = %t after sign-out", origin, present)
				}
			}
		})
	}
}

// Run the request handler synchronously so tests can advance the clock or
// change the keyring exactly between a request and its response.
type whoamiTransport http.HandlerFunc

func (serve whoamiTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.Body != nil {
		defer req.Body.Close()
	}
	w := httptest.NewRecorder()
	serve(w, req)
	return w.Result(), nil
}

const whoamiOrigin = "https://r2ware.dev"

func whoamiTestRecord() Record {
	return Record{SessionID: "sess_PRIVATE", RefreshToken: "gitr_PRIVATE", AccessToken: "gitat_PRIVATE", HostingToken: testHostingToken, ExpiresAt: 200}
}

func runWhoami(t *testing.T, h Helper, serve http.HandlerFunc, args ...string) (int, string, string) {
	t.Helper()
	if serve == nil {
		serve = func(w http.ResponseWriter, r *http.Request) { t.Fatalf("unexpected %s %s", r.Method, r.URL.Path) }
	}
	h.HTTPClient = &http.Client{Transport: whoamiTransport(serve)}
	if h.Getenv == nil {
		h.Getenv = envMap(nil)
	}
	if h.Now == nil {
		h.Now = func() time.Time { return time.Unix(100, 0) }
	}
	var out, diag bytes.Buffer
	browser := &mockBrowser{}
	h.Stdout, h.Stderr, h.Browser = &out, &diag, browser
	code := h.run(append([]string{"whoami"}, args...))
	if len(browser.opened) != 0 {
		t.Fatal("whoami launched a browser")
	}
	for _, secret := range []string{"sess_PRIVATE", "gitr_PRIVATE", "gitat_PRIVATE", "gitat_FRESH", testHostingToken, freshHostingToken, "PRIVATE_BODY"} {
		if strings.Contains(out.String(), secret) || strings.Contains(diag.String(), secret) {
			t.Fatal("whoami printed secret data")
		}
	}
	return code, out.String(), diag.String()
}

func TestWhoamiLiveIdentity(t *testing.T) {
	const custom = "https://git.example.com"
	for _, tc := range []struct {
		name, origin, pinned string
		args                 []string
		json, cached         bool
	}{
		{"human default", whoamiOrigin, "", nil, false, false},
		{"configured", custom, "https://GIT.EXAMPLE.COM/", []string{"--json"}, true, true},
		{"flag first", custom, whoamiOrigin, []string{"--json", custom}, true, false},
		{"flag last", custom, whoamiOrigin, []string{custom, "--json"}, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store := newMemoryStore()
			before := whoamiTestRecord()
			want := before
			want.Name, want.Email = "Renée", "renee@example.com"
			if tc.cached {
				before = want
			}
			store.records[tc.origin] = &before
			gets := 0
			code, out, diag := runWhoami(t, Helper{Store: store, Getenv: envMap(map[string]string{"R2WARE_GIT_ORIGIN": tc.pinned})}, func(w http.ResponseWriter, r *http.Request) {
				gets++
				if r.Method != "GET" || r.URL.String() != tc.origin+"/auth/git/whoami" ||
					r.Header.Get("Accept") != "application/json" || r.Header.Get("Authorization") != "Bearer "+before.AccessToken {
					t.Fatal("incorrect identity request")
				}
				fmt.Fprint(w, `{"origin":"https://wrong.example","name":"Renée","email":"renee@example.com","session_id":"sess_PRIVATE"}`)
			}, tc.args...)
			if code != 0 || diag != "" || gets != 1 || *store.records[tc.origin] != want {
				t.Fatalf("whoami exit %d, stderr %q, GETs %d, identity cached = %t", code, diag, gets, *store.records[tc.origin] == want)
			}
			if tc.cached && store.saveCalls != 0 {
				t.Fatal("rewrote unchanged metadata")
			}
			if tc.json {
				var fields map[string]string
				if strings.Count(out, "\n") != 1 || !strings.HasSuffix(out, "\n") || json.Unmarshal([]byte(out), &fields) != nil ||
					len(fields) != 3 || fields["origin"] != tc.origin || fields["name"] != want.Name || fields["email"] != want.Email {
					t.Fatalf("unexpected JSON output: %q", out)
				}
			} else if wantOut := "Origin: " + tc.origin + "\nName: Renée\nEmail: renee@example.com\n"; out != wantOut {
				t.Fatalf("unexpected human output: %q", out)
			}
		})
	}
}

func TestWhoamiFailsBeforeRequest(t *testing.T) {
	const usage = "usage: git-credential-r2ware whoami [--json] [origin]"
	keyringErr := &CredentialError{Message: "OS keyring operation failed"}
	for _, tc := range []struct {
		name, diagnostic string
		args             []string
		record           *Record
		lookupErr        error
	}{
		{"missing", "not signed in", nil, nil, nil},
		{"keyring unavailable", keyringErr.Message, nil, nil, keyringErr},
		{"invalid record", "invalid stored Git credential", nil, &Record{}, nil},
		{"unknown flag", usage, []string{"--verbose"}, nil, nil},
		{"extra origin", usage, []string{whoamiOrigin, whoamiOrigin}, nil, nil},
		{"duplicate flag", usage, []string{"--json", "--json"}, nil, nil},
		{"invalid origin", "invalid Git origin", []string{whoamiOrigin + "/path"}, nil, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store := newMemoryStore()
			if tc.record != nil {
				store.records[whoamiOrigin] = tc.record
			}
			store.lookupErr = tc.lookupErr
			code, out, diag := runWhoami(t, Helper{Store: store}, nil, tc.args...)
			if code != 1 || out != "" || diag != "r2ware: "+tc.diagnostic+"\n" || store.saveCalls != 0 || store.deleteCalls != 0 {
				t.Fatalf("exit %d, stdout %q, stderr %q, saves %d, deletes %d", code, out, diag, store.saveCalls, store.deleteCalls)
			}
		})
	}
}

func TestWhoamiRefresh(t *testing.T) {
	for _, trigger := range []string{"expired", "GET 401"} {
		for _, outcome := range []string{"verified", "refresh 401", "terminal GET 401", "expires now", "expired in transit"} {
			t.Run(trigger+"/"+outcome, func(t *testing.T) {
				store := newMemoryStore()
				rec := whoamiTestRecord()
				now := int64(100)
				if trigger == "expired" {
					rec.ExpiresAt = now
				}
				store.records[whoamiOrigin] = &rec
				var requests []string
				code, out, diag := runWhoami(t, Helper{Store: store, Now: func() time.Time { return time.Unix(now, 0) }}, func(w http.ResponseWriter, r *http.Request) {
					// The upper bound also catches accidental retry loops.
					if len(requests) >= 3 {
						t.Fatal("unexpected extra request")
					}
					switch r.URL.Path {
					case "/auth/git/refresh":
						requests = append(requests, "refresh")
						var body map[string]string
						if r.Method != "POST" || json.NewDecoder(r.Body).Decode(&body) != nil || body["refresh_token"] != rec.RefreshToken {
							t.Fatal("incorrect refresh request")
						}
						if outcome == "refresh 401" {
							http.Error(w, "PRIVATE_BODY", http.StatusUnauthorized)
							return
						}
						now = 150
						expiry := int64(300)
						if outcome == "expires now" {
							expiry = now
						} else if outcome == "expired in transit" {
							expiry = now - 1
						}
						fmt.Fprintf(w, `{"access_token":"gitat_FRESH","hosting_token":%q,"expires_at":%d}`, freshHostingToken, expiry)
					case "/auth/git/whoami":
						switch r.Header.Get("Authorization") {
						case "Bearer " + rec.AccessToken:
							requests = append(requests, "old")
							http.Error(w, "PRIVATE_BODY", http.StatusUnauthorized)
						case "Bearer gitat_FRESH":
							requests = append(requests, "fresh")
							if fresh := store.records[whoamiOrigin]; fresh == nil || fresh.AccessToken != "gitat_FRESH" || fresh.ExpiresAt != 300 {
								t.Fatal("used fresh credential before saving it")
							}
							if outcome == "terminal GET 401" {
								http.Error(w, "PRIVATE_BODY", http.StatusUnauthorized)
							} else {
								fmt.Fprint(w, `{"name":"A","email":"a@example.com"}`)
							}
						default:
							t.Fatal("incorrect bearer token")
						}
					default:
						t.Fatalf("unexpected path %s", r.URL.Path)
					}
				})
				wantRequests := "refresh"
				if trigger == "GET 401" {
					wantRequests = "old refresh"
				}
				wantDiag := ""
				switch outcome {
				case "verified":
					wantRequests += " fresh"
					saved := store.records[whoamiOrigin]
					if code != 0 || out != "Origin: "+whoamiOrigin+"\nName: A\nEmail: a@example.com\n" || saved == nil || saved.AccessToken != "gitat_FRESH" || saved.HostingToken != freshHostingToken {
						t.Fatal("refreshed session was not verified and cached")
					}
				case "refresh 401", "terminal GET 401":
					if outcome == "terminal GET 401" {
						wantRequests += " fresh"
					}
					wantDiag = "r2ware: session is no longer valid; retry to sign in\n"
					if store.records[whoamiOrigin] != nil || store.deleteCalls != 1 {
						t.Fatal("revoked session not removed")
					}
				default:
					wantDiag = "r2ware: server returned an expired credential\n"
					if saved := store.records[whoamiOrigin]; saved == nil || *saved != rec || store.saveCalls != 0 || store.deleteCalls != 0 {
						t.Fatal("expired refresh mutated original session")
					}
				}
				if diag != wantDiag || (wantDiag != "" && (code != 1 || out != "")) || strings.Join(requests, " ") != wantRequests {
					t.Fatalf("exit %d, stdout %q, stderr %q, requests %v", code, out, diag, requests)
				}
			})
		}
	}
}

func TestWhoamiConcurrentRotation(t *testing.T) {
	for _, change := range []string{"rotated", "already expired", "metadata only", "missing hosting token"} {
		t.Run(change, func(t *testing.T) {
			store := newMemoryStore()
			original := whoamiTestRecord()
			store.records[whoamiOrigin] = &original
			rotation := original
			rotation.AccessToken, rotation.HostingToken = "gitat_FRESH", freshHostingToken
			switch change {
			case "already expired":
				rotation.ExpiresAt = 100
			case "metadata only":
				rotation = original
				rotation.Name = "Updated"
			case "missing hosting token":
				rotation.HostingToken = ""
			}
			refreshes := 0
			code, out, diag := runWhoami(t, Helper{Store: store}, func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/auth/git/whoami":
					if r.Header.Get("Authorization") == "Bearer "+original.AccessToken {
						store.records[whoamiOrigin] = &rotation
						w.WriteHeader(http.StatusUnauthorized)
						return
					}
					// The other verifier cached this same identity between
					// the fresh request and its response.
					current := store.records[whoamiOrigin]
					if current.ExpiresAt <= 100 || !isValidRecord(current) || r.Header.Get("Authorization") != "Bearer "+current.AccessToken {
						t.Fatal("used an invalid or expired rotation")
					}
					current.Name, current.Email = "Sam", "sam@example.com"
					fmt.Fprint(w, `{"name":"Sam","email":"sam@example.com"}`)
				case "/auth/git/refresh":
					refreshes++
					fmt.Fprintf(w, `{"access_token":"gitat_NEXT","hosting_token":%q,"expires_at":300}`, freshHostingToken)
				default:
					t.Fatal("unexpected request")
				}
			})
			if change == "missing hosting token" {
				if code != 1 || out != "" || diag != "r2ware: Git session changed; retry\n" || refreshes != 0 || store.deleteCalls != 0 {
					t.Fatal("incomplete rotation was accepted or modified")
				}
				return
			}
			wantRefreshes := 1
			if change == "rotated" {
				wantRefreshes = 0
			}
			if code != 0 || diag != "" || out != "Origin: "+whoamiOrigin+"\nName: Sam\nEmail: sam@example.com\n" ||
				refreshes != wantRefreshes || store.saveCalls != wantRefreshes {
				t.Fatal("failed to verify the current pair with the expected number of rotations")
			}
		})
	}
}

func TestWhoamiRejectsUnverifiedIdentity(t *testing.T) {
	for _, args := range [][]string{nil, {"--json"}} {
		for _, tc := range []struct {
			name, body, diagnostic string
			status                 int
		}{
			{"escape", `{"name":"\u001b[0m","email":"a@example.com"}`, "invalid Git account identity", 200},
			{"backspace", `{"name":"A","email":"a\b@example.com"}`, "invalid Git account identity", 200},
			{"missing email", `{"name":"A"}`, "invalid Git account identity", 200},
			{"account change", `{"name":"A","email":"a@example.com"}`, errSessionChanged.Message, 200},
			{"reflected token", `{"name":"` + testHostingToken + `","email":"cached@example.com"}`, "invalid Git account identity", 200},
			{"unavailable", "PRIVATE_BODY", "unable to verify Git account", 404},
			{"oversized", strings.Repeat("x", maxResponseBytes+1), "Git authentication response too large", 200},
		} {
			t.Run(strings.Join(args, "")+"/"+tc.name, func(t *testing.T) {
				store := newMemoryStore()
				rec := whoamiTestRecord()
				rec.Name, rec.Email = "Cached", "cached@example.com"
				store.records[whoamiOrigin] = &rec
				code, out, diag := runWhoami(t, Helper{Store: store}, func(w http.ResponseWriter, r *http.Request) {
					w.WriteHeader(tc.status)
					fmt.Fprint(w, tc.body)
				}, args...)
				if code != 1 || out != "" || diag != "r2ware: "+tc.diagnostic+"\n" || store.saveCalls != 0 || store.deleteCalls != 0 {
					t.Fatalf("exit %d, stdout %q, stderr %q, saves %d, deletes %d", code, out, diag, store.saveCalls, store.deleteCalls)
				}
			})
		}
	}
}

func TestWhoamiRechecksSessionBeforeAcceptingOrRefreshing(t *testing.T) {
	for _, status := range []int{http.StatusOK, http.StatusUnauthorized} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			store := newMemoryStore()
			rec := whoamiTestRecord()
			rec.Name, rec.Email = "A", "a@example.com"
			store.records[whoamiOrigin] = &rec
			code, out, diag := runWhoami(t, Helper{Store: store}, func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/auth/git/whoami" {
					t.Fatal("attempted refresh after sign-out")
				}
				delete(store.records, whoamiOrigin)
				w.WriteHeader(status)
				fmt.Fprint(w, `{"name":"A","email":"a@example.com"}`)
			}, "--json")
			if code != 1 || out != "" || diag != "r2ware: not signed in\n" || store.saveCalls != 0 || store.deleteCalls != 0 {
				t.Fatalf("exit %d, stdout %q, stderr %q, saves %d, deletes %d", code, out, diag, store.saveCalls, store.deleteCalls)
			}
		})
	}
}

func TestOriginHostUsernameFilteringAndRejections(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	exp := now.Add(5 * time.Minute).Unix()

	t.Run("ignores non-r2ware username", func(t *testing.T) {
		store := newMemoryStore()
		var stdout, stderr bytes.Buffer
		helper := &Helper{
			Store:  store,
			Getenv: envMap(map[string]string{}),
			Stdin:  strings.NewReader("protocol=https\nhost=r2ware.dev\nusername=someoneelse\n"),
			Stdout: &stdout,
			Stderr: &stderr,
		}
		if code := helper.run([]string{"get"}); code != 0 {
			t.Fatalf("expected exit 0, got %d; stderr=%q", code, stderr.String())
		}
		if stdout.Len() != 0 || store.lookupCalls != 0 {
			t.Fatalf("expected silent ignore, stdout=%q lookupCalls=%d", stdout.String(), store.lookupCalls)
		}
	})

	t.Run("pinned origin filters host and protocol", func(t *testing.T) {
		store := newMemoryStore()
		_ = store.Save("https://r2ware.dev", &Record{
			SessionID:    "sess_pin",
			RefreshToken: "gitr_pin",
			AccessToken:  "gitat_pin",
			HostingToken: testHostingToken,
			ExpiresAt:    exp,
		})

		// Non-matching host is silently ignored.
		var stdout, stderr bytes.Buffer
		helper := &Helper{
			Store:  store,
			Getenv: envMap(map[string]string{"R2WARE_GIT_ORIGIN": "https://r2ware.dev/"}),
			Now:    func() time.Time { return now },
			Stdin:  strings.NewReader("protocol=https\nhost=other.example.com\n"),
			Stdout: &stdout,
			Stderr: &stderr,
		}
		if code := helper.run([]string{"get"}); code != 0 || stdout.Len() != 0 {
			t.Fatalf("expected silent ignore for non-matching host, code=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
		}

		// Case-insensitive host match succeeds.
		stdout.Reset()
		stderr.Reset()
		helper.Stdin = strings.NewReader("protocol=https\nhost=R2WARE.DEV\n")
		if code := helper.run([]string{"get"}); code != 0 {
			t.Fatalf("expected exit 0 for matching pinned origin, got %d; stderr=%q", code, stderr.String())
		}
		if !strings.Contains(stdout.String(), "password=gitat_pin\n") {
			t.Fatalf("unexpected stdout: %q", stdout.String())
		}
	})

	invalidCases := []struct {
		name  string
		env   map[string]string
		stdin string
	}{
		{
			name:  "non-HTTPS non-loopback from Git stdin",
			env:   map[string]string{},
			stdin: "protocol=http\nhost=r2ware.dev\n",
		},
		{
			name:  "non-HTTPS non-loopback pinned origin",
			env:   map[string]string{"R2WARE_GIT_ORIGIN": "http://r2ware.dev"},
			stdin: "protocol=http\nhost=r2ware.dev\n",
		},
		{
			name:  "pinned origin with path",
			env:   map[string]string{"R2WARE_GIT_ORIGIN": "https://r2ware.dev/git"},
			stdin: "protocol=https\nhost=r2ware.dev\n",
		},
		{
			name:  "pinned origin with credentials",
			env:   map[string]string{"R2WARE_GIT_ORIGIN": "https://user:pass@r2ware.dev"},
			stdin: "protocol=https\nhost=r2ware.dev\n",
		},
		{
			name:  "pinned origin with query",
			env:   map[string]string{"R2WARE_GIT_ORIGIN": "https://r2ware.dev?foo=bar"},
			stdin: "protocol=https\nhost=r2ware.dev\n",
		},
		{
			name:  "pinned origin with fragment",
			env:   map[string]string{"R2WARE_GIT_ORIGIN": "https://r2ware.dev#frag"},
			stdin: "protocol=https\nhost=r2ware.dev\n",
		},
		{
			name:  "host with path",
			env:   map[string]string{},
			stdin: "protocol=https\nhost=r2ware.dev/repo\n",
		},
		{
			name:  "host with userinfo",
			env:   map[string]string{},
			stdin: "protocol=https\nhost=evil@r2ware.dev\n",
		},
		{
			name:  "port zero",
			env:   map[string]string{},
			stdin: "protocol=http\nhost=127.0.0.1:0\n",
		},
		{
			name:  "stdin NUL byte",
			env:   map[string]string{},
			stdin: "protocol=https\nhost=r2ware.dev\x00\n",
		},
		{
			name:  "duplicate host key",
			env:   map[string]string{},
			stdin: "protocol=https\nhost=r2ware.dev\nhost=evil.dev\n",
		},
		{
			name:  "malformed stdin line",
			env:   map[string]string{},
			stdin: "protocol=https\nnot-a-key-value-line\n",
		},
	}

	for _, tc := range invalidCases {
		t.Run(tc.name, func(t *testing.T) {
			store := newMemoryStore()
			var stdout, stderr bytes.Buffer
			helper := &Helper{
				Store:  store,
				Getenv: envMap(tc.env),
				Stdin:  strings.NewReader(tc.stdin),
				Stdout: &stdout,
				Stderr: &stderr,
			}
			if code := helper.run([]string{"get"}); code != 1 {
				t.Fatalf("expected exit 1, got %d; stdout=%q stderr=%q", code, stdout.String(), stderr.String())
			}
			if stdout.Len() != 0 {
				t.Fatalf("expected empty stdout on error, got %q", stdout.String())
			}
			if !strings.HasPrefix(stderr.String(), "r2ware: ") {
				t.Fatalf("expected safe r2ware-prefixed stderr, got %q", stderr.String())
			}
			if store.lookupCalls != 0 {
				t.Fatalf("expected keyring not to be accessed on rejected input")
			}
		})
	}

	t.Run("accepts loopback http origins and repeated array attributes", func(t *testing.T) {
		for _, host := range []string{"localhost:5000", "127.0.0.1:5000", "[::1]:5000"} {
			origin := "http://" + host
			store := newMemoryStore()
			_ = store.Save(origin, &Record{
				SessionID:    "sess_lo",
				RefreshToken: "gitr_lo",
				AccessToken:  "gitat_lo",
				HostingToken: testHostingToken,
				ExpiresAt:    exp,
			})
			var stdout, stderr bytes.Buffer
			helper := &Helper{
				Store:  store,
				Getenv: envMap(map[string]string{}),
				Now:    func() time.Time { return now },
				Stdin: strings.NewReader(fmt.Sprintf(
					"capability[]=authtype\ncapability[]=state\nprotocol=http\nhost=%s\n\n",
					host,
				)),
				Stdout: &stdout,
				Stderr: &stderr,
			}
			if code := helper.run([]string{"get"}); code != 0 {
				t.Fatalf("host=%s: expected exit 0, got %d; stderr=%q", host, code, stderr.String())
			}
			if !strings.Contains(stdout.String(), "password=gitat_lo\n") {
				t.Fatalf("host=%s: unexpected stdout %q", host, stdout.String())
			}
		}
	})
}

func TestRemovedHelperCommands(t *testing.T) {
	store := newMemoryStore()
	rec := whoamiTestRecord()
	store.records[whoamiOrigin] = &rec
	browser := &mockBrowser{}
	var out, diag bytes.Buffer
	h := Helper{
		Store: store, Browser: browser, Getenv: envMap(nil), Stdout: &out, Stderr: &diag,
		Now: func() time.Time { return time.Unix(100, 0) },
		HTTPClient: &http.Client{Transport: whoamiTransport(func(http.ResponseWriter, *http.Request) {
			t.Fatal("retired command contacted Dash")
		})},
	}
	for _, command := range []string{"approve-publish", "task-token", "confirm-task"} {
		diag.Reset()
		input := strings.NewReader(`{"task":"remote-status","repository_path":"/git/example.git"}`)
		h.Stdin = input
		if h.run([]string{command, "--json", whoamiOrigin}) != 1 || out.Len() != 0 || diag.String() != "r2ware: unknown command\n" ||
			input.Len() != int(input.Size()) || store.lookupCalls != 0 || store.saveCalls != 0 || store.deleteCalls != 0 || len(browser.opened) != 0 {
			t.Fatalf("%s did not fail before processing its request", command)
		}
	}
	diag.Reset()
	h.Stdin = strings.NewReader("protocol=https\nhost=r2ware.dev\n\n")
	if h.run([]string{"get"}) != 0 || out.String() != "username=r2ware\npassword=gitat_PRIVATE\npassword_expiry_utc=200\n" || diag.Len() != 0 {
		t.Fatal("Git lookup failed after removed commands")
	}
}

func TestUnknownOperationSilentlyExitsZero(t *testing.T) {
	store := newMemoryStore()
	for _, args := range [][]string{nil, {"capability"}, {"get", "extra"}} {
		var stdout, stderr bytes.Buffer
		helper := &Helper{
			Store:  store,
			Stdin:  strings.NewReader("invalid\x00input"),
			Stdout: &stdout,
			Stderr: &stderr,
		}
		if code := helper.run(args); code != 0 {
			t.Fatalf("args=%v: expected exit 0, got %d", args, code)
		}
		if stdout.Len() != 0 || stderr.Len() != 0 {
			t.Fatalf("args=%v: expected empty output, stdout=%q stderr=%q", args, stdout.String(), stderr.String())
		}
	}
}

func TestHTTPClientDoesNotFollowRedirectsAndScrubsErrors(t *testing.T) {
	now := time.Unix(1_800_000_500, 0)
	var redirectHits atomic.Int32
	redirectTarget := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		redirectHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer redirectTarget.Close()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", redirectTarget.URL+"/steal?secret=DO_NOT_LEAK")
		w.WriteHeader(http.StatusTemporaryRedirect)
		_, _ = w.Write([]byte("REDIRECT_BODY_SECRET_TOKEN"))
	}))
	defer srv.Close()

	proto, host := serverProtocolHost(t, srv.URL)
	store := newMemoryStore()
	_ = store.Save(srv.URL, &Record{
		SessionID:    "sess_redir",
		RefreshToken: "gitr_SECRET_REDIR",
		HostingToken: testHostingToken,
		AccessToken:  "gitat_old",
		ExpiresAt:    now.Add(-5 * time.Second).Unix(),
	})

	var stdout, stderr bytes.Buffer
	helper := &Helper{
		Store:   store,
		Browser: &mockBrowser{},
		Getenv:  envMap(map[string]string{}),
		Now:     func() time.Time { return now },
		Stdin:   strings.NewReader(fmt.Sprintf("protocol=%s\nhost=%s\n", proto, host)),
		Stdout:  &stdout,
		Stderr:  &stderr,
	}

	if code := helper.run([]string{"get"}); code != 1 {
		t.Fatalf("expected exit 1 on 307 redirect, got %d", code)
	}
	if redirectHits.Load() != 0 {
		t.Fatalf("HTTP client followed redirect (%d hits)", redirectHits.Load())
	}
	for _, leak := range []string{"DO_NOT_LEAK", "REDIRECT_BODY_SECRET_TOKEN", "gitr_SECRET_REDIR"} {
		if strings.Contains(stderr.String(), leak) {
			t.Fatalf("stderr leaked %q: %q", leak, stderr.String())
		}
	}
}

func TestUnexpectedStoreErrorIsScrubbed(t *testing.T) {
	store := newMemoryStore()
	store.lookupErr = errors.New("raw error containing gitr_SUPER_SECRET_TOKEN")

	var stdout, stderr bytes.Buffer
	helper := &Helper{
		Store:  store,
		Getenv: envMap(map[string]string{}),
		Stdin:  strings.NewReader("protocol=https\nhost=r2ware.dev\n"),
		Stdout: &stdout,
		Stderr: &stderr,
	}

	if code := helper.run([]string{"get"}); code != 1 {
		t.Fatalf("expected exit 1, got %d", code)
	}
	if stderr.String() != "r2ware: unable to complete Git credential request\n" {
		t.Fatalf("unexpected stderr: %q", stderr.String())
	}
	if strings.Contains(stderr.String(), "gitr_SUPER_SECRET_TOKEN") {
		t.Fatalf("stderr leaked raw error: %q", stderr.String())
	}
}

func TestCustomCAFileSupportsLocalTLS(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	newExp := now.Add(5 * time.Minute).Unix()

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/auth/git/refresh" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token":  "gitat_tls_ok",
			"hosting_token": freshHostingToken,
			"expires_at":    newExp,
		})
	}))
	defer srv.Close()

	caPath := filepath.Join(t.TempDir(), "ca.pem")
	certPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "CERTIFICATE",
		Bytes: srv.Certificate().Raw,
	})
	if err := os.WriteFile(caPath, certPEM, 0o600); err != nil {
		t.Fatalf("write CA pem: %v", err)
	}

	proto, host := serverProtocolHost(t, srv.URL)
	store := newMemoryStore()
	_ = store.Save(srv.URL, &Record{
		SessionID:    "sess_tls",
		RefreshToken: "gitr_tls",
		HostingToken: testHostingToken,
		AccessToken:  "gitat_old",
		ExpiresAt:    now.Add(-5 * time.Second).Unix(),
	})

	var stdout, stderr bytes.Buffer
	helper := &Helper{
		Store:   store,
		Browser: &mockBrowser{},
		Getenv:  envMap(map[string]string{"R2WARE_GIT_CA_FILE": caPath}),
		Now:     func() time.Time { return now },
		Stdin:   strings.NewReader(fmt.Sprintf("protocol=%s\nhost=%s\n", proto, host)),
		Stdout:  &stdout,
		Stderr:  &stderr,
	}

	if code := helper.run([]string{"get"}); code != 0 {
		t.Fatalf("expected exit 0 with R2WARE_GIT_CA_FILE, got %d; stderr=%q", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "password=gitat_tls_ok\n") {
		t.Fatalf("unexpected stdout: %q", stdout.String())
	}
}

func TestParseRecordJSONValidation(t *testing.T) {
	badPayloads := []string{
		`{}`,
		`{"session_id":"s","refresh_token":"r","access_token":"a","expires_at":"1800000000"}`,
		`{"session_id":"s","refresh_token":"r","access_token":"a\ninjected=1","expires_at":1800000000}`,
		`{"session_id":"s","refresh_token":"r","access_token":"a","expires_at":0}`,
		`{"session_id":"s","refresh_token":"r","access_token":"a","expires_at":-5}`,
		`{"session_id":"s","refresh_token":"r","access_token":"a","expires_at":1800000000} {}`,
	}
	for _, raw := range badPayloads {
		if _, err := parseRecordJSON([]byte(raw)); err == nil {
			t.Fatalf("expected parseRecordJSON to reject %s", raw)
		}
	}
}

func TestIdentityWireParsing(t *testing.T) {
	const origin = "https://example.invalid"
	core := Record{SessionID: "s", RefreshToken: "r", AccessToken: "a", ExpiresAt: 42}
	base := map[string]any{"session_id": "s", "refresh_token": "r", "access_token": "a", "expires_at": 42}
	encode := func(v any) []byte {
		t.Helper()
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	legacy := encode(base)
	if got, err := parseRecordJSON(legacy); err != nil || isValidRecord(got) || !isLegacyRecord(got) || *got != core {
		t.Fatal("legacy record must be replaceable but unusable")
	}
	core.HostingToken = testHostingToken
	if _, err := parseAccessJSON(legacy, &core); err == nil {
		t.Fatal("accepted a Git-only refresh")
	}
	base["hosting_token"] = testHostingToken
	base["name"], base["email"] = "Renée 山田", "r@example.com"
	data := encode(base)
	want := core
	want.Name, want.Email = "Renée 山田", "r@example.com"
	if got, err := parseRecordJSON(data); err != nil || got == nil || *got != want {
		t.Fatal("invalid enriched record")
	}
	if got, err := parseAccessJSON(data, &core); err != nil || got == nil || *got != want {
		t.Fatal("invalid enriched refresh")
	}
	identity := WhoamiResult{Origin: origin, Name: want.Name, Email: want.Email}
	if got, err := parseWhoamiJSON(origin, data); err != nil || got == nil || *got != identity {
		t.Fatal("invalid live identity")
	}
	for _, field := range []string{"name", "email"} {
		saved := base[field]
		delete(base, field)
		if _, err := parseWhoamiJSON(origin, encode(base)); err == nil {
			t.Errorf("live identity accepted missing %s", field)
		}
		base[field] = ""
		if _, err := parseWhoamiJSON(origin, encode(base)); err == nil {
			t.Errorf("live identity accepted empty %s", field)
		}
		base[field] = saved
	}

	reject := func(field, value string) {
		t.Helper()
		saved := base[field]
		base[field] = value
		data := encode(base)
		base[field] = saved
		if _, err := parseRecordJSON(data); err == nil {
			t.Errorf("record accepted %s %q", field, value)
		}
		if _, err := parseAccessJSON(data, &core); err == nil {
			t.Errorf("refresh accepted %s %q", field, value)
		}
		if _, err := parseWhoamiJSON(origin, data); err == nil {
			t.Errorf("live identity accepted %s %q", field, value)
		}
	}
	for _, field := range []string{"name", "email"} {
		for _, control := range []rune{'\x1b', '\b', '\r', '\n', 0, '\x7f', '\u0085'} {
			reject(field, "a"+string(control)+"z")
		}
	}
}

func TestWindowsBlobBoundary(t *testing.T) {
	exerciseWindowsBlobBoundary(t, func(input *Record) (*Record, error) {
		blob, err := marshalWindowsBlob(input)
		if err != nil {
			return nil, err
		}
		return parseRecordJSON(blob)
	})
}

// Exercise the byte boundary in the portable codec and in Windows Credential Manager.
func exerciseWindowsBlobBoundary(t *testing.T, roundTrip func(*Record) (*Record, error)) Record {
	t.Helper()
	size := func(rec *Record) int {
		t.Helper()
		b, err := json.Marshal(rec)
		if err != nil {
			t.Fatal(err)
		}
		return len(b)
	}
	check := func(input, want Record) {
		t.Helper()
		original := input
		got, err := roundTrip(&input)
		if err != nil || got == nil || *got != want {
			t.Fatalf("Windows credential round-trip mismatch (error: %v)", err)
		}
		if input != original {
			t.Fatal("saving changed caller's credential")
		}
	}
	fit := Record{
		SessionID: "s", RefreshToken: "r", AccessToken: "<&>", ExpiresAt: 42,
		Name: "Renée <R>", Email: "r@example.com", HostingToken: testHostingToken,
	}
	fit.AccessToken += strings.Repeat("x", 2560-size(&fit))
	check(fit, fit)
	fallback := fit
	fallback.AccessToken += "x"
	core := fallback
	core.Name, core.Email = "", ""
	check(fallback, core)
	oversize := fallback
	oversize.AccessToken += strings.Repeat("x", 2561-size(&core))
	if _, err := roundTrip(&oversize); err == nil || err.Error() != "credential is too large for Windows Credential Manager" {
		t.Fatal("expected a fixed oversize error")
	}
	return core
}
