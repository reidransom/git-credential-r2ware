package main

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// Dash docs/git-publish.md. Substitute the local test origin in the challenge.
const (
	publishPlan      = `{"repository_path":"/git/example.git","target_branch":"main","old_oid":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","new_oid":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","target_url":"https://live.example.org"}`
	fixtureID        = "32317240-4c86-4a90-beb2-b2d5edf55617"
	publishChallenge = `{"status":"pending","intent_id":"` + fixtureID + `","verification_uri":"ORIGIN/auth/git/publish/` + fixtureID + `","expires_in":600,"interval":3}`
	pollBody         = `{"intent_id":"` + fixtureID + `"}`
	publishGrant     = `{"mode":"publish"}`
	onceGrant        = `{"mode":"once","intent_id":"` + fixtureID + `"}`
)

type publishStep struct {
	path   string
	status int
	body   string
}

func publishFixture(t *testing.T, plan string, steps ...publishStep) (*Helper, string) {
	t.Helper()
	var calls atomic.Int32
	var refreshed atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		i := int(calls.Add(1)) - 1
		if i >= len(steps) {
			t.Errorf("unexpected request to %s", r.URL.Path)
			http.NotFound(w, r)
			return
		}
		step := steps[i]
		path, body, auth := "/auth/git/publish"+step.path, plan, "Bearer access-secret"
		if refreshed.Load() {
			auth = "Bearer new-secret"
		}
		switch step.path {
		case "/poll", "/cancel":
			body = pollBody
		case "/refresh":
			path, body, auth = "/auth/git/refresh", `{"refresh_token":"refresh-secret"}`, ""
			refreshed.Store(true)
		}
		got, err := io.ReadAll(r.Body)
		if err != nil || r.Method != "POST" || r.RequestURI != path || string(got) != body || r.Header.Get("Authorization") != auth || r.Header.Get("Content-Type") != "application/json" {
			t.Errorf("request %d does not match fixture for %s", i, path)
		}
		w.Header().Set("Content-Type", "application/json")
		if step.status == 307 {
			w.Header().Set("Location", "/unexpected")
		}
		w.WriteHeader(step.status)
		fmt.Fprint(w, strings.ReplaceAll(step.body, "ORIGIN", "http://"+r.Host))
	}))
	now := time.Unix(1800000000, 0)
	store := newMemoryStore()
	store.records[srv.URL] = &Record{AccessToken: "access-secret", RefreshToken: "refresh-secret", SessionID: "session-secret", ExpiresAt: now.Unix() + 900, Scope: "preview"}
	var out, stderr bytes.Buffer
	h := &Helper{Store: store, Browser: &mockBrowser{}, Getenv: envMap(nil), Stdin: strings.NewReader(plan), Stdout: &out, Stderr: &stderr,
		Now: func() time.Time { return now }, Sleep: func(d time.Duration) { now = now.Add(d) }}
	t.Cleanup(func() {
		srv.Close()
		if int(calls.Load()) != len(steps) {
			t.Errorf("got %d requests, expected %d", calls.Load(), len(steps))
		}
		if strings.Contains(out.String()+stderr.String(), "-secret") {
			t.Error("credential or response body leaked")
		}
	})
	return h, srv.URL
}

func runPublish(t *testing.T, h *Helper, origin, want string) {
	t.Helper()
	code := h.run([]string{"approve-publish", "--json", origin})
	if (code == 0) != (want != "") || h.Stdout.(*bytes.Buffer).String() != want {
		t.Fatalf("unexpected exit %d, output %q, diagnostic %q", code, h.Stdout, h.Stderr)
	}
}

func TestPublishGrants(t *testing.T) {
	for _, scope := range []string{"preview", "publish"} {
		t.Run(scope, func(t *testing.T) {
			h, origin := publishFixture(t, publishPlan, publishStep{"", 200, publishGrant})
			store := h.Store.(*memoryStore)
			store.records[origin].Scope = scope
			runPublish(t, h, origin, publishGrant+"\n")
			if len(h.Browser.(*mockBrowser).opened) != 0 || h.Stderr.(*bytes.Buffer).Len() != 0 || store.saveCalls != 0 {
				t.Fatal("live grant should depend only on the server decision and leave no side effects")
			}
		})
	}
	for _, headless := range []bool{false, true} {
		t.Run(fmt.Sprintf("headless=%t", headless), func(t *testing.T) {
			plan := publishPlan
			if headless {
				// SHA-256 deploy-only request.
				plan = strings.ReplaceAll(plan, strings.Repeat("a", 40), strings.Repeat("b", 40))
				plan = strings.ReplaceAll(plan, strings.Repeat("b", 40), strings.Repeat("c", 64))
			}
			h, origin := publishFixture(t, plan,
				publishStep{"", 202, publishChallenge},
				publishStep{"/poll", 202, `{"status":"pending"}`},
				publishStep{"/poll", 429, ""},
				publishStep{"/poll", 200, onceGrant})
			if headless {
				h.Getenv = envMap(map[string]string{"R2WARE_GIT_NO_BROWSER": "1"})
			}
			start := h.now()
			runPublish(t, h, origin, onceGrant+"\n")
			uri := origin + publishPath + "/" + fixtureID
			opened := h.Browser.(*mockBrowser).opened
			if headless {
				if len(opened) != 0 || !strings.Contains(h.Stderr.(*bytes.Buffer).String(), uri) {
					t.Fatal("missing safe headless instructions")
				}
			} else if !slices.Equal(opened, []string{uri}) {
				t.Fatal("wrong browser destination")
			}
			store := h.Store.(*memoryStore)
			if store.saveCalls != 0 || store.records[origin].Scope != "preview" || h.now().Sub(start) != 12*time.Second {
				t.Fatal("unexpected cache change or poll delay")
			}
		})
	}
}

func TestPublishRefresh(t *testing.T) {
	refresh := publishStep{"/refresh", 200, `{"access_token":"new-secret","expires_at":1800000900,"scope":"publish"}`}
	start := publishStep{"", 202, publishChallenge}
	grant := publishStep{"/poll", 200, onceGrant}
	for _, tc := range []struct {
		name   string
		expiry int64
		steps  []publishStep
	}{
		{"expired at start", 1, []publishStep{refresh, start, grant}},
		{"expires during review", 1800000002, []publishStep{start, refresh, grant}},
		{"unauthorized poll", 1800000900, []publishStep{start, {"/poll", 401, `{"error":"unauthorized"}`}, refresh, grant}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, origin := publishFixture(t, publishPlan, tc.steps...)
			store := h.Store.(*memoryStore)
			store.records[origin].ExpiresAt = tc.expiry
			runPublish(t, h, origin, onceGrant+"\n")
			rec := store.records[origin]
			if store.saveCalls != 1 || rec.AccessToken != "new-secret" || rec.Scope != "preview" || rec.SessionID != "session-secret" {
				t.Fatal("unexpected session mutation")
			}
		})
	}
}

func TestPublishRejectsInvalidInput(t *testing.T) {
	for _, plan := range []string{
		"{}", publishPlan + "{}", strings.Repeat(" ", maxStdinBytes) + publishPlan,
		`{"extra":"body-secret",` + publishPlan[1:],
		`{"target_branch":"main",` + publishPlan[1:],
		strings.ReplaceAll(publishPlan, "old_oid", "OLD_OID"),
		strings.ReplaceAll(publishPlan, "/git/example.git", "/git/../example.git"),
		strings.ReplaceAll(publishPlan, "main", "another"),
		strings.ReplaceAll(publishPlan, "https://", "https://body-secret@"),
		strings.ReplaceAll(publishPlan, "https://", "http://"),
		strings.ReplaceAll(publishPlan, ".org", ".org/path"),
		strings.ReplaceAll(publishPlan, "aaaa", "AAAA"),
		strings.ReplaceAll(publishPlan, "aaaa", "0000"),
		strings.ReplaceAll(publishPlan, strings.Repeat("a", 40), strings.Repeat("a", 64)),
	} {
		h, origin := publishFixture(t, plan)
		runPublish(t, h, origin, "")
		if h.Store.(*memoryStore).lookupCalls != 0 {
			t.Fatal("invalid request reached credential store")
		}
	}
	for _, args := range [][]string{{}, {"--json"}, {"https://r2ware.dev"}, {"--json", "http://r2ware.dev"}, {"--json", "https://body-secret@example.org"}, {"--json", "https://other.invalid"}} {
		h, _ := publishFixture(t, publishPlan)
		if h.run(append([]string{"approve-publish"}, args...)) == 0 || h.Stdout.(*bytes.Buffer).Len() != 0 {
			t.Fatal("accepted missing arguments, invalid origin or missing session")
		}
	}
}

func TestPublishRejectsInvalidResponses(t *testing.T) {
	start := publishStep{"", 202, publishChallenge}
	for name, steps := range map[string][]publishStep{
		"redirect":          {{"", 307, ""}},
		"unexpected mode":   {{"", 200, onceGrant}},
		"extra":             {{"", 200, `{"mode":"publish","token":"body-secret"}`}},
		"duplicate":         {{"", 200, `{"mode":"deny","mode":"publish"}`}},
		"wrong origin":      {{"", 202, strings.ReplaceAll(publishChallenge, "ORIGIN", "https://other.invalid")}},
		"secret uri":        {{"", 202, strings.ReplaceAll(publishChallenge, `","expires_in"`, `?body-secret","expires_in"`)}},
		"invalid id":        {{"", 202, strings.ReplaceAll(publishChallenge, fixtureID, "body-secret")}},
		"bad interval":      {{"", 202, strings.ReplaceAll(publishChallenge, `"interval":3`, `"interval":0`)}},
		"wrong intent":      {start, {"/poll", 200, strings.ReplaceAll(onceGrant, "32317", "12317")}},
		"scope escalation":  {start, {"/poll", 200, publishGrant}},
		"invalid pending":   {start, {"/poll", 202, onceGrant}},
		"denied":            {start, {"/poll", 403, `{"error":"denied"}`}},
		"expired":           {start, {"/poll", 410, `{"error":"expired"}`}},
		"revoked":           {start, {"/poll", 401, `{"error":"unauthorized"}`}, {"/refresh", 401, "body-secret"}},
		"local expiry":      {{"", 202, strings.ReplaceAll(publishChallenge, "600", "3")}},
		"rate limit expiry": {{"", 202, strings.ReplaceAll(publishChallenge, "600", "5")}, {"/poll", 429, ""}},
	} {
		t.Run(name, func(t *testing.T) {
			h, origin := publishFixture(t, publishPlan, steps...)
			runPublish(t, h, origin, "")
			if len(steps) == 1 && name != "local expiry" && len(h.Browser.(*mockBrowser).opened) != 0 {
				t.Fatal("opened an untrusted URI")
			}
		})
	}
}

func TestPublishCancellation(t *testing.T) {
	h, origin := publishFixture(t, publishPlan, publishStep{"", 202, publishChallenge}, publishStep{"/cancel", 204, ""})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	h.Sleep = func(time.Duration) { cancel() }
	if err := h.requestPublish(ctx, origin, []byte(publishPlan)); err != errPublishCanceled || h.Stdout.(*bytes.Buffer).Len() != 0 {
		t.Fatal("cancellation should stop polling without a grant")
	}
}

func TestPublishSignOutWhileWaiting(t *testing.T) {
	h, origin := publishFixture(t, publishPlan, publishStep{"", 202, publishChallenge})
	h.Sleep = func(time.Duration) {
		if err := h.signOut([]string{origin}); err != nil {
			t.Fatal(err)
		}
	}
	runPublish(t, h, origin, "")
	if h.Store.(*memoryStore).records[origin] != nil {
		t.Fatal("restored signed out credentials")
	}
}
