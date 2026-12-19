package main

import (
	"bytes"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const (
	cliGrantID    = "b20abe2e-5728-49c3-8980-6b9d1f4079c6"
	cliUploadID   = "b09f9b61-9aee-42b1-89a5-76959bfdb9ff"
	cliStatus     = `{"task":"remote-status","repository_path":"/git/example.git"}`
	cliInspect    = `{"task":"remote-status","repository_path":"/git/example.git","upload_id":"` + cliUploadID + `"}`
	cliPreview    = `{"task":"deploy","repository_path":"/git/example.git","branch":"preview","revision":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","environment":"preview"}`
	cliLiveFields = `{"task":"deploy","repository_path":"/git/example.git","branch":"main","revision":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","environment":"live","target_url":"https://live.example.org"`
	cliOnce       = cliLiveFields + `,"intent_id":"` + fixtureID + `"}`
	cliConfirm    = `{"grant_id":"` + cliGrantID + `","upload_id":"` + cliUploadID + `","repository_path":"/git/example.git","branch":"main","revision":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}`

	cliGrant     = `{"token":"task-secret","grant_id":"` + cliGrantID + `","expires_at":1800000600}`
	cliReadGrant = `{"token":"read-secret","grant_id":"698bb056-83c5-4715-acaa-f332a1ea5746","expires_at":1800000030}`
	cliRefresh   = `{"access_token":"new-secret","expires_at":1800000300,"scope":"publish"}`
	cliUnauth    = `{"error":"unauthorized"}`
	cliUnknown   = "task exchange outcome unknown"
	cliDenied    = "task exchange denied"
	cliTokenPath = "/auth/git/task-token"
	cliAccess    = "Bearer access-secret"
	cliNewAccess = "Bearer new-secret"
)

type taskCommand struct {
	name, path, input string
	status            int
	output            string
}

var (
	oneTimeTask   = taskCommand{"task-token", cliTokenPath, cliOnce, 200, cliGrant}
	confirmTask   = taskCommand{"confirm-task", cliTokenPath + "/confirm", cliConfirm, 204, ""}
	inspectTask   = taskCommand{"task-token", cliTokenPath, cliInspect, 200, cliReadGrant}
	taskMutations = []taskCommand{oneTimeTask, confirmTask}
)

type taskPost struct {
	path, body, auth string
	reply            http.HandlerFunc
}

func cliReply(status int, body string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		if body != "" {
			fmt.Fprint(w, body)
		}
	}
}

func refreshPost(reply http.HandlerFunc) taskPost {
	return taskPost{"/auth/git/refresh", `{"refresh_token":"refresh-secret"}`, "", reply}
}

// Use the real transport, CA loading, redirect policy and per-origin lock.
// Count every request, including device login attempts and unexpected retries.
func taskFixture(t *testing.T, posts ...taskPost) (*Helper, string) {
	t.Helper()
	return taskFixtureWithStore(t, newMemoryStore(), posts...)
}

func taskFixtureWithStore(t *testing.T, store *memoryStore, posts ...taskPost) (*Helper, string) {
	t.Helper()
	var calls atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		i := int(calls.Add(1)) - 1
		if i >= len(posts) {
			t.Errorf("unexpected request %d", i+1)
			w.WriteHeader(http.StatusNotFound)
			return
		}
		post := posts[i]
		body, err := io.ReadAll(r.Body)
		if err != nil || r.Method != http.MethodPost || r.RequestURI != post.path || string(body) != post.body ||
			r.Header.Get("Content-Type") != "application/json" || r.Header.Get("Authorization") != post.auth ||
			r.Header.Get("X-R2ware-Publish-Intent") != "" {
			t.Errorf("request %d did not match the expected POST to %s", i+1, post.path)
		}
		post.reply(w, r)
	}))
	t.Cleanup(func() {
		srv.Close()
		if int(calls.Load()) != len(posts) {
			t.Errorf("got %d HTTP requests, want %d", calls.Load(), len(posts))
		}
	})
	ca := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	store.records[srv.URL] = &Record{
		SessionID: "session-secret", AccessToken: "access-secret", RefreshToken: "refresh-secret",
		ExpiresAt: 1800000300, Scope: "preview",
	}
	h := &Helper{
		Store: store, Browser: &mockBrowser{}, Now: func() time.Time { return time.Unix(1800000000, 0) },
		Getenv: envMap(map[string]string{"R2WARE_GIT_CA_FILE": ca}),
		Stdout: new(bytes.Buffer), Stderr: new(bytes.Buffer),
	}
	return h, srv.URL
}

func (c taskCommand) run(t *testing.T, h *Helper, origin, wantErr string) {
	t.Helper()
	h.Stdin = strings.NewReader(c.input)
	code := h.run([]string{c.name, "--json", origin})
	out, diag := h.Stdout.(*bytes.Buffer).String(), h.Stderr.(*bytes.Buffer).String()
	if len(h.Browser.(*mockBrowser).opened) != 0 || strings.Contains(diag, "-secret") {
		t.Fatal("task command opened the browser or leaked a secret")
	}
	if wantErr != "" {
		if code != 1 || out != "" || diag != "r2ware: "+wantErr+"\n" {
			t.Fatalf("got exit %d, %d stdout bytes and %q, want failure with %q", code, len(out), diag, wantErr)
		}
		return
	}
	want := c.output
	if want != "" {
		want += "\n"
	}
	if code != 0 || out != want || diag != "" {
		t.Fatalf("expected only the task result, got exit %d, %d stdout bytes and %q", code, len(out), diag)
	}
}

func TestTaskCommands(t *testing.T) {
	for _, tc := range []struct {
		name, scope string
		cmd         taskCommand
	}{
		{"status", "preview", taskCommand{"task-token", cliTokenPath, cliStatus, 200, cliReadGrant}},
		{"inspection", "publish", inspectTask},
		{"preview", "preview", taskCommand{"task-token", cliTokenPath, cliPreview, 200, cliGrant}},
		{"live", "publish", taskCommand{"task-token", cliTokenPath, cliLiveFields + "}", 200, cliGrant}},
		{"one-time", "preview", oneTimeTask},
		{"confirmation", "preview", confirmTask},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := tc.cmd
			h, origin := taskFixture(t, taskPost{c.path, c.input, cliAccess, cliReply(c.status, c.output)})
			store := h.Store.(*memoryStore)
			store.records[origin].Scope = tc.scope
			c.run(t, h, origin, "")
			if store.saveCalls != 0 || store.deleteCalls != 0 {
				t.Fatal("task exchange changed the Git credential")
			}
		})
	}
}

func TestTaskInspectionAfterExpiry(t *testing.T) {
	// The approval caps the deploy grant at ten seconds. A later inspection
	// must make a fresh read-only exchange with the Git bearer.
	deploy, inspect := oneTimeTask, inspectTask
	deploy.output = strings.Replace(cliGrant, "1800000600", "1800000010", 1)
	inspect.output = strings.Replace(cliReadGrant, "1800000030", "1800000041", 1)
	h, origin := taskFixture(t,
		taskPost{deploy.path, deploy.input, cliAccess, cliReply(200, deploy.output)},
		taskPost{inspect.path, inspect.input, cliAccess, cliReply(200, inspect.output)},
	)
	deploy.run(t, h, origin, "")
	h.Stdout.(*bytes.Buffer).Reset()
	h.Now = func() time.Time { return time.Unix(1800000011, 0) }
	inspect.run(t, h, origin, "")
}

func TestTaskRefresh(t *testing.T) {
	for _, c := range taskMutations {
		rejected := taskPost{c.path, c.input, cliAccess, cliReply(401, cliUnauth)}
		refresh := refreshPost(cliReply(200, cliRefresh))
		success := taskPost{c.path, c.input, cliNewAccess, cliReply(c.status, c.output)}
		for _, tc := range []struct {
			name    string
			expired bool
			posts   []taskPost
			wantErr string
		}{
			{"expired", true, []taskPost{refresh, success}, ""},
			{"unauthorized", false, []taskPost{rejected, refresh, success}, ""},
			{"unauthorized twice", false, []taskPost{rejected, refresh, {c.path, c.input, cliNewAccess, cliReply(401, cliUnauth)}}, cliDenied},
		} {
			t.Run(c.name+"/"+tc.name, func(t *testing.T) {
				h, origin := taskFixture(t, tc.posts...)
				store := h.Store.(*memoryStore)
				if tc.expired {
					store.records[origin].ExpiresAt = h.now().Unix()
				}
				c.run(t, h, origin, tc.wantErr)
				rec := store.records[origin]
				if store.saveCalls != 1 || rec == nil || rec.AccessToken != "new-secret" || rec.SessionID != "session-secret" ||
					rec.RefreshToken != "refresh-secret" || rec.Scope != "preview" {
					t.Fatal("refresh did not preserve the original Git session")
				}
			})
		}
	}
}

func TestTaskNoLogin(t *testing.T) {
	for _, c := range taskMutations {
		t.Run(c.name+"/missing", func(t *testing.T) {
			h, origin := taskFixture(t)
			store := h.Store.(*memoryStore)
			delete(store.records, origin)
			c.run(t, h, origin, "not signed in")
			if store.saveCalls != 0 || store.deleteCalls != 0 {
				t.Fatal("missing session changed the keyring")
			}
		})
		t.Run(c.name+"/revoked", func(t *testing.T) {
			h, origin := taskFixture(t, refreshPost(cliReply(401, cliUnauth)))
			store := h.Store.(*memoryStore)
			store.records[origin].ExpiresAt = 1
			c.run(t, h, origin, "not signed in")
			if store.records[origin] != nil {
				t.Fatal("invalid session survived a denied refresh")
			}
		})
	}
}

func TestTaskInvalidInput(t *testing.T) {
	for _, c := range taskMutations {
		t.Run(c.name, func(t *testing.T) {
			h, origin := taskFixture(t)
			for _, args := range [][]string{
				{}, {"--json"}, {origin}, {"--json", origin, "extra"},
				{"--json", "http://127.0.0.1"}, {"--json", "https://body-secret@localhost"},
				{"--json", origin + "/path"}, {"--json", origin + "?body-secret"},
			} {
				h.Stdin = strings.NewReader(c.input)
				if h.run(append([]string{c.name}, args...)) != 1 || h.Stdout.(*bytes.Buffer).Len() != 0 ||
					strings.Contains(h.Stderr.(*bytes.Buffer).String(), "-secret") {
					t.Fatal("accepted invalid arguments or leaked input")
				}
			}
			for _, input := range []string{
				strings.Repeat(" ", maxStdinBytes) + c.input, c.input + "{}",
				strings.Replace(cliInspect, cliUploadID, strings.ToUpper(cliUploadID), 1),
				strings.Replace(cliConfirm, "upload_id", "deploy_id", 1),
				`{"branch":"body-secret",` + c.input[1:],
			} {
				h.Stderr.(*bytes.Buffer).Reset()
				invalid := c
				invalid.input = input
				invalid.run(t, h, origin, "invalid task request")
			}
			if h.Store.(*memoryStore).lookupCalls != 0 {
				t.Fatal("invalid request reached the keyring")
			}
		})
	}
}

func TestTaskNoReplay(t *testing.T) {
	for _, c := range taskMutations {
		for _, tc := range []struct {
			name    string
			reply   http.HandlerFunc
			wantErr string
		}{
			{"denied", cliReply(403, "denied-secret"), cliDenied},
			{"request timeout", cliReply(408, "timeout-secret"), cliUnknown},
			{"throttled", cliReply(429, "limit-secret"), cliDenied},
			{"unavailable", cliReply(503, "server-secret"), cliUnknown},
			{"unexpected success", cliReply(202, cliGrant), cliUnknown},
			{"malformed 401", cliReply(401, `{"error":"unauthorized","token":"body-secret"}`), cliUnknown},
			{"wrong error", cliReply(401, `{"error":"unknown"}`), cliUnknown},
			{"truncated 401", func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Length", "128")
				cliReply(401, cliUnauth)(w, r)
			}, cliUnknown},
			{"truncated response", func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Length", "1024")
				cliReply(200, cliGrant)(w, r)
			}, cliUnknown},
			{"oversized", cliReply(200, cliGrant+strings.Repeat(" ", maxResponseBytes)), cliUnknown},
			{"redirect", func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Location", "/unexpected?redirect-secret")
				cliReply(307, "body-secret")(w, r)
			}, cliUnknown},
			{"response lost", func(http.ResponseWriter, *http.Request) {
				panic(http.ErrAbortHandler) // Drop the connection after reading the entire POST.
			}, cliUnknown},
			{"timeout", func(w http.ResponseWriter, r *http.Request) {
				select {
				case <-r.Context().Done():
				case <-time.After(5 * time.Second):
					t.Error("request was not canceled")
				}
			}, cliUnknown},
		} {
			t.Run(c.name+"/"+tc.name, func(t *testing.T) {
				h, origin := taskFixture(t, taskPost{c.path, c.input, cliAccess, tc.reply})
				switch tc.name {
				case "timeout":
					client, err := h.httpClient()
					if err != nil {
						t.Fatal(err)
					}
					client.Transport.(*http.Transport).ResponseHeaderTimeout = 250 * time.Millisecond
				case "redirect":
					client, err := h.httpClient()
					if err != nil {
						t.Fatal(err)
					}
					// An injected client would follow redirects by default.
					client.CheckRedirect = nil
				}
				c.run(t, h, origin, tc.wantErr)
				if h.Store.(*memoryStore).saveCalls != 0 {
					t.Fatal("unexpected refresh")
				}
			})
		}
	}
}

func TestTaskInvalidSuccess(t *testing.T) {
	for _, tc := range []struct {
		name   string
		c      taskCommand
		status int
		reply  string
	}{
		{"missing grant", oneTimeTask, 204, ""},
		{"unexpected confirmation body", confirmTask, 200, cliGrant},
		{"incomplete JSON", oneTimeTask, 200, strings.TrimSuffix(cliGrant, "}")},
		{"duplicate", oneTimeTask, 200, `{"token":"body-secret",` + cliGrant[1:]},
		{"expired", oneTimeTask, 200, strings.Replace(cliGrant, "1800000600", "1800000000", 1)},
		{"read lifetime", inspectTask, 200, cliGrant},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, origin := taskFixture(t, taskPost{tc.c.path, tc.c.input, cliAccess, cliReply(tc.status, tc.reply)})
			tc.c.run(t, h, origin, cliUnknown)
		})
	}
}

func TestTaskRejectsGitCredentialAsGrant(t *testing.T) {
	c := oneTimeTask
	for _, echo := range []string{"access", "new", "session", "refresh"} {
		t.Run(echo, func(t *testing.T) {
			body := strings.Replace(cliGrant, "task-secret", echo+"-secret", 1)
			h, origin := taskFixture(t, refreshPost(cliReply(200, cliRefresh)), taskPost{c.path, c.input, cliNewAccess, cliReply(200, body)})
			h.Store.(*memoryStore).records[origin].ExpiresAt = 1
			c.run(t, h, origin, cliUnknown)
		})
	}
}

// Another helper can change the keyring while Dash is processing a POST.
// A late reply must neither overwrite the new credential nor authorize use
// of the old one, even when only the access token has changed.
func TestTaskSessionChange(t *testing.T) {
	for _, c := range taskMutations {
		for _, tc := range []struct {
			name    string
			post    taskPost
			signOut bool
		}{
			{"exchange", taskPost{c.path, c.input, cliAccess, cliReply(c.status, c.output)}, false},
			{"before refresh", taskPost{c.path, c.input, cliAccess, cliReply(401, cliUnauth)}, false},
			{"during refresh", refreshPost(cliReply(200, cliRefresh)), false},
			{"revoked refresh", refreshPost(cliReply(401, cliUnauth)), false},
			{"sign-out", taskPost{c.path, c.input, cliAccess, cliReply(c.status, c.output)}, true},
		} {
			t.Run(c.name+"/"+tc.name, func(t *testing.T) {
				store := newMemoryStore()
				post := tc.post
				post.reply = func(w http.ResponseWriter, r *http.Request) {
					origin := "https://" + r.Host
					err := withOriginLock(origin, func() error {
						if tc.signOut {
							return store.Delete(origin)
						}
						rec, err := store.Lookup(origin)
						if err != nil {
							return err
						}
						rec.AccessToken = "replacement-secret"
						return store.Save(origin, rec)
					})
					if err != nil {
						t.Error(err)
					}
					tc.post.reply(w, r)
				}
				h, origin := taskFixtureWithStore(t, store, post)
				if post.path == "/auth/git/refresh" {
					store.records[origin].ExpiresAt = 1
				}
				wantErr := "Git session changed"
				if tc.signOut {
					wantErr = "not signed in"
				}
				c.run(t, h, origin, wantErr)
				rec, err := store.Lookup(origin)
				if err != nil || (tc.signOut && rec != nil) || (!tc.signOut && (rec == nil || rec.AccessToken != "replacement-secret")) {
					t.Fatal("stale command changed the new session")
				}
			})
		}
	}
}
