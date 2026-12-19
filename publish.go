package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"regexp"
	"strings"
	"syscall"
	"time"
)

const publishPath = "/auth/git/publish"

var (
	publishRepo        = regexp.MustCompile(`^/git/[a-z0-9][a-z0-9-]{0,63}\.git$`)
	publishOID         = regexp.MustCompile(`^[0-9a-f]{40}([0-9a-f]{24})?$`)
	publishID          = regexp.MustCompile(`^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$`)
	errPublishResponse = &CredentialError{Message: "invalid live publication approval response"}
	errPublishTimeout  = &CredentialError{Message: "live publication approval expired"}
	errPublishCanceled = &CredentialError{Message: "live publication approval canceled"}
)

// All request and decision objects are flat. Require exact, unique keys,
// including when a key is escaped or a differently cased alias is supplied.
func publishObject(raw []byte, fields map[string]any) bool {
	d := json.NewDecoder(bytes.NewReader(raw))
	if tok, err := d.Token(); err != nil || tok != json.Delim('{') {
		return false
	}
	for d.More() {
		key, err := d.Token()
		name, ok := key.(string)
		if err != nil || !ok || fields[name] == nil || d.Decode(fields[name]) != nil {
			return false
		}
		delete(fields, name)
	}
	end, err := d.Token()
	return err == nil && end == json.Delim('}') && len(fields) == 0 && d.Decode(new(any)) == io.EOF
}

func validPublishPlan(raw []byte) bool {
	var repo, branch, old, next, target string
	if !publishObject(raw, map[string]any{
		"repository_path": &repo, "target_branch": &branch, "old_oid": &old,
		"new_oid": &next, "target_url": &target,
	}) {
		return false
	}
	live, err := parseOrigin(target, false)
	return err == nil && live.url == target && live.scheme == "https" &&
		publishRepo.MatchString(repo) && branch == "main" &&
		len(old) == len(next) && publishOID.MatchString(old) && publishOID.MatchString(next) &&
		strings.Trim(old, "0") != "" && strings.Trim(next, "0") != ""
}

func (h *Helper) approvePublish(args []string) error {
	if len(args) != 2 || args[0] != "--json" {
		return &CredentialError{Message: "usage: git-credential-r2ware approve-publish --json <origin>"}
	}
	origin, err := h.commandOrigin(args[1:])
	if err != nil {
		return err
	}
	raw, err := io.ReadAll(io.LimitReader(h.stdin(), maxStdinBytes+1))
	if err != nil || len(raw) > maxStdinBytes || !validPublishPlan(raw) {
		return &CredentialError{Message: "invalid live publication request"}
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return h.requestPublish(ctx, origin.url, raw)
}

type publishSession struct {
	h        *Helper
	origin   string
	rec      *Record
	deadline time.Time
}

func (s *publishSession) post(ctx context.Context, suffix string, payload any) (int, []byte, error) {
	return s.withAccess(ctx, func(token string) (int, []byte, error) {
		return s.h.postJSONWithToken(ctx, s.origin+publishPath+suffix, token, payload)
	})
}

// Pin the initial session across exchanges and browser waits. Only this
// invocation's own refresh can advance the snapshot. A caller must return
// 401 without an error only for a definite authentication rejection.
func (s *publishSession) withAccess(ctx context.Context, send func(string) (int, []byte, error)) (int, []byte, error) {
	h := s.h
	if err := h.withSnapshot(s.origin, s.rec, nil); err != nil {
		return 0, nil, err
	}
	if s.rec.ExpiresAt > h.now().Unix() {
		status, body, err := send(s.rec.AccessToken)
		if err != nil || status != http.StatusUnauthorized {
			return status, body, err
		}
		if err := h.withSnapshot(s.origin, s.rec, nil); err != nil {
			return 0, nil, err
		}
	}
	next, err := h.fetchRefreshedRecord(ctx, s.origin, s.rec)
	if err != nil {
		return 0, nil, err
	}
	next.Scope = s.rec.Scope
	if err := h.saveFreshRecord(s.origin, s.rec, next); err != nil {
		return 0, nil, err
	}
	s.rec = next
	return send(s.rec.AccessToken)
}

func (h *Helper) requestPublish(parent context.Context, origin string, raw json.RawMessage) error {
	rec, err := h.lookupSnapshot(origin)
	if err != nil {
		return err
	}
	if !isValidRecord(rec) {
		return &CredentialError{Message: "sign in before requesting live publication"}
	}
	s := publishSession{h: h, origin: origin, rec: rec, deadline: h.now().Add(h.deviceTimeout())}
	ctx, cancel := context.WithTimeout(parent, h.deviceTimeout())
	defer cancel()
	status, body, err := s.exchange(ctx, "", raw, 0)
	if err != nil {
		return err
	}
	if status == http.StatusOK {
		return s.finish(ctx, body, "")
	}
	return s.review(ctx, body)
}

func (s *publishSession) review(ctx context.Context, body []byte) error {
	var state, id, uri string
	var ttl, seconds int
	if !publishObject(body, map[string]any{
		"status": &state, "intent_id": &id, "verification_uri": &uri,
		"expires_in": &ttl, "interval": &seconds,
	}) || state != "pending" || !publishID.MatchString(id) || uri != s.origin+publishPath+"/"+id ||
		ttl < 1 || ttl > 600 || seconds < 3 || seconds > 60 {
		return errPublishResponse
	}
	h := s.h
	lifetime := time.Duration(ttl) * time.Second
	if expiry := h.now().Add(lifetime); expiry.Before(s.deadline) {
		s.deadline = expiry
	}
	ctx, stop := context.WithTimeout(ctx, lifetime)
	defer stop()
	payload := map[string]string{"intent_id": id}
	defer func() {
		if ctx.Err() == context.Canceled {
			cleanup, done := context.WithTimeout(context.Background(), 2*time.Second)
			defer done()
			_, _, _ = s.post(cleanup, "/cancel", payload)
		}
	}()
	if err := h.withSnapshot(s.origin, s.rec, nil); err != nil {
		return err
	}
	if err := s.checkDeadline(ctx); err != nil {
		return err
	}
	if h.getenv("R2WARE_GIT_NO_BROWSER") == "1" || h.Browser.Open(uri) != nil {
		fmt.Fprintf(h.stderr(), "Review this live publication in your browser:\n%s\n", uri)
	}
	for {
		status, body, err := s.exchange(ctx, "/poll", payload, time.Duration(seconds)*time.Second)
		if err != nil {
			return err
		}
		if status == http.StatusOK {
			return s.finish(ctx, body, id)
		}
		var pending string
		if !publishObject(body, map[string]any{"status": &pending}) || pending != "pending" {
			return errPublishResponse
		}
	}
}

func (s *publishSession) finish(ctx context.Context, body []byte, id string) error {
	var result struct {
		Mode     string `json:"mode"`
		IntentID string `json:"intent_id,omitempty"`
	}
	fields := map[string]any{"mode": &result.Mode}
	want := "publish"
	if id != "" {
		fields["intent_id"] = &result.IntentID
		want = "once"
	}
	if !publishObject(body, fields) || result.Mode != want || result.IntentID != id {
		return errPublishResponse
	}
	if err := s.h.withSnapshot(s.origin, s.rec, nil); err != nil {
		return err
	}
	if err := s.checkDeadline(ctx); err != nil {
		return err
	}
	return json.NewEncoder(s.h.stdout()).Encode(result)
}

// Only explicitly rate-limited calls are retried. Ambiguous outcomes must
// never trigger a duplicate initiation or extend the original deadline.
func (s *publishSession) exchange(ctx context.Context, suffix string, payload any, delay time.Duration) (int, []byte, error) {
	for {
		if delay > 0 {
			wait := max(0, min(delay, s.deadline.Sub(s.h.now())))
			if s.h.Sleep != nil {
				s.h.Sleep(wait)
			} else {
				select {
				case <-ctx.Done():
				case <-time.After(wait):
				}
			}
		}
		if err := s.checkDeadline(ctx); err != nil {
			return 0, nil, err
		}
		status, body, err := s.post(ctx, suffix, payload)
		if stopped := s.checkDeadline(ctx); stopped != nil {
			return 0, nil, stopped
		}
		if err != nil {
			return 0, nil, err
		}
		switch status {
		case http.StatusOK, http.StatusAccepted:
			return status, body, nil
		case http.StatusTooManyRequests:
			delay = min(2*max(delay, 3*time.Second), time.Minute)
		case http.StatusForbidden:
			return 0, nil, &CredentialError{Message: "live publication denied"}
		case http.StatusGone:
			return 0, nil, errPublishTimeout
		case http.StatusUnauthorized:
			return 0, nil, &CredentialError{Message: "sign in again before requesting live publication"}
		default:
			return 0, nil, errPublishResponse
		}
	}
}

func (s *publishSession) checkDeadline(ctx context.Context) error {
	if ctx.Err() == context.Canceled {
		return errPublishCanceled
	}
	if ctx.Err() != nil || !s.h.now().Before(s.deadline) {
		return errPublishTimeout
	}
	return nil
}
