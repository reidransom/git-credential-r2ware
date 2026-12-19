package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
)

var errTaskUnknown = &CredentialError{Message: "task exchange outcome unknown"}

func (h *Helper) taskExchange(command string, args []string) error {
	if len(args) != 2 || args[0] != "--json" {
		return &CredentialError{Message: "usage: git-credential-r2ware " + command + " --json <origin>"}
	}
	origin, err := h.commandOrigin(args[1:])
	if err != nil || origin.scheme != "https" {
		return &CredentialError{Message: "invalid HTTPS Git origin"}
	}
	confirm := command == "confirm-task"
	raw, err := io.ReadAll(io.LimitReader(h.stdin(), maxStdinBytes+1))
	maxLifetime, ok := validateTaskRequest(raw, confirm)
	if err != nil || !ok {
		return &CredentialError{Message: "invalid task request"}
	}
	initial, err := h.lookupSnapshot(origin.url)
	if err != nil {
		return err
	}
	if initial == nil {
		return &CredentialError{Message: "not signed in"}
	}
	if !isValidRecord(initial) {
		return &CredentialError{Message: "invalid stored Git credential"}
	}

	s := publishSession{h: h, origin: origin.url, rec: initial}
	status, body, err := s.postTask(raw, confirm)
	if err != nil {
		return err
	}
	if status >= 400 && status < 500 && status != http.StatusRequestTimeout {
		return &CredentialError{Message: "task exchange denied"}
	}
	if confirm {
		if status != http.StatusNoContent || len(body) != 0 {
			return errTaskUnknown
		}
		return nil
	}
	if status != http.StatusOK {
		return errTaskUnknown
	}
	reply, ok := parseTaskReply(body, h.now(), maxLifetime)
	if !ok {
		return errTaskUnknown
	}
	// Never forward an echoed Git credential, including the pre-refresh bearer.
	for _, secret := range []string{initial.AccessToken, s.rec.AccessToken, initial.RefreshToken, initial.SessionID} {
		if reply.Token == secret || reply.GrantID == secret {
			return errTaskUnknown
		}
	}
	if err := json.NewEncoder(h.stdout()).Encode(reply); err != nil {
		return errTaskUnknown
	}
	return nil
}

func (s *publishSession) postTask(raw json.RawMessage, confirm bool) (int, []byte, error) {
	endpoint := s.origin + "/auth/git/task-token"
	if confirm {
		endpoint += "/confirm"
	}
	ctx, cancel := context.WithTimeout(context.Background(), defaultHTTPTimeout)
	defer cancel()
	status, body, err := s.withAccess(ctx, func(token string) (int, []byte, error) {
		status, body, err := s.h.postJSONWithToken(ctx, endpoint, token, raw)
		if err != nil {
			return 0, nil, errTaskUnknown
		}
		// Issuance can spend an approval even if we never see the reply.
		// Only Dash's explicit bearer rejection permits another attempt.
		if status == http.StatusUnauthorized {
			var code string
			if !publishObject(body, map[string]any{"error": &code}) || code != "unauthorized" {
				return 0, nil, errTaskUnknown
			}
		}
		return status, body, nil
	})
	if err == nil {
		err = s.h.withSnapshot(s.origin, s.rec, nil)
	}
	// Avoid suggesting a retry when the approval may already be spent.
	switch err {
	case errSessionChanged:
		err = &CredentialError{Message: "Git session changed"}
	case errSessionInvalid:
		err = &CredentialError{Message: "not signed in"}
	}
	return status, body, err
}
