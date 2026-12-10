package main

import (
	"bytes"
	"encoding/json"
	"math"
	"strconv"
	"strings"
	"unicode"
)

const keychainService = "r2ware-git-credential"

// CredentialError is a fixed, safe-to-display diagnostic that never includes
// secrets, HTTP response bodies, or subprocess output.
type CredentialError struct {
	Message string
}

func (e *CredentialError) Error() string {
	return e.Message
}

// Record is the Git credential session payload stored in the OS keyring.
type Record struct {
	SessionID    string `json:"session_id"`
	RefreshToken string `json:"refresh_token"`
	AccessToken  string `json:"access_token"`
	ExpiresAt    int64  `json:"expires_at"`
	Name         string `json:"name,omitempty"`
	Email        string `json:"email,omitempty"`
	Scope        string `json:"scope,omitempty"`
}

// WhoamiResult identifies the account verified by the origin.
type WhoamiResult struct {
	Origin string `json:"origin"`
	Name   string `json:"name"`
	Email  string `json:"email"`
	Scope  string `json:"scope"`
}

// Store persists per-origin Git credential sessions in an OS keyring backend.
type Store interface {
	Lookup(origin string) (*Record, error)
	Save(origin string, rec *Record) error
	Delete(origin string) error
}

// Browser opens an approval URL in the user's interactive web browser.
type Browser interface {
	Open(rawURL string) error
}

type recordWire struct {
	accessWire
	SessionID    string `json:"session_id"`
	RefreshToken string `json:"refresh_token"`
}

type accessWire struct {
	AccessToken string          `json:"access_token"`
	ExpiresAt   json.RawMessage `json:"expires_at"`
	Name        string          `json:"name"`
	Email       string          `json:"email"`
	Scope       string          `json:"scope"`
}

type deviceWire struct {
	DeviceCode *string `json:"device_code"`
	UserCode   *string `json:"user_code"`
}

func parseRecordJSON(data []byte) (*Record, error) {
	var raw recordWire
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, &CredentialError{Message: "invalid credential payload"}
	}
	if !isValidToken(raw.SessionID) || !isValidToken(raw.RefreshToken) {
		return nil, &CredentialError{Message: "invalid credential payload"}
	}
	return raw.record(raw.SessionID, raw.RefreshToken)
}

func parseAccessJSON(data []byte, existing *Record) (*Record, error) {
	// Older servers omit metadata. Only explicitly supplied values replace it.
	raw := accessWire{Name: existing.Name, Email: existing.Email, Scope: existing.Scope}
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, &CredentialError{Message: "invalid credential payload"}
	}
	return raw.record(existing.SessionID, existing.RefreshToken)
}

func (raw *accessWire) record(sessionID, refreshToken string) (*Record, error) {
	if !isValidToken(raw.AccessToken) || len(raw.ExpiresAt) == 0 ||
		!isValidDisplayField(raw.Name) || !isValidDisplayField(raw.Email) ||
		(raw.Scope != "" && !isValidScope(raw.Scope)) {
		return nil, &CredentialError{Message: "invalid credential payload"}
	}
	expiresAt, ok := parseEpochJSON(raw.ExpiresAt)
	if !ok || expiresAt <= 0 {
		return nil, &CredentialError{Message: "invalid credential expiry"}
	}
	return &Record{
		SessionID: sessionID, RefreshToken: refreshToken,
		AccessToken: raw.AccessToken, ExpiresAt: expiresAt,
		Name: raw.Name, Email: raw.Email, Scope: raw.Scope,
	}, nil
}

func parseWhoamiJSON(origin string, data []byte) (*WhoamiResult, error) {
	var result WhoamiResult
	if err := json.Unmarshal(data, &result); err != nil ||
		result.Name == "" || result.Email == "" || !isValidScope(result.Scope) ||
		!isValidDisplayField(result.Name) || !isValidDisplayField(result.Email) {
		return nil, &CredentialError{Message: "invalid Git account identity"}
	}
	result.Origin = origin
	return &result, nil
}

func isValidDisplayField(v string) bool {
	return strings.IndexFunc(v, unicode.IsControl) < 0
}

func isValidScope(v string) bool {
	return v == "preview" || v == "publish"
}

func parseDeviceJSON(data []byte) (string, string, error) {
	var raw deviceWire
	if err := json.Unmarshal(data, &raw); err != nil {
		return "", "", &CredentialError{Message: "invalid sign-in challenge"}
	}
	if raw.DeviceCode == nil || raw.UserCode == nil {
		return "", "", &CredentialError{Message: "invalid sign-in challenge"}
	}
	if !isValidToken(*raw.DeviceCode) {
		return "", "", &CredentialError{Message: "invalid sign-in challenge"}
	}
	if !isValidUserCode(*raw.UserCode) {
		return "", "", &CredentialError{Message: "invalid approval code"}
	}
	return *raw.DeviceCode, *raw.UserCode, nil
}

func isValidRecord(rec *Record) bool {
	return rec != nil &&
		isValidToken(rec.SessionID) &&
		isValidToken(rec.RefreshToken) &&
		isValidToken(rec.AccessToken) &&
		rec.ExpiresAt > 0
}

func isValidToken(v string) bool {
	if len(v) == 0 {
		return false
	}
	for i := 0; i < len(v); i++ {
		if v[i] < 0x20 || v[i] > 0x7e {
			return false
		}
	}
	return true
}

func isValidUserCode(v string) bool {
	if len(v) == 0 || len(v) > 64 {
		return false
	}
	for i := 0; i < len(v); i++ {
		c := v[i]
		isAlphaNum := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
		if !isAlphaNum && c != '-' {
			return false
		}
	}
	return true
}

func parseEpochJSON(raw json.RawMessage) (int64, bool) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] < '0' || trimmed[0] > '9' {
		return 0, false
	}
	s := string(trimmed)
	if i, err := strconv.ParseInt(s, 10, 64); err == nil {
		return i, i > 0
	}
	f, err := strconv.ParseFloat(s, 64)
	if err != nil || math.IsNaN(f) || math.IsInf(f, 0) || f <= 0 || f > float64(math.MaxInt64) {
		return 0, false
	}
	return int64(f), true
}
