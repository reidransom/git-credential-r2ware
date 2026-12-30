package main

import (
	"bytes"
	"encoding/json"
	"math"
	"regexp"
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

// Record is one account session. Both short-lived tokens share ExpiresAt.
// Never serialize the whole record outside the keyring.
type Record struct {
	SessionID    string `json:"session_id"`
	RefreshToken string `json:"refresh_token"`
	AccessToken  string `json:"access_token"`
	HostingToken string `json:"hosting_token"`
	ExpiresAt    int64  `json:"expires_at"`
	Name         string `json:"name,omitempty"`
	Email        string `json:"email,omitempty"`
}

// WhoamiResult identifies the account verified by the origin.
type WhoamiResult struct {
	Origin string `json:"origin"`
	Name   string `json:"name"`
	Email  string `json:"email"`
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
	AccessToken  string          `json:"access_token"`
	HostingToken string          `json:"hosting_token"`
	ExpiresAt    json.RawMessage `json:"expires_at"`
	Name         string          `json:"name"`
	Email        string          `json:"email"`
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
	// An old keyring entry can be read for compare-and-replace at sign-in,
	// but never used as a credential or exchanged for new tokens.
	return raw.record()
}

func (rec *Record) sameSignIn(sessionID, refreshToken, email string) bool {
	return rec.SessionID == sessionID && rec.RefreshToken == refreshToken &&
		(rec.Email == "" || rec.Email == email)
}

func parseAccessJSON(data []byte, existing *Record) (*Record, error) {
	raw := recordWire{
		SessionID: existing.SessionID, RefreshToken: existing.RefreshToken,
		accessWire: accessWire{Name: existing.Name, Email: existing.Email},
	}
	if err := json.Unmarshal(data, &raw); err != nil || raw.HostingToken == "" {
		return nil, &CredentialError{Message: "invalid credential payload"}
	}
	if !existing.sameSignIn(raw.SessionID, raw.RefreshToken, raw.Email) {
		return nil, errSessionChanged
	}
	return raw.record()
}

func (raw *recordWire) record() (*Record, error) {
	if !isValidDisplayField(raw.Name) || !isValidDisplayField(raw.Email) {
		return nil, &CredentialError{Message: "invalid credential payload"}
	}
	expiresAt, ok := parseEpochJSON(raw.ExpiresAt)
	if !ok || expiresAt <= 0 {
		return nil, &CredentialError{Message: "invalid credential expiry"}
	}
	rec := &Record{
		SessionID: raw.SessionID, RefreshToken: raw.RefreshToken,
		AccessToken: raw.AccessToken, HostingToken: raw.HostingToken, ExpiresAt: expiresAt,
		Name: raw.Name, Email: raw.Email,
	}
	if !isValidRecord(rec) && !isLegacyRecord(rec) {
		return nil, &CredentialError{Message: "invalid credential payload"}
	}
	return rec, nil
}

func parseWhoamiJSON(origin string, data []byte) (*WhoamiResult, error) {
	var result WhoamiResult
	if err := json.Unmarshal(data, &result); err != nil ||
		result.Name == "" || result.Email == "" ||
		!isValidDisplayField(result.Name) || !isValidDisplayField(result.Email) {
		return nil, &CredentialError{Message: "invalid Git account identity"}
	}
	result.Origin = origin
	return &result, nil
}

func isValidDisplayField(v string) bool {
	return strings.IndexFunc(v, unicode.IsControl) < 0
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

var hostingTokenPattern = regexp.MustCompile(`^host_[A-Za-z0-9_-]{43}$`)

func isValidRecord(rec *Record) bool {
	return validSession(rec) && hostingTokenPattern.MatchString(rec.HostingToken)
}

func isLegacyRecord(rec *Record) bool {
	return validSession(rec) && rec.HostingToken == ""
}

func validSession(rec *Record) bool {
	return rec != nil &&
		isValidToken(rec.SessionID) &&
		isValidToken(rec.RefreshToken) &&
		isValidToken(rec.AccessToken) &&
		!strings.HasPrefix(rec.AccessToken, "host_") &&
		!strings.HasPrefix(rec.RefreshToken, "host_") &&
		rec.AccessToken != rec.RefreshToken &&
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
