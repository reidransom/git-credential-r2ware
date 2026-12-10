package main

import (
	"bytes"
	"encoding/json"
	"math"
	"strconv"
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
	SessionID    *string         `json:"session_id"`
	RefreshToken *string         `json:"refresh_token"`
	AccessToken  *string         `json:"access_token"`
	ExpiresAt    json.RawMessage `json:"expires_at"`
}

type accessWire struct {
	AccessToken *string         `json:"access_token"`
	ExpiresAt   json.RawMessage `json:"expires_at"`
}

type deviceWire struct {
	DeviceCode *string `json:"device_code"`
	UserCode   *string `json:"user_code"`
}

func decodeJSONStrict(data []byte, dst any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	if err := dec.Decode(dst); err != nil {
		return err
	}
	return nil
}

func parseRecordJSON(data []byte) (*Record, error) {
	var raw recordWire
	if err := decodeJSONStrict(data, &raw); err != nil {
		return nil, &CredentialError{Message: "invalid credential payload"}
	}
	if raw.SessionID == nil || raw.RefreshToken == nil || raw.AccessToken == nil || len(raw.ExpiresAt) == 0 {
		return nil, &CredentialError{Message: "invalid credential payload"}
	}
	expiresAt, ok := parseEpochJSON(raw.ExpiresAt)
	if !ok {
		return nil, &CredentialError{Message: "invalid credential expiry"}
	}
	rec := &Record{
		SessionID:    *raw.SessionID,
		RefreshToken: *raw.RefreshToken,
		AccessToken:  *raw.AccessToken,
		ExpiresAt:    expiresAt,
	}
	if !isValidRecord(rec) {
		return nil, &CredentialError{Message: "invalid credential payload"}
	}
	return rec, nil
}

func parseAccessJSON(data []byte) (string, int64, error) {
	var raw accessWire
	if err := decodeJSONStrict(data, &raw); err != nil {
		return "", 0, &CredentialError{Message: "invalid credential payload"}
	}
	if raw.AccessToken == nil || len(raw.ExpiresAt) == 0 {
		return "", 0, &CredentialError{Message: "invalid credential payload"}
	}
	if !isValidToken(*raw.AccessToken) {
		return "", 0, &CredentialError{Message: "invalid credential payload"}
	}
	expiresAt, ok := parseEpochJSON(raw.ExpiresAt)
	if !ok {
		return "", 0, &CredentialError{Message: "invalid credential expiry"}
	}
	return *raw.AccessToken, expiresAt, nil
}

func parseDeviceJSON(data []byte) (string, string, error) {
	var raw deviceWire
	if err := decodeJSONStrict(data, &raw); err != nil {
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
