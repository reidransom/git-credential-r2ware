//go:build darwin

package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os/exec"
	"strings"
	"time"
)

const (
	keychainService        = "r2ware-git-credential"
	securityBinary         = "/usr/bin/security"
	keychainTimeout        = 60 * time.Second
	errSecItemNotFoundExit = 44
)

type darwinKeychainStore struct {
	keychainPath string
	securityBin  string
	timeout      time.Duration
}

func newDefaultStore(getenv func(string) string) Store {
	var path string
	if getenv != nil {
		path = strings.TrimSpace(getenv("R2WARE_GIT_KEYCHAIN"))
	}
	return &darwinKeychainStore{
		keychainPath: path,
		securityBin:  securityBinary,
		timeout:      keychainTimeout,
	}
}

func (s *darwinKeychainStore) validateKeychainPath() error {
	if strings.ContainsAny(s.keychainPath, "\r\n\x00") {
		return &CredentialError{Message: "invalid macOS Keychain path"}
	}
	return nil
}

func (s *darwinKeychainStore) Lookup(origin string) (*Record, error) {
	if err := s.validateKeychainPath(); err != nil {
		return nil, err
	}
	args := []string{"find-generic-password", "-s", keychainService, "-a", origin, "-w"}
	if s.keychainPath != "" {
		args = append(args, s.keychainPath)
	}

	ctx, cancel := context.WithTimeout(context.Background(), s.timeout)
	defer cancel()

	var stdout bytes.Buffer
	cmd := exec.CommandContext(ctx, s.securityBin, args...)
	cmd.Stdin = nil
	cmd.Stdout = &stdout
	cmd.Stderr = io.Discard

	if err := cmd.Run(); err != nil {
		if isKeychainItemNotFound(err) {
			return nil, nil
		}
		return nil, &CredentialError{Message: "OS keyring lookup failed"}
	}

	raw := bytes.TrimRight(stdout.Bytes(), "\r\n")
	if len(raw) == 0 {
		return nil, &CredentialError{Message: "invalid stored Git credential"}
	}
	if raw[0] != '{' {
		if decoded, err := hex.DecodeString(string(raw)); err == nil {
			raw = decoded
		}
	}
	return parseRecordJSON(raw)
}

func (s *darwinKeychainStore) Save(origin string, rec *Record) error {
	if err := s.validateKeychainPath(); err != nil {
		return err
	}
	if !isValidRecord(rec) {
		return &CredentialError{Message: "invalid credential payload"}
	}
	payload, err := json.Marshal(rec)
	if err != nil {
		return &CredentialError{Message: "invalid credential payload"}
	}

	// Pass the secret via security -i stdin with -X (hex) so tokens never
	// appear in process argv (ps) and JSON characters require no escaping.
	var script strings.Builder
	script.WriteString("add-generic-password -U -s ")
	script.WriteString(quoteSecurityArg(keychainService))
	script.WriteString(" -a ")
	script.WriteString(quoteSecurityArg(origin))
	script.WriteString(" -X ")
	script.WriteString(hex.EncodeToString(payload))
	if s.keychainPath != "" {
		script.WriteString(" ")
		script.WriteString(quoteSecurityArg(s.keychainPath))
	}
	script.WriteByte('\n')

	ctx, cancel := context.WithTimeout(context.Background(), s.timeout)
	defer cancel()

	cmd := exec.CommandContext(ctx, s.securityBin, "-i")
	cmd.Stdin = strings.NewReader(script.String())
	cmd.Stdout = io.Discard
	cmd.Stderr = io.Discard

	if err := cmd.Run(); err != nil {
		return &CredentialError{Message: "OS keyring save failed"}
	}
	return nil
}

func (s *darwinKeychainStore) Delete(origin string) error {
	if err := s.validateKeychainPath(); err != nil {
		return err
	}
	args := []string{"delete-generic-password", "-s", keychainService, "-a", origin}
	if s.keychainPath != "" {
		args = append(args, s.keychainPath)
	}

	ctx, cancel := context.WithTimeout(context.Background(), s.timeout)
	defer cancel()

	cmd := exec.CommandContext(ctx, s.securityBin, args...)
	cmd.Stdin = nil
	cmd.Stdout = io.Discard
	cmd.Stderr = io.Discard

	if err := cmd.Run(); err != nil {
		if isKeychainItemNotFound(err) {
			return nil
		}
		return &CredentialError{Message: "OS keyring delete failed"}
	}
	return nil
}

func isKeychainItemNotFound(err error) bool {
	var exitErr *exec.ExitError
	return errors.As(err, &exitErr) && exitErr.ExitCode() == errSecItemNotFoundExit
}

func quoteSecurityArg(arg string) string {
	var b strings.Builder
	b.Grow(len(arg) + 2)
	b.WriteByte('"')
	for i := 0; i < len(arg); i++ {
		if arg[i] == '\\' || arg[i] == '"' {
			b.WriteByte('\\')
		}
		b.WriteByte(arg[i])
	}
	b.WriteByte('"')
	return b.String()
}
