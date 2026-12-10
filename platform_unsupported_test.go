//go:build !darwin && !linux && !windows

package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestUnsupportedPlatformDefaultAdapters(t *testing.T) {
	var stdout, stderr bytes.Buffer
	helper := &Helper{
		Store:   newDefaultStore(envMap(map[string]string{})),
		Browser: newDefaultBrowser(),
		Getenv:  envMap(map[string]string{}),
		Stdin:   strings.NewReader("protocol=https\nhost=r2ware.dev\n"),
		Stdout:  &stdout,
		Stderr:  &stderr,
	}

	if code := helper.run([]string{"get"}); code != 1 {
		t.Fatalf("expected exit 1 on unsupported platform, got %d", code)
	}
	want := "r2ware: " + unsupportedPlatformMessage + "\n"
	if stderr.String() != want {
		t.Fatalf("stderr = %q, want %q", stderr.String(), want)
	}
	if err := newDefaultBrowser().Open("https://r2ware.dev/auth/git/approve#ABCD-EFGH"); err == nil || err.Error() != unsupportedPlatformMessage {
		t.Fatalf("unexpected browser error: %v", err)
	}
}
