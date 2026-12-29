package main

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestLinuxBrowser(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("PATH", dir)
	opener := filepath.Join(dir, "xdg-open")
	args := filepath.Join(dir, "args")
	t.Setenv("ARGS_FILE", args)
	url := "https://example.test/approve?value=a b&literal=$(false)#user-code"
	checkFailure := func(err error) {
		t.Helper()
		if err == nil || err.Error() != "unable to open sign-in page in browser" {
			t.Fatalf("unexpected browser diagnostic: %v", err)
		}
	}
	browser := newDefaultBrowser()
	checkFailure(browser.Open(url)) // xdg-open not installed
	if err := os.WriteFile(opener, []byte("#!/bin/sh\nprintf '%s\\0' \"$@\" > \"$ARGS_FILE\"\n"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := browser.Open(url); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(args)
	if err != nil || string(got) != url+"\x00" {
		t.Fatalf("opener argv = %q, error = %v", got, err)
	}
	if err := os.WriteFile(opener, []byte("#!/bin/sh\nexec /bin/sleep 30\n"), 0700); err != nil {
		t.Fatal(err)
	}
	checkFailure(commandBrowser{openBin: opener, timeout: 50 * time.Millisecond}.Open(url))
}

func TestLinuxSecretService(t *testing.T) {
	if os.Args[len(os.Args)-1] == "isolated-secret-service" {
		exerciseSecretService(t)
		return
	}
	for _, tool := range []string{"dbus-run-session", "gnome-keyring-daemon", "gdbus"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("real keyring integration requires %s", tool)
		}
	}
	// No service directories: this bus cannot auto-activate a provider before
	// the failure checks. Never inherit the user's home, display or keyring.
	home := t.TempDir()
	config := filepath.Join(home, "bus.conf")
	const busConfig = `<busconfig><type>session</type><listen>unix:tmpdir=/tmp</listen><policy context="default"><allow send_destination="*"/><allow receive_sender="*"/><allow own="*"/></policy></busconfig>`
	if err := os.WriteFile(config, []byte(busConfig), 0600); err != nil {
		t.Fatal(err)
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "dbus-run-session", "--config-file="+config, "--", self, "-test.run=^TestLinuxSecretService$", "-test.timeout=15s", "--", "isolated-secret-service")
	cmd.Env = []string{"HOME=" + home, "XDG_RUNTIME_DIR=" + home, "PATH=" + os.Getenv("PATH")}
	cmd.WaitDelay = time.Second
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("disposable Secret Service: %v\n%s", err, output)
	}
}

func exerciseSecretService(t *testing.T) {
	const origin = "https://example.invalid"
	const other = "https://example.invalid:8443"
	store := newDefaultStore(os.Getenv)
	a := Record{SessionID: "test-session", RefreshToken: "test-refresh", AccessToken: "test-access", HostingToken: testHostingToken, ExpiresAt: 1800000000}
	b := a
	b.AccessToken = "test-other"
	wantFailure := func(t *testing.T, err error) {
		t.Helper()
		if err == nil || err.Error() != "OS keyring operation failed" {
			t.Fatalf("expected fixed keyring diagnostic, got %v", err)
		}
	}
	checkUnavailable := func(t *testing.T) {
		t.Helper()
		rec, err := store.Lookup(origin)
		if rec != nil {
			t.Fatal("unavailable keyring returned a credential")
		}
		wantFailure(t, err)
		wantFailure(t, store.Save(origin, &a))
		wantFailure(t, store.Delete(origin))
	}
	t.Run("no_bus", func(t *testing.T) {
		t.Setenv("DBUS_SESSION_BUS_ADDRESS", "unix:path="+filepath.Join(os.Getenv("HOME"), "missing"))
		checkUnavailable(t)
	})
	if !t.Run("no_provider", checkUnavailable) {
		t.FailNow()
	}

	cmd := exec.Command("gnome-keyring-daemon", "--unlock", "--components=secrets")
	cmd.Stdin = strings.NewReader("disposable password")
	if err := cmd.Run(); err != nil {
		t.Fatalf("starting isolated keyring: %v", err)
	}
	if err := exec.Command("gdbus", "wait", "--session", "--timeout=5", "org.freedesktop.secrets").Run(); err != nil {
		t.Fatalf("waiting for isolated keyring: %v", err)
	}
	lookup := func(origin string, want *Record) {
		t.Helper()
		got, err := store.Lookup(origin)
		if err != nil || (got == nil) != (want == nil) || (got != nil && *got != *want) {
			t.Fatalf("lookup mismatch for %s (error: %v)", origin, err)
		}
	}
	save := func(origin string, rec *Record) {
		t.Helper()
		if err := store.Save(origin, rec); err != nil {
			t.Fatal(err)
		}
	}
	lookup(origin, nil)
	save(origin, &a)
	save(other, &b)
	lookup(origin, &a)
	a.AccessToken = "test-replaced"
	save(origin, &a)
	lookup(origin, &a)
	lookup(other, &b)
	for range 2 {
		if err := store.Delete(origin); err != nil {
			t.Fatal(err)
		}
		lookup(origin, nil)
	}
	lookup(other, &b)
	lock := exec.Command("gdbus", "call", "--session", "--dest", "org.freedesktop.secrets", "--object-path", "/org/freedesktop/secrets", "--method", "org.freedesktop.Secret.Service.Lock", "['/org/freedesktop/secrets/aliases/default']")
	if output, err := lock.CombinedOutput(); err != nil {
		t.Fatalf("locking test collection: %v\n%s", err, output)
	}
	t.Run("locked_provider", checkUnavailable)
}
