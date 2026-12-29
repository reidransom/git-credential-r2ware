// Command smoke-release installs a loopback release via mise and exercises Git's native credential store.
package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"syscall"
	"time"
)

const (
	tool           = "git-credential-r2ware"
	repo           = "reidransom/" + tool
	releases       = "/repos/" + repo + "/releases"
	commandTimeout = 90 * time.Second
	hostingSecret  = "host_0123456789012345678901234567890123456789_-a"
)

type fixture struct {
	*httptest.Server
	sessions atomic.Int32
}

func serveRelease(dist string) (*fixture, error) {
	entries, err := os.ReadDir(dist)
	if err != nil {
		return nil, err
	}
	mux := http.NewServeMux()
	f := &fixture{Server: httptest.NewServer(mux)}
	// Optimized assets come first so that picking the first match fails the test.
	assets := make([]map[string]string, 0, len(entries))
	for i := len(entries) - 1; i >= 0; i-- {
		name := entries[i].Name()
		url := f.URL + "/assets/" + name
		assets = append(assets, map[string]string{"name": name, "url": url, "browser_download_url": url})
	}
	mux.HandleFunc("GET /assets/{name}", func(w http.ResponseWriter, r *http.Request) {
		name := r.PathValue("name")
		if filepath.Base(name) != name || !filepath.IsLocal(name) || name == "." {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		http.ServeFile(w, r, filepath.Join(dist, name))
	})
	release := map[string]any{
		"tag_name": "v1.0.0", "draft": false, "prerelease": false,
		"created_at": "2020-01-01T00:00:00Z", "assets": assets,
	}
	reply := func(w http.ResponseWriter, body any) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(body)
	}
	mux.HandleFunc("GET "+releases, func(w http.ResponseWriter, r *http.Request) { reply(w, []any{release}) })
	for _, path := range []string{"/latest", "/tags/v1.0.0"} {
		mux.HandleFunc("GET "+releases+path, func(w http.ResponseWriter, r *http.Request) { reply(w, release) })
	}
	mux.HandleFunc("POST /auth/git/device", func(w http.ResponseWriter, r *http.Request) {
		reply(w, map[string]string{"device_code": "gitd_device123", "user_code": "ABCD-EFGH"})
	})
	mux.HandleFunc("POST /auth/git/token", func(w http.ResponseWriter, r *http.Request) {
		reply(w, map[string]any{
			"session_id": "sess_test", "refresh_token": "gitr_test",
			"hosting_token": hostingSecret, "name": "Test", "email": "test@example.org",
			"access_token": fmt.Sprintf("gitat_test%d", f.sessions.Add(1)), "expires_at": time.Now().Add(10 * time.Minute).Unix(),
		})
	})
	mux.HandleFunc("GET /auth/git/whoami", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != fmt.Sprintf("Bearer gitat_test%d", f.sessions.Load()) {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		reply(w, map[string]string{"name": "Test", "email": "test@example.org"})
	})
	return f, nil
}

type sandbox struct {
	ctx context.Context
	dir string
	env []string
}

func newSandbox(ctx context.Context, dir string) *sandbox {
	s := &sandbox{ctx: ctx, dir: dir}
	for _, entry := range os.Environ() {
		key, _, _ := strings.Cut(entry, "=")
		if runtime.GOOS == "windows" {
			key = strings.ToUpper(key)
		}
		if strings.HasPrefix(key, "MISE_") || strings.HasPrefix(key, "GIT_") || strings.HasPrefix(key, "R2WARE_GIT_") ||
			strings.HasPrefix(key, "GNOME_KEYRING_") || strings.HasPrefix(key, "DBUS_") ||
			key == "DISPLAY" || key == "GH_TOKEN" || key == "GITHUB_TOKEN" {
			continue
		}
		s.env = append(s.env, entry)
	}
	for _, key := range []string{"CACHE", "CONFIG", "DATA", "STATE"} {
		s.env = append(s.env, "MISE_"+key+"_DIR="+filepath.Join(dir, strings.ToLower(key)))
	}
	s.env = append(s.env, "MISE_GLOBAL_CONFIG_FILE="+filepath.Join(dir, "config", "config.toml"))
	return s
}

func (s *sandbox) invoke(input string, output io.Writer, name string, args ...string) error {
	ctx, cancel := context.WithTimeout(s.ctx, commandTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Dir, cmd.Env = s.dir, s.env
	cmd.Stdin, cmd.Stdout, cmd.Stderr = strings.NewReader(input), output, os.Stderr
	cmd.WaitDelay = time.Second
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("%s: %w", cmd, errors.Join(err, ctx.Err()))
	}
	return nil
}

func (s *sandbox) run(name string, args ...string) error {
	return s.invoke("", os.Stdout, name, args...)
}

// A canceled smoke run must still remove its native credentials.
func (s sandbox) cleanup(err *error, name string, args ...string) {
	s.ctx = context.WithoutCancel(s.ctx)
	*err = errors.Join(*err, s.run(name, args...))
}

func (s *sandbox) output(input, name string, args ...string) (string, error) {
	var b strings.Builder
	err := s.invoke(input, &b, name, args...)
	return b.String(), err
}

// Start a bus for this temporary home; never unlock the user's keyring.
func (s *sandbox) startBus() (func(), error) {
	s.env = append(s.env, "HOME="+s.dir, "XDG_RUNTIME_DIR="+s.dir,
		"XDG_DATA_HOME="+filepath.Join(s.dir, "share"), "XDG_CONFIG_HOME="+filepath.Join(s.dir, "config"))
	bus := exec.Command("dbus-daemon", "--session", "--nofork", "--print-address=1")
	bus.Dir, bus.Env, bus.Stderr = s.dir, s.env, os.Stderr
	stdout, err := bus.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := bus.Start(); err != nil {
		return nil, err
	}
	kill := func() { _ = bus.Process.Kill() }
	stop := func() { kill(); _ = bus.Wait() }
	startup, cancel := context.WithTimeout(s.ctx, commandTimeout)
	defer cancel()
	stopTimer := context.AfterFunc(startup, kill)
	addr, err := bufio.NewReader(stdout).ReadString('\n')
	stopTimer()
	if err != nil || strings.TrimSpace(addr) == "" {
		stop()
		return nil, errors.Join(errors.New("private session bus did not start"), err)
	}
	s.env = append(s.env, "DBUS_SESSION_BUS_ADDRESS="+strings.TrimSpace(addr))
	return stop, nil
}

func digest(path string) ([]byte, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	h := sha256.New()
	if _, err := io.Copy(h, file); err != nil {
		return nil, err
	}
	return h.Sum(nil), nil
}

func (s *sandbox) install(origin, dist string) (string, error) {
	// Redirect only the API. No matching or rename options: exercise real mise defaults.
	if err := s.run("mise", "use", "-g", "github:"+repo+"[api_url="+origin+"]"); err != nil {
		return "", err
	}
	output, err := s.output("", "mise", "which", tool)
	if err != nil {
		return "", err
	}
	exe := strings.TrimSpace(output)
	if !filepath.IsAbs(exe) {
		exe = filepath.Join(s.dir, exe)
	}
	exe, err = filepath.EvalSymlinks(exe)
	if err != nil {
		return "", err
	}
	suffix := ""
	if runtime.GOOS == "windows" {
		suffix = ".exe"
	}
	baseline := tool + "-" + runtime.GOOS + "-" + runtime.GOARCH + suffix
	rel, err := filepath.Rel(s.dir, exe)
	if err != nil || !filepath.IsLocal(rel) || filepath.Base(exe) != tool+suffix {
		return "", fmt.Errorf("expected %s inside %s, got %s", tool+suffix, s.dir, exe)
	}
	want, err := digest(filepath.Join(dist, baseline))
	if err != nil {
		return "", err
	}
	got, err := digest(exe)
	if err != nil {
		return "", err
	}
	if !bytes.Equal(got, want) {
		return "", fmt.Errorf("mise did not install %s as %s", baseline, tool+suffix)
	}
	return exe, nil
}

func (s *sandbox) smoke(dist string) (err error) {
	switch runtime.GOOS {
	case "linux":
		stop, err := s.startBus()
		if err != nil {
			return err
		}
		defer stop()
		if err := s.invoke("disposable", os.Stdout, "gnome-keyring-daemon", "--unlock", "--components=secrets"); err != nil {
			return err
		}
		if err := s.run("gdbus", "wait", "--session", "--timeout=5", "org.freedesktop.secrets"); err != nil {
			return err
		}
	case "darwin":
		keychain := filepath.Join(s.dir, "smoke.keychain-db")
		if err := s.run("security", "create-keychain", "-p", "disposable", keychain); err != nil {
			return err
		}
		defer s.cleanup(&err, "security", "delete-keychain", keychain)
		if err := s.run("security", "unlock-keychain", "-p", "disposable", keychain); err != nil {
			return err
		}
		s.env = append(s.env, "R2WARE_GIT_KEYCHAIN="+keychain)
	}

	f, err := serveRelease(dist)
	if err != nil {
		return err
	}
	defer f.Close()
	exe, err := s.install(f.URL, dist)
	if err != nil {
		return err
	}
	s.env = append(s.env, "PATH="+filepath.Dir(exe)+string(os.PathListSeparator)+os.Getenv("PATH"),
		"R2WARE_GIT_ORIGIN="+f.URL, "R2WARE_GIT_NO_BROWSER=1", "GIT_TERMINAL_PROMPT=0",
		"GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL="+filepath.Join(s.dir, "gitconfig"))
	if err := s.run("git", "config", "--global", "credential."+f.URL+".helper", "r2ware"); err != nil {
		return err
	}

	fill := func(n int32) (string, error) {
		result, err := s.output("url="+f.URL+"\n\n", "git", "credential", "fill")
		if err != nil {
			return "", err
		}
		if strings.Contains(result, hostingSecret) || strings.Contains(result, "gitr_test") {
			return "", errors.New("Git received a non-Git credential")
		}
		password := fmt.Sprintf("password=gitat_test%d", n)
		for line := range strings.SplitSeq(result, "\n") {
			if strings.TrimSuffix(line, "\r") == password && f.sessions.Load() == n {
				return result, nil
			}
		}
		return "", fmt.Errorf("expected device login %d and its Git credential, got %d logins", n, f.sessions.Load())
	}
	defer s.cleanup(&err, exe, "sign-out", f.URL)
	if _, err := fill(1); err != nil {
		return err
	}
	cached, err := fill(1) // A separate helper process must read the native store.
	if err != nil {
		return err
	}
	receipt, err := s.output("", exe, "sign-in", "--json", f.URL)
	if err != nil || strings.TrimSpace(receipt) != `{"signed_in":true}` {
		return errors.New("unexpected sign-in receipt")
	}
	account, err := s.output("", exe, "whoami", "--json", f.URL)
	var identity map[string]string
	if err != nil || json.Unmarshal([]byte(account), &identity) != nil || len(identity) != 3 ||
		identity["origin"] != f.URL || identity["name"] != "Test" || identity["email"] != "test@example.org" {
		return errors.New("unexpected account identity")
	}
	private, err := s.output("", exe, "hosting-token", f.URL)
	var credential map[string]any
	if err != nil || json.Unmarshal([]byte(private), &credential) != nil || len(credential) != 5 ||
		credential["origin"] != f.URL || credential["token"] != hostingSecret || credential["name"] != identity["name"] || credential["email"] != identity["email"] {
		return errors.New("unexpected hosting credential")
	}
	if expiry, ok := credential["expires_at"].(float64); !ok || int64(expiry) <= time.Now().Unix() {
		return errors.New("invalid hosting expiry")
	}
	if err := s.invoke(cached, os.Stdout, "git", "credential", "reject"); err != nil {
		return err
	}
	_, err = fill(2) // Reject removed the entry.
	return err
}

func run(dist string) (err error) {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	dist, err = filepath.Abs(dist)
	if err != nil {
		return err
	}
	tempRoot, err := filepath.Abs(os.TempDir())
	if err != nil {
		return err
	}
	tmp, err := os.MkdirTemp(tempRoot, "smoke-release-*")
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, os.RemoveAll(tmp)) }()
	dir, err := filepath.EvalSymlinks(tmp)
	if err != nil {
		return err
	}
	return newSandbox(ctx, dir).smoke(dist)
}

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: smoke-release DIST")
		os.Exit(2)
	}
	if err := run(os.Args[1]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
