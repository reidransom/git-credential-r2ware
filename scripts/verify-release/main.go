// Command verify-release checks a directory against the public release asset contract.
package main

import (
	"bufio"
	"crypto/sha256"
	"debug/buildinfo"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
)

const manifestName = "checksums.txt"

type cpu struct {
	name, arch, setting, value string
}

type target struct {
	goos string
	cpu
}

func releaseTargets() map[string]target {
	common := []cpu{
		{"amd64", "amd64", "GOAMD64", "v1"},
		{"amd64-v2", "amd64", "GOAMD64", "v2"},
		{"amd64-v3", "amd64", "GOAMD64", "v3"},
		{"arm64", "arm64", "GOARM64", "v8.0"},
	}
	linux := append(common,
		cpu{"armv5", "arm", "GOARM", "5"},
		cpu{"armv6", "arm", "GOARM", "6"},
		cpu{"armv7", "arm", "GOARM", "7"},
		cpu{"riscv64", "riscv64", "GORISCV64", "rva20u64"},
	)
	targets := make(map[string]target)
	for _, goos := range []string{"linux", "windows", "darwin"} {
		cpus := common
		if goos == "linux" {
			cpus = linux
		}
		for _, c := range cpus {
			name := "git-credential-r2ware-" + goos + "-" + c.name
			if goos == "windows" {
				name += ".exe"
			}
			targets[name] = target{goos, c}
		}
	}
	return targets
}

func checksum(path string, t target) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	info, err := buildinfo.Read(f)
	if err != nil {
		return "", err
	}
	for _, want := range [][2]string{
		{"GOOS", t.goos}, {"GOARCH", t.arch}, {t.setting, t.value},
		{"CGO_ENABLED", "0"}, {"-trimpath", "true"},
	} {
		found := "<missing>"
		for _, s := range info.Settings {
			if s.Key == want[0] {
				found = s.Value
				break
			}
		}
		if found != want[1] {
			return "", fmt.Errorf("expected %s=%s, found %s", want[0], want[1], found)
		}
	}

	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return fmt.Sprintf("%x  %s", h.Sum(nil), filepath.Base(path)), nil
}

func verify(root string) error {
	entries, err := os.ReadDir(root)
	if err != nil {
		return err
	}
	targets := releaseTargets()
	missing := make(map[string]bool, len(targets)+1)
	missing[manifestName] = true
	for name := range targets {
		missing[name] = true
	}
	var unexpected []string
	for _, e := range entries {
		if !missing[e.Name()] {
			unexpected = append(unexpected, e.Name())
		}
		delete(missing, e.Name())
	}
	if len(missing) != 0 || len(unexpected) != 0 {
		var names []string
		for name := range missing {
			names = append(names, name)
		}
		slices.Sort(names)
		return fmt.Errorf("missing: %q; unexpected: %q", names, unexpected)
	}

	lines := make(map[string]bool, len(targets))
	for _, e := range entries {
		if e.Name() == manifestName {
			continue
		}
		line, err := checksum(filepath.Join(root, e.Name()), targets[e.Name()])
		if err != nil {
			return fmt.Errorf("%s: %w", e.Name(), err)
		}
		lines[line] = true
	}
	f, err := os.Open(filepath.Join(root, manifestName))
	if err != nil {
		return err
	}
	defer f.Close()
	mismatch := errors.New("checksums.txt does not match the release binaries")
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := scanner.Text()
		if !lines[line] {
			return mismatch
		}
		delete(lines, line)
	}
	if err := scanner.Err(); err != nil {
		return fmt.Errorf("%s: %w", manifestName, err)
	}
	if len(lines) != 0 {
		return mismatch
	}
	return nil
}

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: verify-release DIRECTORY")
		os.Exit(2)
	}
	if err := verify(os.Args[1]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
