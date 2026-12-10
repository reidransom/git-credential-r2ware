//go:build darwin || linux

package main

import (
	"context"
	"os/exec"
	"runtime"
	"time"
)

const browserTimeout = 30 * time.Second

type commandBrowser struct {
	openBin string
	timeout time.Duration
}

func newDefaultBrowser() Browser {
	bin := "xdg-open"
	if runtime.GOOS == "darwin" {
		bin = "/usr/bin/open"
	}
	return commandBrowser{openBin: bin, timeout: browserTimeout}
}

func (b commandBrowser) Open(rawURL string) error {
	ctx, cancel := context.WithTimeout(context.Background(), b.timeout)
	defer cancel()

	cmd := exec.CommandContext(ctx, b.openBin, rawURL)
	if err := cmd.Run(); err != nil {
		return &CredentialError{Message: "unable to open sign-in page in browser"}
	}
	return nil
}
