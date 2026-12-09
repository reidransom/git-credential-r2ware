//go:build darwin

package main

import (
	"context"
	"io"
	"os/exec"
	"time"
)

const (
	openBinary     = "/usr/bin/open"
	browserTimeout = 30 * time.Second
)

type darwinBrowser struct {
	openBin string
	timeout time.Duration
}

func newDefaultBrowser() Browser {
	return &darwinBrowser{
		openBin: openBinary,
		timeout: browserTimeout,
	}
}

func (b *darwinBrowser) Open(rawURL string) error {
	ctx, cancel := context.WithTimeout(context.Background(), b.timeout)
	defer cancel()

	cmd := exec.CommandContext(ctx, b.openBin, rawURL)
	cmd.Stdin = nil
	cmd.Stdout = io.Discard
	cmd.Stderr = io.Discard
	if err := cmd.Run(); err != nil {
		return &CredentialError{Message: "unable to open sign-in page in browser"}
	}
	return nil
}
