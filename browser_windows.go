package main

import "golang.org/x/sys/windows"

type windowsBrowser struct {
	execute func(windows.Handle, *uint16, *uint16, *uint16, *uint16, int32) error
}

func newDefaultBrowser() Browser { return windowsBrowser{execute: windows.ShellExecute} }

func (b windowsBrowser) Open(rawURL string) error {
	url, err := windows.UTF16PtrFromString(rawURL)
	if err == nil {
		// A nil verb uses the registered URL association's default action.
		err = b.execute(0, nil, url, nil, nil, windows.SW_SHOWNORMAL)
	}
	if err != nil {
		return &CredentialError{Message: "unable to open sign-in page in browser"}
	}
	return nil
}
