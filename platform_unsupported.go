//go:build !darwin && !linux && !windows

package main

const unsupportedPlatformMessage = "git-credential-r2ware is not supported on this platform"

type unsupportedStore struct{}

func newDefaultStore(func(string) string) Store {
	return unsupportedStore{}
}

func (unsupportedStore) Lookup(string) (*Record, error) {
	return nil, &CredentialError{Message: unsupportedPlatformMessage}
}

func (unsupportedStore) Save(string, *Record) error {
	return &CredentialError{Message: unsupportedPlatformMessage}
}

func (unsupportedStore) Delete(string) error {
	return &CredentialError{Message: unsupportedPlatformMessage}
}

type unsupportedBrowser struct{}

func newDefaultBrowser() Browser {
	return unsupportedBrowser{}
}

func (unsupportedBrowser) Open(string) error {
	return &CredentialError{Message: unsupportedPlatformMessage}
}
