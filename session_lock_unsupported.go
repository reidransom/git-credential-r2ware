//go:build !darwin && !linux && !windows

package main

func userSessionLockDirectory() (string, error) {
	return "", &CredentialError{Message: unsupportedPlatformMessage}
}

func acquireSessionLock(string, string) (func(), error) {
	return nil, &CredentialError{Message: unsupportedPlatformMessage}
}
