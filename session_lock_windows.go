package main

import (
	"os"
	"path/filepath"

	"golang.org/x/sys/windows"
)

func userSessionLockDirectory() (string, error) {
	// LocalAppData is private to the current user and shared across their logons.
	dir, err := windows.KnownFolderPath(windows.FOLDERID_LocalAppData, windows.KF_FLAG_CREATE)
	if err != nil {
		return "", errSessionLock
	}
	return filepath.Join(dir, "r2ware-git-credential-locks"), nil
}

func acquireSessionLock(dir, name string) (func(), error) {
	file, err := os.OpenFile(filepath.Join(dir, name), os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	handle := windows.Handle(file.Fd())
	var offset windows.Overlapped
	// Lock the first byte. The file stays empty; ranges can extend past EOF.
	if err := windows.LockFileEx(handle, windows.LOCKFILE_EXCLUSIVE_LOCK, 0, 1, 0, &offset); err != nil {
		file.Close()
		return nil, err
	}
	return func() {
		windows.UnlockFileEx(handle, 0, 1, 0, &offset)
		file.Close()
	}, nil
}
