//go:build linux || darwin

package main

import (
	"os"
	"os/user"
	"path/filepath"

	"golang.org/x/sys/unix"
)

func userSessionLockDirectory() (string, error) {
	// The OS user's home is stable across Git shells with different XDG or TMP settings.
	u, err := user.Current()
	if err != nil || !filepath.IsAbs(u.HomeDir) {
		return "", errSessionLock
	}
	return filepath.Join(u.HomeDir, ".r2ware-git-credential-locks"), nil
}

func acquireSessionLock(dir, name string) (func(), error) {
	d, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	defer unix.Close(d)
	var stat unix.Stat_t
	if err := unix.Fstat(d, &stat); err != nil || stat.Uid != uint32(os.Geteuid()) || stat.Mode&0077 != 0 {
		return nil, errSessionLock
	}
	fd, err := unix.Openat(d, name, unix.O_RDWR|unix.O_CREAT|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0600)
	if err != nil {
		return nil, err
	}
	if err := unix.Fstat(fd, &stat); err != nil || stat.Mode&unix.S_IFMT != unix.S_IFREG ||
		stat.Uid != uint32(os.Geteuid()) || stat.Mode&0077 != 0 {
		unix.Close(fd)
		return nil, errSessionLock
	}
	for {
		err = unix.Flock(fd, unix.LOCK_EX)
		if err != unix.EINTR {
			break
		}
	}
	if err != nil {
		unix.Close(fd)
		return nil, err
	}
	return func() { unix.Close(fd) }, nil
}
