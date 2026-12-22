//go:build darwin || linux

package store

import (
	"os"

	"golang.org/x/sys/unix"
)

func acquireWorkspaceLock(path string) (*os.File, error) {
	fd, err := unix.Open(path, unix.O_CREAT|unix.O_RDWR|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0600)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), path)
	fail := func(err error) (*os.File, error) {
		_ = f.Close()
		return nil, err
	}
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return fail(err)
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG || st.Nlink != 1 || st.Mode&07777 != 0600 {
		return fail(ErrUnsafePath)
	}
	if err := unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB); err != nil {
		return fail(err)
	}
	var pathStat unix.Stat_t
	if err := unix.Lstat(path, &pathStat); err != nil {
		return fail(err)
	}
	if pathStat.Dev != st.Dev || pathStat.Ino != st.Ino || pathStat.Nlink != 1 || pathStat.Mode&unix.S_IFMT != unix.S_IFREG || pathStat.Mode&07777 != 0600 {
		return fail(ErrUnsafePath)
	}
	return f, nil
}
