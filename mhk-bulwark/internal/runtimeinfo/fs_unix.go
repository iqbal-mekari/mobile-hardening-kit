//go:build unix

package runtimeinfo

import (
	"bytes"
	"io"
	"os"
	"strings"
	"syscall"
)

func ownedByCurrentUser(fi os.FileInfo) bool {
	st, ok := fi.Sys().(*syscall.Stat_t)
	return ok && int(st.Uid) == os.Geteuid()
}

func openNoFollow(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
}

func bytesReader(b []byte) io.Reader { return bytes.NewReader(b) }

func trimNewline(s string) string { return strings.TrimRight(s, "\r\n") }
