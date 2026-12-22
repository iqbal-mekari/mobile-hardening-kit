//go:build !unix

package runtimeinfo

import (
	"bytes"
	"io"
	"os"
	"strings"
)

// Non-unix hosts have no uid/O_NOFOLLOW; Lstat checks in the caller still
// reject symlinks and non-regular files.
func ownedByCurrentUser(os.FileInfo) bool { return true }

func openNoFollow(path string) (*os.File, error) { return os.Open(path) }

func bytesReader(b []byte) io.Reader { return bytes.NewReader(b) }

func trimNewline(s string) string { return strings.TrimRight(s, "\r\n") }
