package engines

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
)

func containedRegularFile(root, relative string) (string, error) {
	if !filepath.IsAbs(root) {
		return "", errors.New("invalid extracted root")
	}
	rel := filepath.Clean(filepath.FromSlash(relative))
	if rel == "" || rel == "." || filepath.IsAbs(rel) || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", errors.New("invalid extracted path")
	}
	rootInfo, err := os.Lstat(root)
	if err != nil || !rootInfo.IsDir() || rootInfo.Mode()&os.ModeSymlink != 0 {
		return "", errors.New("invalid extracted root")
	}
	current := root
	parts := strings.Split(rel, string(filepath.Separator))
	for i, part := range parts {
		if part == "" || part == "." || part == ".." {
			return "", errors.New("invalid extracted path")
		}
		current = filepath.Join(current, part)
		info, err := os.Lstat(current)
		if err != nil || info.Mode()&os.ModeSymlink != 0 {
			return "", errors.New("invalid extracted path")
		}
		if i < len(parts)-1 {
			if !info.IsDir() {
				return "", errors.New("invalid extracted path")
			}
		} else if !info.Mode().IsRegular() {
			return "", errors.New("invalid extracted file")
		}
	}
	return current, nil
}
