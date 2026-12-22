package analysis

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"strings"
)

func scanNestedNativeFile(ctx context.Context, diskPath, logicalPath string, limit int) (string, []StringEvidence, bool, string, int64, error) {
	f, err := os.Open(diskPath)
	if err != nil {
		return "", nil, false, "", 0, err
	}
	defer f.Close()
	const chunkSize = 32 * 1024
	maxNeedle := 1
	for _, sig := range instrumentationSignatures {
		if len(sig.needle) > maxNeedle {
			maxNeedle = len(sig.needle)
		}
	}
	buf := make([]byte, chunkSize)
	scan := make([]byte, chunkSize+maxNeedle)
	carryLen := 0
	line := make([]byte, 0, 1024)
	lineTooLong := false
	candidates := make([]StringEvidence, 0)
	indicator := instrumentationIndicator(logicalPath, nil)
	h := sha256.New()
	var total int64
	processLine := func() {
		if !lineTooLong && limit > 0 && len(candidates) < limit {
			value := strings.TrimSpace(string(line))
			if len(value) <= 65536 && secretKind(value) != "" {
				candidates = append(candidates, StringEvidence{Value: value, Path: logicalPath, Precision: "bounded-resource", Backend: "resource-scan"})
			}
		}
		line = line[:0]
		lineTooLong = false
	}
	for {
		if err := ctx.Err(); err != nil {
			return "", nil, false, "", total, err
		}
		n, readErr := f.Read(buf)
		if n > 0 {
			_, _ = h.Write(buf[:n])
			total += int64(n)
			if indicator == "" {
				copy(scan[:carryLen], scan[chunkSize+maxNeedle-carryLen:])
				copy(scan[carryLen:carryLen+n], buf[:n])
				combined := scan[:carryLen+n]
				for _, sig := range instrumentationSignatures {
					if bytes.Contains(combined, []byte(sig.needle)) {
						indicator = sig.id
						break
					}
				}
				keep := maxNeedle - 1
				if len(combined) < keep {
					keep = len(combined)
				}
				copy(scan[chunkSize+maxNeedle-keep:], combined[len(combined)-keep:])
				carryLen = keep
			}
			if limit > 0 && len(candidates) < limit || lineTooLong || len(line) > 0 {
				for _, c := range buf[:n] {
					if c == '\n' {
						processLine()
						continue
					}
					if !lineTooLong {
						if len(line) < 65536 {
							line = append(line, c)
						} else {
							line = line[:0]
							lineTooLong = true
						}
					}
				}
			}
		}
		if readErr == io.EOF {
			break
		}
		if readErr != nil {
			return "", nil, false, "", total, readErr
		}
	}
	if !lineTooLong && len(line) > 0 {
		processLine()
	}
	if err := f.Close(); err != nil {
		return "", nil, false, "", total, err
	}
	return hex.EncodeToString(h.Sum(nil)), candidates, limit > 0 && len(candidates) >= limit, indicator, total, nil
}

func verifyNestedFileSize(expected, actual int64) error {
	if expected < 0 || actual != expected {
		return errors.New("nested native-library size mismatch")
	}
	return nil
}
