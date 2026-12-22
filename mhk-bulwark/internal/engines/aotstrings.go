package engines

import (
	"bufio"
	"encoding/json"
	"errors"
	"io"
	"path/filepath"
	"strings"
)

func logicalInputPath(root, input string) string {
	if root != "" {
		if rel, err := filepath.Rel(root, input); err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return filepath.ToSlash(rel)
		}
	}
	return filepath.Base(input)
}

type aotStringRef struct {
	PC    string `json:"pc"`
	Kind  string `json:"kind"`
	Value string `json:"value"`
}

func parseAOTStringRefs(r io.Reader, path string) ([]StringEvidence, error) {
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 4096), 1<<20)
	var out []StringEvidence
	var total int64
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var record aotStringRef
		if err := json.Unmarshal([]byte(line), &record); err != nil {
			return nil, errors.New("malformed AOT string reference record")
		}
		if len(record.Value) > 1<<20 || record.PC == "" || record.Kind == "" {
			return nil, errors.New("invalid AOT string reference record")
		}
		if record.Value == "" {
			continue
		}
		total += int64(len(record.Value))
		if total > 64<<20 {
			return nil, errors.New("AOT string evidence byte limit exceeded")
		}
		if len(out) >= 100000 {
			return nil, errors.New("AOT string reference limit exceeded")
		}
		out = append(out, StringEvidence{Value: record.Value, Path: path, Precision: "object-pool-reference", Backend: "aotopsy"})
	}
	if err := scanner.Err(); err != nil {
		return nil, errors.New("AOT string reference record exceeds parser bounds")
	}
	return out, nil
}
