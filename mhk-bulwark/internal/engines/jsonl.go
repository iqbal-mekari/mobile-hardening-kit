package engines

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"io"
)

// validateJSONL validates a bounded line-oriented upstream JSON stream without
// converting vendor-specific records to a guessed normalized schema.
func validateJSONL(r io.Reader, maxBytes int64) error {
	if maxBytes <= 0 {
		return errors.New("invalid JSONL limit")
	}
	limited := io.LimitReader(r, maxBytes+1)
	s := bufio.NewScanner(limited)
	s.Buffer(make([]byte, 4096), 1<<20)
	var total int64
	for s.Scan() {
		line := bytes.TrimSpace(s.Bytes())
		total += int64(len(s.Bytes()) + 1)
		if total > maxBytes {
			return errors.New("JSONL exceeds configured limit")
		}
		if len(line) == 0 {
			continue
		}
		if !json.Valid(line) {
			return errors.New("malformed JSONL record")
		}
	}
	if err := s.Err(); err != nil {
		return errors.New("JSONL record exceeds parser bounds")
	}
	if total > maxBytes {
		return errors.New("JSONL exceeds configured limit")
	}
	return nil
}
