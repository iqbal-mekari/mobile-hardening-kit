package engines

import (
	"bytes"
	"encoding/json"
	"errors"
)

// validateR2ActionJSON checks bounded upstream JSON without imposing a single
// normalized schema across actions whose records differ by design.
func validateR2ActionJSON(data []byte) error {
	if len(data) == 0 || len(data) > 16<<20 {
		return errors.New("r2flutter JSON is outside size bounds")
	}
	if !json.Valid(data) {
		return errors.New("r2flutter returned malformed JSON")
	}
	return nil
}
func validateR2ActionOutput(action string, data []byte) error {
	if err := validateR2ActionJSON(data); err != nil {
		return err
	}
	trimmed := bytes.TrimSpace(data)
	want := '['
	if action == "-jH" {
		want = '{'
	} else if action != "-jf" && action != "-jc" && action != "-jz" && action != "-jzz" && action != "-jT" {
		return errors.New("unknown r2flutter JSON action")
	}
	if len(trimmed) == 0 || rune(trimmed[0]) != want {
		return errors.New("r2flutter action returned unexpected JSON shape")
	}
	return nil
}
