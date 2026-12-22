package engines

import (
	"encoding/json"
	"errors"
	"fmt"
)

type r2StringRecord struct {
	Value   string `json:"value"`
	Length  int    `json:"len"`
	Address uint64 `json:"addr"`
}

// parseR2Strings follows dart_pool_strings.c's JSON array schema: ref, len,
// value, category, flags, optional addr and refs. Carved output remains fuzzy.
func parseR2Strings(data []byte, path, precision string) ([]StringEvidence, error) {
	if err := validateR2ActionJSON(data); err != nil {
		return nil, err
	}
	var records []r2StringRecord
	if err := json.Unmarshal(data, &records); err != nil {
		return nil, errors.New("r2flutter string JSON has an unexpected shape")
	}
	out := make([]StringEvidence, 0, len(records))
	for _, record := range records {
		if record.Length < 0 || record.Length > 1<<20 {
			return nil, errors.New("r2flutter string record is invalid")
		}
		if record.Value == "" {
			continue
		}
		out = append(out, StringEvidence{Value: record.Value, Path: path, Precision: precision, Backend: "r2flutter"})
	}
	return out, nil
}
func r2ActionPrecision(action string) (string, error) {
	switch action {
	case "-jz":
		return "object-pool-reference", nil
	case "-jzz":
		return "fuzzy-carved", nil
	default:
		return "", fmt.Errorf("action does not emit string evidence")
	}
}
