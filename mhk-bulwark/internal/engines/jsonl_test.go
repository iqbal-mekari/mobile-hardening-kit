package engines

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestValidateJSONL(t *testing.T) {
	for _, v := range []string{"", "\n", `{"address":4096,"name":"main"}` + "\n", `{"function":"f"}` + "\n" + `{"function":"g"}`} {
		if err := validateJSONL(strings.NewReader(v), 4096); err != nil {
			t.Fatalf("valid JSONL rejected: %v", err)
		}
	}
	for _, v := range []string{"{", "{} {}\n", `{"valid":true}` + "\n" + "broken\n"} {
		if err := validateJSONL(strings.NewReader(v), 4096); err == nil {
			t.Fatalf("malformed JSONL accepted: %q", v)
		}
	}
}
func FuzzValidateJSONL(f *testing.F) {
	f.Add([]byte(`{"address":4096,"name":"main"}` + "\n"))
	f.Add([]byte(`{"address":`))
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, b []byte) {
		err := validateJSONL(strings.NewReader(string(b)), 64<<10)
		if err == nil {
			for _, line := range strings.Split(string(b), "\n") {
				if strings.TrimSpace(line) != "" && !json.Valid([]byte(line)) {
					t.Fatal("invalid line accepted")
				}
			}
		}
	})
}
