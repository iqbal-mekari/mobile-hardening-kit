package engines

import (
	"encoding/json"
	"testing"
)

func TestParseR2ActionJSON(t *testing.T) {
	for _, seed := range [][]byte{[]byte(`[]`), []byte(`{}`), []byte(" {\"dart_version\":\"2.18.0\",\"hash\":\"b0e899ec5a90e4661501f0b69e9dd70f\",\"cws\":4,\"tag_style\":\"CID_SHIFT1\"} \n")} {
		if err := validateR2ActionJSON(seed); err != nil {
			t.Fatalf("valid upstream JSON rejected: %v", err)
		}
	}
	for _, seed := range [][]byte{nil, []byte(``), []byte(`{`), []byte(`{} {}`), make([]byte, 16<<20+1)} {
		if err := validateR2ActionJSON(seed); err == nil {
			t.Fatalf("invalid action JSON accepted (%d bytes)", len(seed))
		}
	}
}
func TestR2ActionShapes(t *testing.T) {
	for _, caseItem := range []struct {
		action string
		data   string
	}{{"-jH", `{"hash":"0123456789abcdef0123456789abcdef"}`}, {"-jf", `[{"addr":1,"name":"main"}]`}, {"-jc", `[]`}, {"-jz", `[]`}, {"-jzz", `[]`}, {"-jT", `[]`}} {
		if err := validateR2ActionOutput(caseItem.action, []byte(caseItem.data)); err != nil {
			t.Fatalf("action %s rejected source shape: %v", caseItem.action, err)
		}
	}
	for _, caseItem := range []struct {
		action string
		data   string
	}{{"-jH", `[]`}, {"-jf", `{}`}, {"-bad", `[]`}} {
		if err := validateR2ActionOutput(caseItem.action, []byte(caseItem.data)); err == nil {
			t.Fatalf("unexpected JSON shape accepted for %s", caseItem.action)
		}
	}
}
func FuzzParseR2ActionJSON(f *testing.F) {
	f.Add([]byte(`[]`))
	f.Add([]byte(`{"functions":[]}`))
	f.Add([]byte(`{"broken":`))
	f.Add([]byte{0xff, 0x00})
	f.Fuzz(func(t *testing.T, b []byte) {
		err := validateR2ActionJSON(b)
		if err == nil && !json.Valid(b) {
			t.Fatal("invalid JSON accepted")
		}
	})
}
func TestParseAOTVersion(t *testing.T) {
	version, err := parseAOTVersion([]byte(`{"dart_version":"3.12.2"}`))
	if err != nil || version != "3.12.2" {
		t.Fatalf("parsed Dart metadata mismatch: %q %v", version, err)
	}
	for _, bad := range [][]byte{nil, []byte(`{`), []byte(`{"dart_version":""}`), make([]byte, 1<<20+1)} {
		if _, err := parseAOTVersion(bad); err == nil {
			t.Fatalf("malformed metadata accepted (%d bytes)", len(bad))
		}
	}
}
func FuzzParseAOTVersion(f *testing.F) {
	f.Add([]byte(`{"dart_version":"3.12.2"}`))
	f.Add([]byte(`{"dart_version":`))
	f.Add([]byte{0xff})
	f.Fuzz(func(t *testing.T, b []byte) {
		_, err := parseAOTVersion(b)
		if len(b) == 0 || len(b) > 1<<20 {
			if err == nil {
				t.Fatal("out-of-bounds metadata accepted")
			}
		}
	})
}
