package engines

import (
	"strings"
	"testing"
)

func TestParseAOTStringRefsUsesReferencedPrecision(t *testing.T) {
	records := `{"func":"main","pc":"0x1000","kind":"PP","pool_idx":4,"value":"client secret"}` + "\n"
	found, err := parseAOTStringRefs(strings.NewReader(records), "lib/arm64-v8a/libapp.so")
	if err != nil || len(found) != 1 || found[0].Value != "client secret" || found[0].Precision != "object-pool-reference" || found[0].Offset != nil {
		t.Fatalf("AOT string ref mismatch: %#v %v", found, err)
	}
	if _, err := parseAOTStringRefs(strings.NewReader("{\n"), "libapp.so"); err == nil {
		t.Fatal("malformed record accepted")
	}
}
