package engines

import "testing"

func TestParseR2StringsPreservesPrecision(t *testing.T) {
	data := []byte(`[{"ref":1,"len":6,"value":"secret","category":"app","two_byte":false,"canonical":true,"addr":4096,"refs":[{"obj":3,"type":"function","kind":"load","name":"main"}]}]`)
	reliable, err := parseR2Strings(data, "lib/arm64-v8a/libapp.so", "object-pool-reference")
	if err != nil || len(reliable) != 1 || reliable[0].Value != "secret" || reliable[0].Offset != nil {
		t.Fatalf("reliable string parse mismatch: %#v %v", reliable, err)
	}
	fuzzy, err := parseR2Strings(data, "lib/arm64-v8a/libapp.so", "fuzzy-carved")
	if err != nil || len(fuzzy) != 1 || fuzzy[0].Precision == reliable[0].Precision {
		t.Fatalf("carved string was conflated with reference: %#v %v", fuzzy, err)
	}
}
