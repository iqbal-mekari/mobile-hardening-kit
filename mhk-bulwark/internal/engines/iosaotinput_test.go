package engines

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/ingest"
	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/model"
)

// syntheticR2Header is hand-written from the fields validateR2HeaderSupport
// requires. It is not captured r2flutter output: the addresses are placeholders
// and a real header carries more fields.
const syntheticR2Header = `{"kind":2,"hash":"0451907c2eaa8467e848c0067bfe8ed4","version_source":"exact-hash","dart_version":"3.13.0","cws":8,"iso_data":4096,"iso_instr":8192,"cluster":{}}`

func TestValidateR2HeaderSupport(t *testing.T) {
	valid := []byte(syntheticR2Header)
	if err := validateR2HeaderSupport(valid); err != nil {
		t.Fatalf("supported header rejected: %v", err)
	}
	android := []byte(strings.Replace(syntheticR2Header, `"cws":8`, `"cws":4`, 1))
	if err := validateR2HeaderSupport(android); err != nil {
		t.Fatalf("supported cws=4 Android header rejected: %v", err)
	}
	for _, invalid := range [][]byte{
		[]byte(strings.Replace(string(android), `"cws":4`, `"cws":5`, 1)),
		[]byte(strings.Replace(string(android), "0451907c2eaa8467e848c0067bfe8ed4", "00000000000000000000000000000000", 1)),
	} {
		if err := validateR2HeaderSupport(invalid); err == nil {
			t.Fatalf("accepted unsupported Android header variant: %s", invalid)
		}
	}
	for _, raw := range [][]byte{[]byte(`null`), []byte(`{"error":"failed"}`), []byte(`{"kind":1}`), []byte(`{"kind":2,"hash":"0451907c2eaa8467e848c0067bfe8ed4","version_source":"exact-hash","dart_version":"3.13.0","cws":8,"iso_data":1,"iso_instr":1,"cluster":{},"kind":2}`), []byte(`{"kind":2,"hash":"0451907c2eaa8467e848c0067bfe8ed4","version_source":"exact-hash","dart_version":"3.13.7","cws":8,"iso_data":1,"iso_instr":1,"cluster":{}}`)} {
		if validateR2HeaderSupport(raw) == nil {
			t.Fatalf("accepted invalid header %s", raw)
		}
	}
}

func TestSelectIOSFlutterAOTOnlyMainAppFramework(t *testing.T) {
	root := t.TempDir()
	paths := []string{"Payload/plain.app/plain", "Payload/plain.app/Frameworks/App.framework/App", "Payload/plain.app/Frameworks/Other.framework/App"}
	for _, p := range paths {
		full := filepath.Join(root, filepath.FromSlash(p))
		if err := os.MkdirAll(filepath.Dir(full), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte("image"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	r := Request{ExtractedDir: root, ABI: "arm64", Inspection: ingest.Inspection{IOS: &ingest.IOSMetadata{Executable: "plain"}, CodeImages: []ingest.CodeImage{{Path: paths[0], Architectures: []string{"arm64"}}, {Path: paths[1], Architectures: []string{"arm64"}}, {Path: paths[2], Architectures: []string{"arm64"}}}}}
	got, logical, err := selectIOSFlutterAOT(r)
	if err != nil || logical != paths[1] || got != filepath.Join(root, filepath.FromSlash(paths[1])) {
		t.Fatalf("selection = %q %q %v", got, logical, err)
	}
	r.Inspection.CodeImages[2].Encrypted = true
	if _, _, err := selectIOSFlutterAOT(r); err != nil {
		t.Fatalf("unrelated encrypted framework blocked the selected AOT image: %v", err)
	}
	bad := []struct {
		name   string
		mutate func(*Request)
	}{{"missing", func(r *Request) { r.Inspection.CodeImages = r.Inspection.CodeImages[:1] }}, {"encrypted", func(r *Request) { r.Inspection.CodeImages[1].Encrypted = true }}, {"ambiguous", func(r *Request) {
		r.Inspection.CodeImages = append(r.Inspection.CodeImages, r.Inspection.CodeImages[1])
	}}, {"wrong ABI", func(r *Request) { r.Inspection.CodeImages[1].Architectures = []string{"x86_64"} }}, {"fat uncertain", func(r *Request) { r.Inspection.CodeImages[1].Architectures = []string{"arm64", "x86_64"} }}}
	for _, tc := range bad {
		t.Run(tc.name, func(t *testing.T) {
			x := r
			x.Inspection.CodeImages = append([]ingest.CodeImage(nil), r.Inspection.CodeImages...)
			tc.mutate(&x)
			_, _, err := selectIOSFlutterAOT(x)
			if err == nil {
				t.Fatal("unsupported image accepted")
			}
			var unsupported *model.UnsupportedInputError
			if !errors.As(err, &unsupported) {
				t.Fatalf("refusal is not typed: %T %v", err, err)
			}
			if tc.name == "encrypted" && (unsupported.Capability != "encrypted_image" || unsupported.Reason != "encrypted_image") {
				t.Fatalf("encrypted refusal = %#v", unsupported)
			}
		})
	}
}
