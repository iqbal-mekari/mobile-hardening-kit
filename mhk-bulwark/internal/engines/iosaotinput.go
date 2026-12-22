package engines

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/model"
)

// selectIOSFlutterAOT selects only the main app's Flutter AOT framework image.
func selectIOSFlutterAOT(r Request) (string, string, error) {
	if r.ExtractedDir == "" || r.Inspection.IOS == nil || r.Inspection.IOS.Executable == "" {
		return "", "", &model.UnsupportedInputError{Capability: "ios_flutter_aot_image", Reason: "ios_flutter_aot_image_unavailable"}
	}
	_, mainRel, err := resolveIOSExecutable(r.ExtractedDir, r.Inspection.IOS.Executable, r.Inspection.CodeImages)
	if err != nil {
		return "", "", err
	}
	appRoot := filepath.Dir(mainRel)
	want := filepath.Join(appRoot, "Frameworks", "App.framework", "App")
	abi := strings.ToLower(r.ABI)
	if abi != "" && abi != "arm64" && abi != "arm64-v8a" && abi != "aarch64" {
		return "", "", &model.UnsupportedInputError{Capability: "architecture", Reason: "unsupported_architecture"}
	}
	matches := 0
	var absolute string
	encrypted := false
	for _, image := range r.Inspection.CodeImages {
		rel := filepath.Clean(filepath.FromSlash(image.Path))
		if rel != want {
			continue
		}
		if image.Encrypted {
			encrypted = true
			continue
		}
		if (abi != "" && !hasArchitecture(image.Architectures, r.ABI)) || len(image.Architectures) != 1 || !hasArchitecture(image.Architectures, "arm64") {
			return "", "", &model.UnsupportedInputError{Capability: "architecture", Reason: "unsupported_architecture"}
		}
		p, e := containedRegularFile(r.ExtractedDir, image.Path)
		if e != nil {
			return "", "", e
		}
		matches++
		absolute = p
	}
	if encrypted {
		return "", "", &model.UnsupportedInputError{Capability: "encrypted_image", Reason: "encrypted_image"}
	}
	if matches != 1 {
		return "", "", &model.UnsupportedInputError{Capability: "ios_flutter_aot_image", Reason: "ios_flutter_aot_image_unavailable"}
	}
	return absolute, filepath.ToSlash(want), nil
}
func hasArchitecture(architectures []string, want string) bool {
	for _, a := range architectures {
		if strings.EqualFold(a, want) || (want == "arm64" && strings.EqualFold(a, "arm64-v8a")) || (want == "arm64-v8a" && strings.EqualFold(a, "arm64")) {
			return true
		}
	}
	return false
}

// validateR2HeaderSupport refuses any header that cannot establish a supported AOT snapshot.
func validateR2HeaderSupport(raw []byte) error {
	if err := validateR2ActionJSON(raw); err != nil {
		return errors.New("unsupported r2flutter AOT header")
	}
	if err := rejectDuplicateJSONKeys(raw); err != nil {
		return errors.New("unsupported r2flutter AOT header")
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(raw, &obj); err != nil || obj == nil {
		return errors.New("unsupported r2flutter AOT header")
	}
	var kind int
	var hash, source, dart string
	var cws, isoData, isoInstr int64
	decode := func(k string, dst any) bool { b, ok := obj[k]; return ok && json.Unmarshal(b, dst) == nil }
	if !decode("kind", &kind) || kind != 2 || !decode("hash", &hash) || !regexp.MustCompile(`^[0-9a-fA-F]{32}$`).MatchString(hash) || !decode("version_source", &source) || source != "exact-hash" || !decode("dart_version", &dart) || !regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+$`).MatchString(dart) || !decode("cws", &cws) || (cws != 4 && cws != 8) || !decode("iso_data", &isoData) || isoData <= 0 || !decode("iso_instr", &isoInstr) || isoInstr <= 0 {
		return errors.New("unsupported r2flutter AOT header")
	}
	var cluster map[string]json.RawMessage
	if !decode("cluster", &cluster) || cluster == nil {
		return errors.New("unsupported r2flutter AOT header")
	}
	version, ok := aotHashVersion(strings.ToLower(hash))
	if !ok || version != dart {
		return errors.New("unsupported r2flutter AOT profile")
	}
	return nil
}

func rejectDuplicateJSONKeys(raw []byte) error {
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	var value func() error
	value = func() error {
		tok, err := d.Token()
		if err != nil {
			return err
		}
		delim, ok := tok.(json.Delim)
		if !ok {
			return nil
		}
		switch delim {
		case '{':
			seen := map[string]bool{}
			for d.More() {
				k, e := d.Token()
				if e != nil {
					return e
				}
				key, ok := k.(string)
				if !ok || seen[key] {
					return errors.New("duplicate key")
				}
				seen[key] = true
				if e = value(); e != nil {
					return e
				}
			}
			_, err = d.Token()
			return err
		case '[':
			for d.More() {
				if e := value(); e != nil {
					return e
				}
			}
			_, err = d.Token()
			return err
		}
		return errors.New("invalid JSON")
	}
	if err := value(); err != nil {
		return err
	}
	if _, err := d.Token(); err != io.EOF {
		return errors.New("trailing JSON")
	}
	return nil
}

var _ = os.ErrNotExist
