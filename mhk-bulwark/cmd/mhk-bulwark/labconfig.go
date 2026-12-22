package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"path"
	"strings"
	"time"

	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/lab"
	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/model"
	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/runtimeinfo"
)

const labConfigSchema = "bulwark/lab-config@1"

type labConfigDocument struct {
	Schema          string          `json:"schema"`
	ExpectedSigners json.RawMessage `json:"expected_signers,omitempty"`
	Baselines       json.RawMessage `json:"baselines,omitempty"`
}

func loadLabConfig(file string) (map[string]string, map[string]lab.Baseline, error) {
	if file == "" {
		return nil, nil, nil
	}
	data, err := runtimeinfo.ReadPrivateConfig(file)
	if err != nil {
		return nil, nil, errors.New("lab config file is unavailable or unsafe")
	}
	if err := rejectDuplicateJSON(data); err != nil {
		return nil, nil, errors.New("lab config is not strict JSON")
	}
	var top map[string]json.RawMessage
	if decodeStrict(data, &top) != nil || top == nil || !hasOnlyKeys(top, "schema", "expected_signers", "baselines") {
		return nil, nil, errors.New("lab config schema or fields are invalid")
	}
	var doc labConfigDocument
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&doc); err != nil || doc.Schema != labConfigSchema {
		return nil, nil, errors.New("lab config schema or fields are invalid")
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return nil, nil, errors.New("lab config has trailing data")
	}
	var signers map[string]string
	if len(doc.ExpectedSigners) > 0 {
		if bytes.Equal(bytes.TrimSpace(doc.ExpectedSigners), []byte("null")) || decodeStrict(doc.ExpectedSigners, &signers) != nil || signers == nil {
			return nil, nil, errors.New("expected_signers must be an object")
		}
	}
	var baselines map[string]lab.Baseline
	if len(doc.Baselines) > 0 {
		var rawBaselines map[string]json.RawMessage
		if bytes.Equal(bytes.TrimSpace(doc.Baselines), []byte("null")) || decodeStrict(doc.Baselines, &rawBaselines) != nil || rawBaselines == nil {
			return nil, nil, errors.New("baselines must be an object")
		}
		baselines = make(map[string]lab.Baseline, len(rawBaselines))
		for appID, raw := range rawBaselines {
			var fields map[string]json.RawMessage
			if bytes.Equal(bytes.TrimSpace(raw), []byte("null")) || decodeStrict(raw, &fields) != nil || fields == nil || !hasOnlyKeys(fields, "androidInstallerPackages", "androidNativeLibraryDigests", "iosBundledImages", "iosTeamIdentifiers") {
				return nil, nil, errors.New("baseline entry has invalid fields")
			}
			var baseline lab.Baseline
			if decodeStrict(raw, &baseline) != nil {
				return nil, nil, errors.New("baseline entry must be an object")
			}
			baselines[appID] = baseline
		}
	}
	if len(signers) > 256 || len(baselines) > 256 {
		return nil, nil, errors.New("lab config contains too many app IDs")
	}
	for appID, digest := range signers {
		if !validAppID(appID) || !lowerHexDigest(digest) {
			return nil, nil, errors.New("expected_signers contains an invalid app ID or digest")
		}
	}
	for appID, baseline := range baselines {
		if !validAppID(appID) {
			return nil, nil, errors.New("baselines contains an invalid app ID")
		}
		if err := validateLabBaseline(baseline); err != nil {
			return nil, nil, err
		}
	}
	return signers, baselines, nil
}

func decodeStrict(data []byte, out any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(out); err != nil {
		return err
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return errors.New("trailing JSON value")
	}
	return nil
}

func hasOnlyKeys(obj map[string]json.RawMessage, allowed ...string) bool {
	for key := range obj {
		found := false
		for _, candidate := range allowed {
			if key == candidate {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}

// validAppID delegates package syntax to the existing model Consent validator.
func validAppID(appID string) bool {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	return (model.Consent{
		ID: "config-check", AppID: appID, ArtifactSHA256: strings.Repeat("0", 64),
		SigningIdentity: "configured", Actions: []string{"report"},
		ExpiresAt: now.Add(time.Hour), UsesRemaining: 1,
	}).Validate(now, "report") == nil
}

func lowerHexDigest(s string) bool {
	if len(s) != 64 {
		return false
	}
	for _, r := range s {
		if !(r >= '0' && r <= '9' || r >= 'a' && r <= 'f') {
			return false
		}
	}
	return true
}

func validateLabBaseline(b lab.Baseline) error {
	if len(b.AndroidInstallerPackages) > 64 || len(b.AndroidNativeLibraryDigests) > 256 || len(b.IOSBundledImages) > 256 || len(b.IOSTeamIdentifiers) > 8 {
		return errors.New("lab baseline exceeds supported entry counts")
	}
	for _, pkg := range b.AndroidInstallerPackages {
		if pkg == "" || len(pkg) > 256 || strings.ContainsAny(pkg, "\r\n\x00") {
			return errors.New("lab baseline contains an invalid Android installer package")
		}
	}
	for name, digest := range b.AndroidNativeLibraryDigests {
		normalized := strings.ToLower(digest)
		if !validBaselinePath(name, 512) || !lowerHexDigest(normalized) {
			return errors.New("lab baseline contains an invalid native library path or digest")
		}
		b.AndroidNativeLibraryDigests[name] = normalized
	}
	for _, name := range b.IOSBundledImages {
		if !validBaselinePath(name, 512) {
			return errors.New("lab baseline contains an invalid bundled image path")
		}
	}
	for _, team := range b.IOSTeamIdentifiers {
		if !lab.ValidTeamIdentifier(team) {
			return errors.New("lab baseline contains an invalid team identifier")
		}
	}
	return nil
}

func validBaselinePath(name string, max int) bool {
	if name == "" || len(name) > max || strings.ContainsAny(name, "\\\r\n\x00") || path.IsAbs(name) || path.Clean(name) != name || name == "." || name == ".." || strings.HasPrefix(name, "../") {
		return false
	}
	return true
}

func rejectDuplicateJSON(data []byte) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	var value func() error
	value = func() error {
		tok, err := dec.Token()
		if err != nil {
			return err
		}
		delim, ok := tok.(json.Delim)
		if !ok {
			return nil
		}
		switch delim {
		case '{':
			seen := map[string]struct{}{}
			for dec.More() {
				keyToken, err := dec.Token()
				if err != nil {
					return err
				}
				key, ok := keyToken.(string)
				if !ok {
					return errors.New("object key is not a string")
				}
				if _, exists := seen[key]; exists {
					return errors.New("duplicate object key")
				}
				seen[key] = struct{}{}
				if err := value(); err != nil {
					return err
				}
			}
			end, err := dec.Token()
			if err != nil || end != json.Delim('}') {
				return errors.New("invalid object")
			}
		case '[':
			for dec.More() {
				if err := value(); err != nil {
					return err
				}
			}
			end, err := dec.Token()
			if err != nil || end != json.Delim(']') {
				return errors.New("invalid array")
			}
		default:
			return errors.New("unexpected delimiter")
		}
		return nil
	}
	if err := value(); err != nil {
		return err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return errors.New("trailing JSON value")
	}
	return nil
}
