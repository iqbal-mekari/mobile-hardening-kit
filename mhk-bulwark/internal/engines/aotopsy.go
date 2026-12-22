package engines

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"

	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/model"
)

type aotDartMeta struct {
	DartVersion string `json:"dart_version"`
}

func parseAOTVersion(data []byte) (string, error) {
	if len(data) == 0 || len(data) > 1<<20 {
		return "", errors.New("invalid AOT metadata")
	}
	var m aotDartMeta
	if err := json.Unmarshal(data, &m); err != nil {
		return "", errors.New("malformed AOT metadata")
	}
	if m.DartVersion == "" {
		return "", errors.New("AOT version metadata is unavailable")
	}
	return m.DartVersion, nil
}

func (e *Engine) runAotopsy(ctx context.Context, r Request, out *Result) error {
	if r.ABI == "" {
		return errors.New("AOT analysis requires an explicit architecture")
	}
	input, err := selectAOTInput(r.ABI, r.InputPath, r.ExtractedDir, r.Inspection.Files, r.Inspection.NestedFiles, r.Inspection.SelectedAPKs)
	if err != nil {
		return err
	}
	header, err := readAOTHeader(input)
	if err != nil {
		return err
	}
	if header.BuildMode != "product" {
		return &model.UnsupportedInputError{Capability: "snapshot_build_mode", Reason: "unsupported_snapshot_build_mode"}
	}
	expectedVersion, supported := aotHashVersion(header.Hash)
	if !supported {
		return &model.UnsupportedInputError{Capability: "snapshot_profile", Reason: "unsupported_snapshot_profile"}
	}
	if !((header.Kind == 3 && expectedVersion != "3.13.0") || (header.Kind == 2 && expectedVersion == "3.13.0")) {
		return &model.UnsupportedInputError{Capability: "snapshot_profile", Reason: "unsupported_snapshot_profile"}
	}
	if err = ensureOutputDir(r.OutputDir); err != nil {
		return err
	}
	_, err = e.invoke(ctx, "aotopsy", []string{input, "--out", r.OutputDir, "--strict", "--quiet"}, r.OutputDir)
	if err != nil {
		return err
	}
	metaPath := filepath.Join(r.OutputDir, "dart_meta.json")
	metaInfo, metaErr := os.Lstat(metaPath)
	if metaErr != nil || !metaInfo.Mode().IsRegular() || metaInfo.Size() < 0 || metaInfo.Size() > 1<<20 {
		return errors.New("AOTopsy Dart metadata is unavailable or exceeds parser bounds")
	}
	raw, err := os.ReadFile(metaPath)
	if err != nil {
		return errors.New("AOTopsy did not produce Dart metadata")
	}
	version, err := parseAOTVersion(raw)
	if err != nil {
		return err
	}
	if version != expectedVersion {
		return errors.New("AOTopsy Dart metadata does not match snapshot hash")
	}
	for _, name := range []string{"functions.jsonl", "call_edges.jsonl", "classes.jsonl", "string_refs.jsonl", "dispatch_table.jsonl", "evidence.jsonl"} {
		path := filepath.Join(r.OutputDir, name)
		stat, statErr := os.Lstat(path)
		if os.IsNotExist(statErr) {
			if name == "functions.jsonl" || name == "call_edges.jsonl" {
				return errors.New("AOTopsy required analysis output is missing")
			}
			continue
		}
		if statErr != nil || !stat.Mode().IsRegular() || stat.Size() < 0 || stat.Size() > 1<<30 {
			return errors.New("AOTopsy output is unavailable or exceeds parser bounds")
		}
		f, openErr := os.Open(path)
		if openErr != nil {
			return errors.New("cannot inspect AOTopsy output")
		}
		parseErr := validateJSONL(contextReader{ctx: ctx, reader: f}, 1<<30)
		if parseErr != nil {
			f.Close()
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return errors.New("AOTopsy returned malformed JSONL output")
		}
		if name == "string_refs.jsonl" && r.SourceAccess {
			if _, err := f.Seek(0, 0); err != nil {
				f.Close()
				return errors.New("cannot inspect AOTopsy string references")
			}
			found, err := parseAOTStringRefs(contextReader{ctx: ctx, reader: f}, logicalInputPath(r.ExtractedDir, input))
			if err != nil {
				f.Close()
				if ctx.Err() != nil {
					return ctx.Err()
				}
				return err
			}
			out.Strings = append(out.Strings, found...)
		}
		if err := f.Close(); err != nil {
			return errors.New("cannot close AOTopsy output")
		}
	}
	file, err := os.Open(input)
	if err != nil {
		return errors.New("AOT input unavailable")
	}
	h := sha256.New()
	_, copyErr := io.Copy(h, contextReader{ctx: ctx, reader: file})
	closeErr := file.Close()
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if copyErr != nil || closeErr != nil {
		return errors.New("AOT input hash failed")
	}
	out.Provenance = append(out.Provenance, model.Evidence{Kind: "aot_architecture", Source: "artifact", Detail: r.ABI}, model.Evidence{Kind: "artifact_sha256", Source: "artifact", Detail: r.Artifact.Identity.SHA256}, model.Evidence{Kind: "aot_input_sha256", Source: "selected_code_image", Detail: hex.EncodeToString(h.Sum(nil))}, model.Evidence{Kind: "aot_snapshot_hash", Source: "ELF snapshot header", Detail: header.Hash}, model.Evidence{Kind: "aot_dart_version", Source: "dart_meta.json", Detail: version}, model.Evidence{Kind: "aot_build_mode", Source: "ELF snapshot header", Detail: header.BuildMode})
	if r.Profile != "" {
		out.Provenance = append(out.Provenance, model.Evidence{Kind: "analysis_profile", Source: "request", Detail: r.Profile})
	}
	return ctx.Err()
}
