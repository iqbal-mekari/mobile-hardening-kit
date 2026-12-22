package engines

import (
	"crypto/sha256"
	"debug/elf"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"

	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/ingest"
	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/model"
)

func selectAOTInput(abi, input, root string, files []ingest.File, nested []ingest.NestedFile, selected []string) (string, error) {
	expected := elf.EM_NONE
	switch abi {
	case "arm64-v8a", "arm64", "aarch64":
		expected = elf.EM_AARCH64
	case "x86_64":
		expected = elf.EM_X86_64
	default:
		return "", &model.UnsupportedInputError{Capability: "architecture", Reason: "unsupported_architecture"}
	}
	if root != "" && len(selected) > 0 {
		allowed := make(map[string]bool, len(selected))
		for _, path := range selected {
			allowed[path] = true
		}
		var match string
		for _, f := range nested {
			if !allowed[f.ContainerPath] || f.ABI != abi || filepath.Base(filepath.FromSlash(f.RelativeExtractedPath)) != "libapp.so" {
				continue
			}
			p, err := containedRegularFile(root, f.RelativeExtractedPath)
			if err != nil || !aotELFMatches(p, expected) {
				continue
			}
			digest, err := hex.DecodeString(f.SHA256)
			if err != nil || len(digest) != sha256.Size || hex.EncodeToString(digest) != f.SHA256 {
				return "", errors.New("selected AOT library digest is unavailable or invalid")
			}
			file, err := os.Open(p)
			if err != nil {
				return "", errors.New("selected AOT library is unavailable")
			}
			h := sha256.New()
			_, copyErr := io.Copy(h, file)
			closeErr := file.Close()
			if copyErr != nil || closeErr != nil || hex.EncodeToString(h.Sum(nil)) != f.SHA256 {
				return "", errors.New("selected AOT library digest mismatch")
			}
			if match != "" {
				return "", errors.New("multiple selected AOT libraries match the requested architecture")
			}
			match = p
		}
		if match == "" {
			return "", errors.New("no selected AOT ELF image matches the requested architecture")
		}
		return match, nil
	}
	if root != "" {
		var match string
		var matchMeta ingest.File
		for _, f := range files {
			p, err := containedRegularFile(root, f.Path)
			if err != nil || filepath.Base(p) != "libapp.so" || !aotELFMatches(p, expected) {
				continue
			}
			if match != "" {
				return "", errors.New("multiple AOT ELF images match the requested architecture")
			}
			match, matchMeta = p, f
		}
		if match != "" {
			if err := verifyInspectedAOTFile(match, matchMeta); err != nil {
				return "", err
			}
			return match, nil
		}
	}
	if input != "" && filepath.IsAbs(input) && aotELFMatches(input, expected) {
		return input, nil
	}
	return "", errors.New("no contained AOT ELF image matches the requested architecture")
}
func verifyInspectedAOTFile(path string, metadata ingest.File) error {
	digest, err := hex.DecodeString(metadata.SHA256)
	if err != nil || len(digest) != sha256.Size || hex.EncodeToString(digest) != metadata.SHA256 || metadata.Size < 0 {
		return errors.New("inspected AOT library digest metadata is invalid")
	}
	file, err := os.Open(path)
	if err != nil {
		return errors.New("inspected AOT library is unavailable")
	}
	info, statErr := file.Stat()
	if statErr != nil || !info.Mode().IsRegular() || info.Size() != metadata.Size {
		_ = file.Close()
		return errors.New("inspected AOT library size mismatch")
	}
	h := sha256.New()
	n, copyErr := io.CopyN(h, file, metadata.Size+1)
	closeErr := file.Close()
	if (copyErr != nil && !errors.Is(copyErr, io.EOF)) || closeErr != nil || n != metadata.Size || hex.EncodeToString(h.Sum(nil)) != metadata.SHA256 {
		return errors.New("inspected AOT library digest mismatch")
	}
	return nil
}

func aotELFMatches(path string, expected elf.Machine) bool {
	f, err := elf.Open(path)
	if err != nil {
		return false
	}
	machine := f.Machine
	_ = f.Close()
	return machine == expected
}
