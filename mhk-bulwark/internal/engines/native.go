package engines

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"

	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/ingest"
	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/model"
)

const nativeCStringMaxBytes = 64 << 10

func (e *Engine) runNative(ctx context.Context, r Request, out *Result) error {
	if r.ExtractedDir == "" || r.Inspection.IOS == nil || r.Inspection.IOS.Executable == "" {
		return errors.New("iOS executable metadata is unavailable")
	}
	exe, rel, err := resolveIOSExecutable(r.ExtractedDir, r.Inspection.IOS.Executable, r.Inspection.CodeImages)
	if err != nil {
		return errors.New("iOS executable is unavailable")
	}
	mainImage, err := mainIOSCodeImage(rel, r.Inspection.CodeImages)
	if err != nil {
		return err
	}
	abi := ""
	if r.ABI != "" {
		requested, supported := canonicalIOSABI(r.ABI)
		if !supported || !hasIOSArchitecture(mainImage.Architectures, requested) {
			return &model.UnsupportedInputError{Capability: "ios_native", Reason: "unsupported_architecture"}
		}
		abi = requested
	}
	if err = ensureOutputDir(r.OutputDir); err != nil {
		return err
	}
	if err = ensureOutputDir(filepath.Join(r.OutputDir, "native")); err != nil {
		return err
	}
	if mainImage.Encrypted {
		out.Limitations = append(out.Limitations, "encrypted iOS executable prevents static disassembly and string extraction")
		out.Provenance = append(out.Provenance, model.Evidence{Kind: "encrypted_image", Source: "inspection", Detail: "encrypted"})
	}
	for _, op := range []struct {
		key  string
		args []string
		file string
	}{
		{"otool", []string{"-l", exe}, "load-commands.txt"},
		{"otool", []string{"-L", exe}, "dependencies.txt"},
		{"otool", []string{"-tvV", exe}, "disassembly.txt"},
		{"nm", []string{"-m", exe}, "symbols.txt"},
	} {
		if mainImage.Encrypted && op.file == "disassembly.txt" {
			continue
		}
		args := op.args
		if abi != "" {
			args = make([]string, 0, len(op.args)+2)
			args = append(args, "-arch", abi)
			args = append(args, op.args...)
		}
		result, runErr := e.invoke(ctx, op.key, args, r.OutputDir)
		if runErr != nil {
			if op.key == "nm" && e.cfg.Tools["nm"] == "" {
				out.Limitations = append(out.Limitations, "native symbol table unavailable (nm not configured)")
				continue
			}
			return runErr
		}
		if len(result.Stdout) == 0 {
			out.Limitations = append(out.Limitations, "native tool returned no output for "+op.file)
		}
		if err = os.WriteFile(filepath.Join(r.OutputDir, "native", op.file), result.Stdout, 0600); err != nil {
			return errors.New("cannot store native analysis output")
		}
		out.Provenance = append(out.Provenance, model.Evidence{Kind: "native_analysis", Source: op.key, Detail: op.file})
	}
	actualArchitectures := strings.Join(mainImage.Architectures, ",")
	if abi != "" {
		actualArchitectures = abi
	}
	out.Provenance = append(out.Provenance, model.Evidence{Kind: "native_architecture", Source: "inspection", Detail: actualArchitectures})
	if !mainImage.Encrypted {
		args := make([]string, 0, 7)
		if abi != "" {
			args = append(args, "-arch", abi)
		}
		args = append(args, "-v", "-s", "__TEXT", "__cstring", exe)
		result, runErr := e.invoke(ctx, "otool", args, r.OutputDir)
		if runErr != nil {
			return runErr
		}
		if len(result.Stdout) == 0 {
			out.Limitations = append(out.Limitations, "native tool returned no output for strings.txt")
		}
		data := result.Stdout
		if len(data) > nativeCStringMaxBytes {
			data = data[:nativeCStringMaxBytes]
			out.Limitations = append(out.Limitations, "native C-string output truncated at 65536 bytes")
		}
		if err = os.WriteFile(filepath.Join(r.OutputDir, "native", "strings.txt"), data, 0600); err != nil {
			return errors.New("cannot store native string output")
		}
		out.Limitations = append(out.Limitations, "native strings are limited to __TEXT,__cstring literal data; this does not recover full strings or original Swift source")
		out.Provenance = append(out.Provenance, model.Evidence{Kind: "native_strings", Source: "otool __TEXT,__cstring", Detail: actualArchitectures + "; native/strings.txt; 65536-byte output limit"})
	}
	return nil
}

func mainIOSCodeImage(rel string, images []ingest.CodeImage) (ingest.CodeImage, error) {
	var selected ingest.CodeImage
	matches := 0
	for _, image := range images {
		if filepath.Clean(filepath.FromSlash(image.Path)) == rel {
			selected = image
			matches++
		}
	}
	if matches != 1 {
		return ingest.CodeImage{}, errors.New("missing or ambiguous main iOS code image metadata")
	}
	return selected, nil
}

func canonicalIOSABI(architecture string) (string, bool) {
	switch strings.ToLower(strings.TrimSpace(architecture)) {
	case "arm64", "arm64-v8a", "aarch64":
		return "arm64", true
	case "x86_64", "amd64":
		return "x86_64", true
	default:
		return "", false
	}
}

func hasIOSArchitecture(architectures []string, want string) bool {
	for _, architecture := range architectures {
		abi, ok := canonicalIOSABI(architecture)
		if ok && abi == want {
			return true
		}
	}
	return false
}

func resolveIOSExecutable(root, executable string, codeImages []ingest.CodeImage) (string, string, error) {
	if executable == "" || filepath.Base(filepath.Clean(filepath.FromSlash(executable))) != executable {
		return "", "", errors.New("invalid iOS executable name")
	}
	if exe, err := containedRegularFile(root, executable); err == nil {
		return exe, filepath.Clean(filepath.FromSlash(executable)), nil
	}
	var candidate string
	matches := 0
	for _, image := range codeImages {
		rel := filepath.Clean(filepath.FromSlash(image.Path))
		if filepath.Base(rel) != executable {
			continue
		}
		parts := strings.Split(filepath.ToSlash(rel), "/")
		for i, part := range parts {
			if strings.HasSuffix(part, ".app") &&
				((i == 0 && len(parts) == 2) || (i == 1 && parts[0] == "Payload" && len(parts) == 3)) &&
				i+1 == len(parts)-1 {
				matches++
				candidate = rel
				break
			}
		}
	}
	if matches != 1 {
		return "", "", errors.New("missing or ambiguous iOS executable image")
	}
	exe, err := containedRegularFile(root, candidate)
	if err != nil {
		return "", "", err
	}
	return exe, candidate, nil
}
