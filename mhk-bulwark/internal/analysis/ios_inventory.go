package analysis

import (
	"path/filepath"
	"sort"
	"strings"

	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/ingest"
	"howett.net/plist"
)

func infoString(info map[string]any, key string) string { value, _ := info[key].(string); return value }
func decodeIOSBundle(path string, data []byte) (IOSBundle, map[string]any, bool) {
	var values map[string]any
	if _, err := plist.Unmarshal(data, &values); err != nil || values == nil {
		return IOSBundle{}, nil, false
	}
	bundlePath, kind := enclosingIOSBundle(path)
	if bundlePath == "" {
		kind = "app"
	}
	return IOSBundle{Path: bundlePath, Kind: kind, BundleID: infoString(values, "CFBundleIdentifier"), Version: infoString(values, "CFBundleShortVersionString"), Build: infoString(values, "CFBundleVersion"), Executable: infoString(values, "CFBundleExecutable")}, values, true
}
func enclosingIOSBundle(path string) (string, string) {
	parts := strings.Split(filepath.ToSlash(path), "/")
	for i := len(parts) - 1; i >= 0; i-- {
		part := strings.ToLower(parts[i])
		if strings.HasSuffix(part, ".appex") {
			return strings.Join(parts[:i+1], "/"), "appex"
		}
		if strings.HasSuffix(part, ".app") {
			return strings.Join(parts[:i+1], "/"), "app"
		}
	}
	return "", ""
}

func buildIOSImages(bundles []IOSBundle, files []InventoryFile, codeImages []ingest.CodeImage, artifactSHA string) ([]IOSBundle, []BundledImage, []string) {
	fileByPath := make(map[string]InventoryFile, len(files))
	for _, f := range files {
		fileByPath[f.Path] = f
	}
	limitations := []string{}
	out := append([]IOSBundle(nil), bundles...)
	images := []BundledImage{}
	executables := make([]string, len(out))
	for i := range out {
		b := &out[i]
		executables[i] = b.Executable
		if b.Path != "" && b.Executable != "" {
			executables[i] = b.Path + "/" + b.Executable
		}
		if executables[i] == "" {
			limitations = append(limitations, "bundle executable identity unavailable for "+b.Path)
			continue
		}
		if f, ok := fileByPath[executables[i]]; ok {
			b.ExecutableSHA256 = f.SHA256
		} else {
			limitations = append(limitations, "bundle executable metadata unavailable for "+b.Path)
		}
	}
	for _, image := range codeImages {
		p := filepath.ToSlash(filepath.Clean(image.Path))
		chosen, matchLength := -1, -1
		for i, b := range out {
			if b.Path == "" {
				if matchLength < 0 {
					chosen = i
					matchLength = 0
				}
				continue
			}
			prefix := b.Path + "/"
			if strings.HasPrefix(p, prefix) && len(prefix) > matchLength {
				chosen = i
				matchLength = len(prefix)
			}
		}
		if chosen < 0 {
			continue
		}
		bundle := out[chosen]
		if p == executables[chosen] {
			continue
		}
		prefix := bundle.Path
		if prefix != "" {
			prefix += "/"
		}
		f, ok := fileByPath[p]
		if !ok {
			limitations = append(limitations, "bundled Mach-O file metadata unavailable for "+p)
			continue
		}
		images = append(images, BundledImage{BundleID: bundle.BundleID, BundlePath: bundle.Path, Path: strings.TrimPrefix(p, prefix), SHA256: f.SHA256, ABI: strings.Join(image.Architectures, ","), SourceArtifact: artifactSHA})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	sort.Slice(images, func(i, j int) bool {
		if images[i].BundlePath != images[j].BundlePath {
			return images[i].BundlePath < images[j].BundlePath
		}
		return images[i].Path < images[j].Path
	})
	return out, images, limitations
}
