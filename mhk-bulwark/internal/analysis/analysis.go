package analysis

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/ingest"
	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/model"
	"howett.net/plist"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

const ReportSchema = "bulwark/report@1"

// StringEvidence is transient recovered text. Value is never marshaled.
type StringEvidence struct {
	Value     string  `json:"-"`
	Path      string  `json:"path"`
	Offset    *uint64 `json:"offset,omitempty"`
	Precision string  `json:"precision"`
	Backend   string  `json:"backend"`
}

type Request struct {
	Artifact             model.Artifact
	Inspection           ingest.Inspection
	Root                 string
	Strings              []StringEvidence
	EngineChecks         []model.Check
	SecretKey            []byte
	ExpectedSignerSHA256 string
	Entitlements         []EntitlementsEvidence
	Now                  time.Time
}
type EntitlementsEvidence struct {
	BundleID          string
	BundlePath        string
	Values            map[string]any
	Source            string
	SignatureVerified bool
}

type Inventory struct {
	Schema                    string               `json:"schema"`
	ArtifactSHA256            string               `json:"artifact_sha256"`
	AppID                     string               `json:"app_id,omitempty"`
	Platform                  string               `json:"platform"`
	Version                   string               `json:"version,omitempty"`
	Build                     string               `json:"build,omitempty"`
	SignerSHA256              string               `json:"signer_sha256,omitempty"`
	Variant                   string               `json:"variant,omitempty"`
	MinSDK                    int                  `json:"min_sdk,omitempty"`
	TargetSDK                 int                  `json:"target_sdk,omitempty"`
	Files                     []InventoryFile      `json:"files"`
	Permissions               []string             `json:"permissions"`
	Components                []Component          `json:"components"`
	Entitlements              map[string]any       `json:"entitlements,omitempty"`
	AndroidDebuggable         *bool                `json:"android_debuggable,omitempty"`
	AndroidAllowBackup        *bool                `json:"android_allow_backup,omitempty"`
	AndroidCleartext          *bool                `json:"android_cleartext,omitempty"`
	NetworkSecurityConfig     string               `json:"network_security_config,omitempty"`
	NetworkSecurityParsed     bool                 `json:"network_security_parsed"`
	NetworkCleartext          *bool                `json:"network_cleartext,omitempty"`
	Frameworks                []string             `json:"frameworks"`
	InstrumentationIndicators []string             `json:"instrumentation_indicators"`
	ManifestParsed            bool                 `json:"manifest_parsed"`
	ManifestSources           []ManifestSource     `json:"manifest_sources"`
	PermissionSources         []PermissionEvidence `json:"permission_sources"`
	Limitations               []string             `json:"limitations"`
	InfoPlistParsed           bool                 `json:"info_plist_parsed"`
	ATSExceptions             []string             `json:"ats_exceptions"`
	IOSBundles                []IOSBundle          `json:"ios_bundles"`
	BundledImages             []BundledImage       `json:"bundled_images"`
	Provenance                Provenance           `json:"provenance"`
}
type InventoryFile struct {
	Path            string `json:"path"`
	SHA256          string `json:"sha256"`
	Size            int64  `json:"size"`
	ABI             string `json:"abi,omitempty"`
	Split           string `json:"split,omitempty"`
	Module          string `json:"module,omitempty"`
	ContainerPath   string `json:"container_path,omitempty"`
	ContainerSHA256 string `json:"container_sha256,omitempty"`
	SourceArtifact  string `json:"source_artifact"`
}
type ManifestSource struct {
	Split           string `json:"split,omitempty"`
	Module          string `json:"module"`
	ContainerPath   string `json:"container_path,omitempty"`
	ContainerSHA256 string `json:"container_sha256,omitempty"`
	SourcePath      string `json:"source_path"`
	SourceArtifact  string `json:"source_artifact"`
}
type PermissionEvidence struct {
	Name string `json:"name"`
	ManifestSource
}
type IOSBundle struct {
	BundleID         string         `json:"bundle_id"`
	Path             string         `json:"path"`
	Kind             string         `json:"kind"`
	Version          string         `json:"version,omitempty"`
	Build            string         `json:"build,omitempty"`
	Executable       string         `json:"executable,omitempty"`
	ExecutableSHA256 string         `json:"executable_sha256,omitempty"`
	Entitlements     map[string]any `json:"entitlements,omitempty"`
}
type BundledImage struct {
	BundleID       string `json:"bundle_id"`
	BundlePath     string `json:"bundle_path"`
	Path           string `json:"path"`
	SHA256         string `json:"sha256"`
	ABI            string `json:"abi,omitempty"`
	SourceArtifact string `json:"source_artifact"`
}
type Component struct {
	Kind            string `json:"kind"`
	Name            string `json:"name"`
	Exported        *bool  `json:"exported,omitempty"`
	Permission      string `json:"permission,omitempty"`
	Split           string `json:"split,omitempty"`
	Module          string `json:"module,omitempty"`
	ContainerPath   string `json:"container_path,omitempty"`
	ContainerSHA256 string `json:"container_sha256,omitempty"`
	SourceArtifact  string `json:"source_artifact,omitempty"`
}
type Provenance struct {
	ArtifactSHA256  string   `json:"artifact_sha256"`
	Analyzer        string   `json:"analyzer"`
	Catalog         string   `json:"catalog"`
	BackendVersions []string `json:"backend_versions,omitempty"`
}
type Result struct {
	Report    model.Report `json:"report"`
	Inventory Inventory    `json:"inventory"`
}

// Analyze inspects only a validated contained extraction root; inaccessible or incomplete inputs remain explicit errors/limitations.
func Analyze(ctx context.Context, req Request) (Result, error) {
	var out Result
	if len(req.SecretKey) != 32 {
		return out, errors.New("workspace secret key must be exactly 32 bytes")
	}
	if req.Root == "" {
		return out, errors.New("extracted root is required")
	}
	if err := ctx.Err(); err != nil {
		return out, err
	}
	now := req.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}
	id := req.Artifact.Identity
	if len(id.SHA256) != 64 {
		return out, errors.New("artifact SHA-256 is required")
	}
	if req.ExpectedSignerSHA256 != "" {
		if len(req.ExpectedSignerSHA256) != 64 {
			return out, errors.New("expected signer SHA-256 is invalid")
		}
		if _, err := hex.DecodeString(req.ExpectedSignerSHA256); err != nil {
			return out, errors.New("expected signer SHA-256 is invalid")
		}
	}
	if _, err := hex.DecodeString(id.SHA256); err != nil {
		return out, errors.New("artifact SHA-256 is invalid")
	}
	inv := Inventory{Schema: "bulwark/inventory@1", ArtifactSHA256: id.SHA256, AppID: id.AppID, Platform: string(id.Platform), Version: id.Version, Build: id.Build, SignerSHA256: req.Inspection.Identity.SignerSHA256, Variant: "", Files: []InventoryFile{}, IOSBundles: []IOSBundle{}, BundledImages: []BundledImage{}, Permissions: []string{}, Components: []Component{}, ManifestSources: []ManifestSource{}, PermissionSources: []PermissionEvidence{}, Frameworks: []string{}, InstrumentationIndicators: []string{}, Limitations: append([]string{}, req.Inspection.Limitations...), Provenance: Provenance{ArtifactSHA256: id.SHA256, Analyzer: "bulwark-analysis@1", Catalog: "unknown"}}
	manifestEvidence := req.Inspection.AndroidManifests()
	secretInputs := req.Strings
	secretLimitReached := len(secretInputs) > 1000
	if secretLimitReached {
		secretInputs = secretInputs[:1000]
	}
	flutterPresent := false
	inv.Variant = req.Inspection.VariantSHA256
	if req.Inspection.Android != nil {
		inv.MinSDK = req.Inspection.Android.MinSDK
		inv.TargetSDK = req.Inspection.Android.TargetSDK
	}
	fileIndex := make(map[string]ingest.File, len(req.Inspection.Files))
	extractedPaths := make(map[string]string, len(req.Inspection.Files))
	for _, f := range req.Inspection.Files {
		f.Path = filepath.ToSlash(strings.ReplaceAll(f.Path, "\\", "/"))
		stored := filepath.ToSlash(strings.ReplaceAll(f.ExtractedPath(), "\\", "/"))
		_, sameName := extractedPaths[f.Path]
		if _, exists := fileIndex[stored]; exists || sameName {
			return out, fmt.Errorf("duplicate inspected file path %s", f.Path)
		}
		fileIndex[stored] = f
		extractedPaths[f.Path] = stored
	}
	nestedIndex := make(map[string]ingest.NestedFile, len(req.Inspection.NestedFiles))
	for _, f := range req.Inspection.NestedFiles {
		path := filepath.ToSlash(strings.ReplaceAll(f.RelativeExtractedPath, "\\", "/"))
		if path == "" || filepath.IsAbs(filepath.FromSlash(path)) ||
			filepath.ToSlash(filepath.Clean(filepath.FromSlash(path))) != path ||
			strings.HasPrefix(path, "../") || path == ".." || !strings.HasPrefix(path, ".split-content/") {
			return out, errors.New("invalid nested native-library extraction path")
		}
		if _, exists := nestedIndex[path]; exists {
			return out, fmt.Errorf("duplicate nested native-library extraction path %s", path)
		}
		if _, exists := fileIndex[path]; exists {
			return out, fmt.Errorf("nested native library conflicts with inspected file path %s", path)
		}
		if f.EntryID == "" || filepath.ToSlash(filepath.Clean(filepath.FromSlash(f.EntryID))) != f.EntryID ||
			!strings.HasPrefix(f.EntryID, "lib/") || !strings.HasSuffix(strings.ToLower(f.EntryID), ".so") ||
			f.Size < 0 || len(f.SHA256) != 64 || len(f.ContainerSHA256) != 64 ||
			f.ContainerPath == "" || f.ABI == "" || f.Module == "" {
			return out, errors.New("incomplete nested native-library evidence")
		}
		if _, err := hex.DecodeString(f.SHA256); err != nil {
			return out, errors.New("invalid nested native-library hash")
		}
		if _, err := hex.DecodeString(f.ContainerSHA256); err != nil {
			return out, errors.New("invalid nested container hash")
		}
		nestedIndex[path] = f
	}
	selectedResourceIndex := make(map[string]ingest.SelectedResource, len(req.Inspection.SelectedResources))
	selectedResourceDiskPaths := make(map[string][]string, len(req.Inspection.SelectedResources))
	for _, f := range req.Inspection.SelectedResources {
		path := filepath.ToSlash(strings.ReplaceAll(f.RelativeExtractedPath, "\\", "/"))
		if path == "" || filepath.IsAbs(filepath.FromSlash(path)) ||
			filepath.ToSlash(filepath.Clean(filepath.FromSlash(path))) != path ||
			strings.HasPrefix(path, "../") || path == ".." || !strings.HasPrefix(path, ".split-content/") {
			return out, errors.New("invalid selected resource extraction path")
		}
		if _, exists := selectedResourceIndex[path]; exists {
			return out, fmt.Errorf("duplicate selected resource extraction path %s", path)
		}
		if f.EntryID == "" || filepath.ToSlash(filepath.Clean(filepath.FromSlash(f.EntryID))) != f.EntryID ||
			!(strings.HasPrefix(f.EntryID, "assets/") || strings.HasPrefix(f.EntryID, "res/")) ||
			f.Size < 0 || f.Size > 16<<20 || len(f.SHA256) != 64 || len(f.ContainerSHA256) != 64 ||
			f.ContainerPath == "" || f.Module == "" {
			return out, errors.New("incomplete selected resource evidence")
		}
		if _, err := hex.DecodeString(f.SHA256); err != nil {
			return out, errors.New("invalid selected resource hash")
		}
		if _, err := hex.DecodeString(f.ContainerSHA256); err != nil {
			return out, errors.New("invalid selected resource container hash")
		}
		selectedResourceIndex[path] = f
		selectedResourceDiskPaths[f.EntryID] = append(selectedResourceDiskPaths[f.EntryID], path)
	}
	expectedFiles := len(fileIndex) + len(nestedIndex) + len(selectedResourceIndex)
	if expectedFiles == 0 {
		inv.Limitations = append(inv.Limitations, "ingest file metadata unavailable")
	}
	inventoryComplete := expectedFiles > 0
	visitedFiles := 0
	selectedAPKPaths := make(map[string]struct{}, len(req.Inspection.SelectedAPKs))
	for _, selected := range req.Inspection.SelectedAPKs {
		selectedAPKPaths[selected] = struct{}{}
	}
	if err := filepath.WalkDir(req.Root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if e := ctx.Err(); e != nil {
			return e
		}
		if d.Type()&os.ModeSymlink != 0 {
			return errors.New("symlink in extracted artifact")
		}
		if d.IsDir() {
			return nil
		}
		rel, e := filepath.Rel(req.Root, path)
		if e != nil {
			return e
		}
		rel = filepath.ToSlash(rel)
		if _, opaque := selectedAPKPaths[rel]; opaque {
			return nil
		}
		visitedFiles++
		st, e := d.Info()
		if e != nil {
			return e
		}
		if !st.Mode().IsRegular() {
			return errors.New("non-regular extracted artifact file")
		}
		if nested, ok := nestedIndex[rel]; ok {
			if nested.Size != st.Size() {
				return fmt.Errorf("nested native-library size mismatch for %s", nested.EntryID)
			}
			limit := 1000 - len(secretInputs)
			hash, foundSecrets, reached, indicator, size, scanErr := scanNestedNativeFile(ctx, path, rel, limit)
			if scanErr != nil {
				return scanErr
			}
			if err := verifyNestedFileSize(nested.Size, size); err != nil || !strings.EqualFold(hash, nested.SHA256) {
				return fmt.Errorf("nested native-library content mismatch for %s", nested.EntryID)
			}
			secretInputs = append(secretInputs, foundSecrets...)
			if reached || len(secretInputs) == 1000 {
				secretLimitReached = true
			}
			inv.Files = append(inv.Files, InventoryFile{
				Path: nested.EntryID, SHA256: nested.SHA256, Size: nested.Size, ABI: nested.ABI,
				Split: nested.SplitID, Module: nested.Module, ContainerPath: nested.ContainerPath,
				ContainerSHA256: nested.ContainerSHA256, SourceArtifact: id.SHA256,
			})
			if strings.EqualFold(filepath.Base(rel), "libflutter.so") {
				flutterPresent = true
			}
			if indicator != "" {
				inv.InstrumentationIndicators = append(inv.InstrumentationIndicators, indicator+":"+nested.EntryID)
			}
			return nil
		}
		if resource, ok := selectedResourceIndex[rel]; ok {
			if resource.Size != st.Size() {
				return fmt.Errorf("selected resource size mismatch for %s", resource.EntryID)
			}
			data, readErr := os.ReadFile(path)
			if readErr != nil {
				return readErr
			}
			digest := sha256.Sum256(data)
			if !strings.EqualFold(hex.EncodeToString(digest[:]), resource.SHA256) {
				return fmt.Errorf("selected resource content mismatch for %s", resource.EntryID)
			}
			inv.Files = append(inv.Files, InventoryFile{
				Path: resource.EntryID, SHA256: resource.SHA256, Size: resource.Size,
				Split: resource.SplitID, Module: resource.Module, ContainerPath: resource.ContainerPath,
				ContainerSHA256: resource.ContainerSHA256, SourceArtifact: id.SHA256,
			})
			if len(secretInputs) < 1000 {
				secretInputs = append(secretInputs, scanSecretCandidates(resource.EntryID, data, 1000-len(secretInputs))...)
				if len(secretInputs) == 1000 {
					secretLimitReached = true
				}
			}
			if indicator := instrumentationIndicator(resource.EntryID, data); indicator != "" {
				inv.InstrumentationIndicators = append(inv.InstrumentationIndicators, indicator+":"+resource.EntryID)
			}
			return nil
		}
		meta, ok := fileIndex[rel]
		if ok {
			rel = meta.Path
		}
		if st.Size() > 16<<20 {
			inventoryComplete = false
			inv.Limitations = append(inv.Limitations, "file exceeds bounded analysis size: "+rel)
			return nil
		}
		if !ok {
			inventoryComplete = false
			inv.Limitations = append(inv.Limitations, "ingest metadata missing for "+rel)
		} else if meta.Size != st.Size() || len(meta.SHA256) != 64 {
			return fmt.Errorf("ingest metadata mismatch for %s", rel)
		} else {
			inv.Files = append(inv.Files, InventoryFile{Path: rel, SHA256: meta.SHA256, Size: meta.Size, ABI: abiForFile(rel, req.Inspection.CodeImages), Split: func() string {
				if req.Inspection.Android != nil {
					return req.Inspection.Android.Split
				}
				return ""
			}(), SourceArtifact: id.SHA256})
		}
		b, e := os.ReadFile(path)
		if e != nil {
			return e
		}
		if len(secretInputs) < 1000 {
			secretInputs = append(secretInputs, scanSecretCandidates(rel, b, 1000-len(secretInputs))...)
			if len(secretInputs) == 1000 {
				secretLimitReached = true
			}
		}
		base := strings.ToLower(filepath.Base(rel))
		if base == "libflutter.so" || strings.HasSuffix(strings.ToLower(rel), "/flutter.framework/flutter") {
			flutterPresent = true
		}
		for _, part := range strings.Split(rel, "/") {
			if strings.HasSuffix(strings.ToLower(part), ".framework") {
				inv.Frameworks = append(inv.Frameworks, part)
				break
			}
		}
		if indicator := instrumentationIndicator(rel, b); indicator != "" {
			inv.InstrumentationIndicators = append(inv.InstrumentationIndicators, indicator+":"+rel)
		}
		if base == "androidmanifest.xml" && len(manifestEvidence) > 0 {
			// The raw APK member is binary; analysis consumes only the validated
			// decoded manifest evidence supplied by ingest.
		} else if strings.HasSuffix(base, "manifest.xml") || base == "androidmanifest.xml" {
			parseManifest(b, &inv)
		}
		if base == "info.plist" && req.Inspection.IOS != nil {
			bundle, _, valid := decodeIOSBundle(rel, b)
			if !valid {
				inv.Limitations = append(inv.Limitations, "bundle Info.plist unavailable or malformed")
			} else {
				if bundle.Path == "" && bundle.BundleID == req.Inspection.IOS.BundleID {
					bundle.Path = filepath.ToSlash(filepath.Dir(rel))
					if bundle.Path == "." {
						bundle.Path = ""
					}
					bundle.Kind = "app"
				}
				if bundle.BundleID != "" {
					inv.IOSBundles = append(inv.IOSBundles, bundle)
				}
				if bundle.BundleID == req.Inspection.IOS.BundleID {
					parseInfoPlist(b, &inv)
				}
			}
		}
		if networkResourceMatches(rel, inv.NetworkSecurityConfig) {
			parseNetworkSecurityConfig(b, &inv)
		}
		return nil
	}); err != nil {
		return out, fmt.Errorf("inventory extraction: %w", err)
	}
	if req.Inspection.Android != nil && len(manifestEvidence) > 0 {
		type parsedManifestEvidence struct {
			manifest manifestXML
			source   ManifestSource
			base     bool
		}
		var decoded []parsedManifestEvidence
		baseCount := 0
		var variantUnavailable bool
		for _, limitation := range req.Inspection.Limitations {
			if strings.Contains(limitation, "variant selection is unsupported") ||
				strings.Contains(limitation, "coherent-set selection is unavailable") {
				variantUnavailable = true
				break
			}
		}
		for _, evidence := range manifestEvidence {
			source := ManifestSource{
				Split: evidence.SplitID(), Module: evidence.Module(),
				ContainerPath:   safeLocation(evidence.ContainerPath()),
				ContainerSHA256: evidence.ContainerSHA256(),
				SourcePath:      safeLocation(evidence.SourcePath()), SourceArtifact: id.SHA256,
			}
			manifest, ok := decodeManifest(evidence.XML())
			if !ok {
				inv.Limitations = append(inv.Limitations, "decoded Android manifest unavailable or malformed")
				continue
			}
			isBase := source.Split == "" && (source.Module == "" || source.Module == "base")
			if isBase {
				baseCount++
			}
			decoded = append(decoded, parsedManifestEvidence{manifest: manifest, source: source, base: isBase})
		}
		if baseCount > 1 {
			inv.Limitations = append(inv.Limitations, "multiple base Android manifests are ambiguous")
		} else {
			for _, evidence := range decoded {
				if !evidence.base && variantUnavailable {
					continue
				}
				inv.ManifestSources = append(inv.ManifestSources, evidence.source)
				applyManifest(evidence.manifest, &inv, evidence.source, evidence.base)
			}
		}
		if baseCount != 1 {
			inv.ManifestParsed = false
			inv.AndroidDebuggable = nil
			inv.AndroidAllowBackup = nil
			inv.AndroidCleartext = nil
			inv.NetworkSecurityConfig = ""
			inv.Limitations = append(inv.Limitations, "base Android manifest unavailable")
		}
	}
	if len(manifestEvidence) > 0 && inv.NetworkSecurityConfig != "" && inv.NetworkSecurityConfig != "__invalid__" {
		for _, file := range inv.Files {
			if !networkResourceMatches(file.Path, inv.NetworkSecurityConfig) {
				continue
			}
			if resourcePaths, selected := selectedResourceDiskPaths[file.Path]; selected {
				for _, relative := range resourcePaths {
					resource, err := os.ReadFile(filepath.Join(req.Root, filepath.FromSlash(relative)))
					if err != nil {
						inv.Limitations = append(inv.Limitations, "referenced network-security-config resource unavailable")
						continue
					}
					parseNetworkSecurityConfig(resource, &inv)
				}
				continue
			}
			resourcePath := filepath.Join(req.Root, filepath.FromSlash(extractedPaths[file.Path]))
			resource, err := os.ReadFile(resourcePath)
			if err != nil {
				inv.Limitations = append(inv.Limitations, "referenced network-security-config resource unavailable")
				continue
			}
			parseNetworkSecurityConfig(resource, &inv)
		}
	}
	if visitedFiles != expectedFiles {
		inventoryComplete = false
		inv.Limitations = append(inv.Limitations, "extracted tree and inspected file inventory differ")
	}
	entitlementOutcome := model.Unavailable
	entitlementFindings := []model.Finding{}
	if req.Inspection.IOS != nil {
		var imageLimits []string
		inv.IOSBundles, inv.BundledImages, imageLimits = buildIOSImages(inv.IOSBundles, inv.Files, req.Inspection.CodeImages, id.SHA256)
		inv.Limitations = append(inv.Limitations, imageLimits...)
		if len(inv.IOSBundles) == 0 {
			inv.Limitations = append(inv.Limitations, "main app bundle identity unavailable")
		}
		entitlementOutcome, entitlementFindings = attachSignedEntitlements(&inv, req.Entitlements, req.Inspection.IOS.BundleID)
	}
	sort.Slice(inv.Files, func(i, j int) bool { return inv.Files[i].Path < inv.Files[j].Path })
	sort.Strings(inv.Permissions)
	sort.Slice(inv.ManifestSources, func(i, j int) bool {
		a, b := inv.ManifestSources[i], inv.ManifestSources[j]
		if a.Module != b.Module {
			return a.Module < b.Module
		}
		if a.Split != b.Split {
			return a.Split < b.Split
		}
		return a.SourcePath < b.SourcePath
	})
	sort.Slice(inv.PermissionSources, func(i, j int) bool {
		a, b := inv.PermissionSources[i], inv.PermissionSources[j]
		if a.Name != b.Name {
			return a.Name < b.Name
		}
		if a.Module != b.Module {
			return a.Module < b.Module
		}
		if a.Split != b.Split {
			return a.Split < b.Split
		}
		return a.SourcePath < b.SourcePath
	})
	sort.Strings(inv.Frameworks)
	inv.Frameworks = uniqueStrings(inv.Frameworks)
	sort.Strings(inv.InstrumentationIndicators)
	inv.InstrumentationIndicators = uniqueStrings(inv.InstrumentationIndicators)
	if secretLimitReached {
		inv.Limitations = append(inv.Limitations, "secret scan candidate limit reached; additional candidates may be unexamined")
	}
	checks := []model.Check{}
	if req.Inspection.Android != nil {
		outcome := model.Unavailable
		if inv.ManifestParsed {
			debuggable := req.Inspection.Android.Debuggable
			if inv.AndroidDebuggable != nil {
				debuggable = *inv.AndroidDebuggable
			}
			outcome = flagOutcome(&debuggable)
		}
		checks = append(checks, model.Check{ID: "android.debuggable", Outcome: outcome, Reason: "decoded manifest debuggable flag", Evidence: []model.Evidence{{Kind: "manifest", Source: "AndroidManifest.xml", Detail: "debuggable setting"}}})
	} else {
		checks = append(checks, model.Check{ID: "android.debuggable", Outcome: model.Unsupported, Reason: "not an Android artifact"})
	}
	signerCheckID := "android.signer.matches_expected"
	if req.Artifact.Identity.Platform == model.IOS {
		signerCheckID = "ios.signature.matches_expected"
	}
	signerOutcome := model.NotConfigured
	if req.ExpectedSignerSHA256 != "" {
		if inv.SignerSHA256 == "" {
			signerOutcome = model.Unavailable
		} else if !strings.EqualFold(inv.SignerSHA256, req.ExpectedSignerSHA256) {
			signerOutcome = model.Observed
		} else {
			signerOutcome = model.NotDetected
		}
	}
	checks = append(checks, model.Check{ID: signerCheckID, Outcome: signerOutcome, Reason: "artifact signer compared with explicit configured baseline", Evidence: []model.Evidence{{Kind: "signing_identity", Detail: "expected signer baseline comparison"}}})
	if req.Inspection.Android != nil {
		backup := inv.AndroidAllowBackup
		if backup == nil && inv.ManifestParsed {
			v := true
			backup = &v
		}
		checks = append(checks, model.Check{ID: "android.allow_backup", Outcome: flagOutcome(backup), Reason: "manifest allowBackup; Android defaults to enabled", Evidence: []model.Evidence{{Kind: "manifest", Source: "AndroidManifest.xml", Detail: "allowBackup setting"}}})
		cleartext := inv.AndroidCleartext
		if cleartext == nil && inv.ManifestParsed && req.Inspection.Android.TargetSDK > 0 {
			v := req.Inspection.Android.TargetSDK <= 27
			cleartext = &v
		}
		outcome := model.Unavailable
		if cleartext != nil {
			outcome = flagOutcome(cleartext)
		}
		checks = append(checks, model.Check{ID: "android.cleartext", Outcome: outcome, Reason: "manifest cleartext policy with target-SDK default", Evidence: []model.Evidence{{Kind: "manifest", Source: "AndroidManifest.xml", Detail: "usesCleartextTraffic setting"}}})
		networkOutcome := model.NotConfigured
		if inv.NetworkSecurityConfig != "" {
			networkOutcome = model.Unavailable
			if inv.NetworkSecurityParsed {
				networkOutcome = flagOutcome(inv.NetworkCleartext)
			}
		}
		checks = append(checks, model.Check{ID: "android.network_security_config", Outcome: networkOutcome, Reason: "referenced decoded network-security-config resource", Evidence: []model.Evidence{{Kind: "resource", Source: "res/xml", Detail: "explicit cleartextTrafficPermitted policy"}}})
		exported := false
		unknown := false
		for _, component := range inv.Components {
			if component.Exported == nil {
				unknown = true
				continue
			}
			if *component.Exported && component.Permission == "" {
				exported = true
			}
		}
		expOutcome := model.Unavailable
		if inv.ManifestParsed {
			expOutcome = model.NotDetected
		}
		if exported {
			expOutcome = model.Observed
		} else if unknown {
			expOutcome = model.Unavailable
		}
		checks = append(checks, model.Check{ID: "android.component.exported", Outcome: expOutcome, Reason: "exported component inventory", Evidence: []model.Evidence{{Kind: "manifest", Source: "AndroidManifest.xml", Detail: "exported components without a declared permission"}}})
		instrumentationOutcome := model.Unavailable
		if len(inv.InstrumentationIndicators) > 0 {
			instrumentationOutcome = model.Observed
		} else if inventoryComplete {
			instrumentationOutcome = model.NotDetected
		}
		checks = append(checks, model.Check{ID: "android.instrumentation_libraries", Outcome: instrumentationOutcome, Reason: "known embedded instrumentation signatures in artifact files", Evidence: []model.Evidence{{Kind: "artifact_signature", Detail: strings.Join(inv.InstrumentationIndicators, ",")}}})
		if req.Inspection.Android.TargetSDK == 0 {
			inv.Limitations = append(inv.Limitations, "Android target SDK unavailable; conditional cleartext defaults incomplete")
		}
	}
	if req.Inspection.Android != nil || req.Inspection.IOS != nil {
		outcome := model.NotDetected
		if flutterPresent {
			outcome = model.Observed
		}
		checks = append(checks, model.Check{ID: "flutter.framework.present", Outcome: outcome, Reason: "Flutter runtime image presence in complete artifact inventory", Evidence: []model.Evidence{{Kind: "artifact_inventory", Detail: "libflutter.so or Flutter.framework/Flutter"}}})
	}
	if req.Inspection.IOS != nil {
		outcome := model.NotDetected
		if !inv.InfoPlistParsed {
			outcome = model.Unavailable
		} else if len(inv.ATSExceptions) > 0 {
			outcome = model.Observed
		}
		checks = append(checks, model.Check{ID: "ios.ats.exceptions", Outcome: outcome, Reason: "Info.plist App Transport Security exceptions", Evidence: []model.Evidence{{Kind: "plist", Source: "Info.plist", Detail: strings.Join(inv.ATSExceptions, ",")}}})
	} else {
		checks = append(checks, model.Check{ID: "ios.ats.exceptions", Outcome: model.Unsupported, Reason: "not an iOS artifact"})
	}
	if req.Inspection.IOS != nil {
		encryptionOutcome := model.Unavailable
		if len(req.Inspection.CodeImages) > 0 {
			encryptionOutcome = model.NotDetected
			for _, image := range req.Inspection.CodeImages {
				if image.Encrypted {
					encryptionOutcome = model.Observed
					break
				}
			}
		}
		checks = append(checks, model.Check{ID: "ios.encryption", Outcome: encryptionOutcome, Reason: "Mach-O encryption metadata from bounded inspection", Evidence: []model.Evidence{{Kind: "macho_encryption", Detail: "binary encryption flags"}}})
		hasEntitlementsCheck := false
		for _, c := range req.EngineChecks {
			if c.ID == "ios.entitlements" {
				hasEntitlementsCheck = true
			}
		}
		if !hasEntitlementsCheck {
			checks = append(checks, model.Check{ID: "ios.entitlements", Outcome: entitlementOutcome, Reason: "authoritative verified codesign entitlement metadata", Evidence: []model.Evidence{{Kind: "codesign_entitlements", Source: "codesign", Detail: "per-bundle signed entitlement inventory"}}})
		}
	}
	seenChecks := map[string]bool{}
	for _, c := range checks {
		seenChecks[c.ID] = true
	}
	for _, c := range req.EngineChecks {
		if c.ID == "" || seenChecks[c.ID] {
			return out, fmt.Errorf("duplicate or invalid engine check %q", c.ID)
		}
		seenChecks[c.ID] = true
		checks = append(checks, c)
	}
	findings := []model.Finding{}
	findings = append(findings, entitlementFindings...)
	for _, s := range secretInputs {
		kind := secretKind(s.Value)
		if kind == "" {
			continue
		}
		digest := hmac.New(sha256.New, req.SecretKey)
		_, _ = digest.Write([]byte(s.Value))
		digestHex := hex.EncodeToString(digest.Sum(nil))
		loc := safeLocation(s.Path)
		detail := fmt.Sprintf("%s candidate; keyed digest %s", kind, digestHex)
		findings = append(findings, model.Finding{ID: "secret." + kind, CheckID: "secrets.detected", Severity: model.Medium, Confidence: model.LowConfidence, Title: "Potential embedded secret", Description: "A bounded static pattern matched; no live validation was performed.", Fingerprint: digestHex, Evidence: []model.Evidence{{Kind: "secret_digest", Source: s.Backend, Detail: detail, Location: loc}}})
	}
	if len(findings) > 0 && !seenChecks["secrets.detected"] {
		checks = append(checks, model.Check{ID: "secrets.detected", Outcome: model.Observed, Reason: "potential secrets matched bounded static patterns", Evidence: []model.Evidence{{Kind: "secret_scan", Detail: fmt.Sprintf("%d potential matches", len(findings))}}})
	}
	if inv.SignerSHA256 == "" {
		inv.Limitations = append(inv.Limitations, "artifact signer metadata unavailable")
	}
	if req.Inspection.Android != nil && !inv.ManifestParsed {
		inv.Limitations = append(inv.Limitations, "decoded Android manifest unavailable")
	}
	if req.Inspection.IOS != nil && !inv.InfoPlistParsed {
		inv.Limitations = append(inv.Limitations, "decoded Info.plist unavailable")
	}
	limitations := append([]string{}, inv.Limitations...)
	limitations = append(limitations, "coverage is incomplete: platform metadata and signer baselines may be unavailable")
	var protections []model.Protection
	if req.Inspection.Android != nil {
		found, incomplete, err := analyzeProtections(ctx, req, &inv)
		if err != nil {
			return out, fmt.Errorf("protection inventory: %w", err)
		}
		protections = found
		// Kept out of the artifact inventory: a gap here must not block a baseline.
		limitations = append(incomplete, limitations...)
	}
	report := model.Report{Schema: model.ReportSchema, ID: "report-" + id.SHA256[:min(16, len(id.SHA256))], Artifact: id, Operation: model.Detect, Outcome: model.Unavailable, Checks: checks, Findings: findings, Protections: protections, Limitations: limitations, GeneratedAt: now.UTC()}
	out = Result{Report: report, Inventory: inv}
	return out, nil
}
func riskyEntitlement(key string, value any) bool {
	switch key {
	case "get-task-allow", "com.apple.security.cs.disable-library-validation", "com.apple.security.cs.allow-dyld-environment-variables", "com.apple.security.cs.allow-unsigned-executable-memory":
		v, ok := value.(bool)
		return ok && v
	case "aps-environment":
		v, ok := value.(string)
		return ok && strings.EqualFold(v, "development")
	default:
		return false
	}
}

type manifestXML struct {
	XMLName        xml.Name
	UsesPermission []struct {
		Name string `xml:"name,attr"`
	} `xml:"uses-permission"`
	Application struct {
		Debuggable            *bool  `xml:"debuggable,attr"`
		AllowBackup           *bool  `xml:"allowBackup,attr"`
		UsesCleartext         *bool  `xml:"usesCleartextTraffic,attr"`
		NetworkSecurityConfig string `xml:"networkSecurityConfig,attr"`
		Activity              []struct {
			Name       string `xml:"name,attr"`
			Exported   *bool  `xml:"exported,attr"`
			Permission string `xml:"permission,attr"`
		} `xml:"activity"`
		Service []struct {
			Name       string `xml:"name,attr"`
			Exported   *bool  `xml:"exported,attr"`
			Permission string `xml:"permission,attr"`
		} `xml:"service"`
	} `xml:"application"`
}

func decodeManifest(b []byte) (manifestXML, bool) {
	var manifest manifestXML
	if xml.Unmarshal(b, &manifest) != nil || manifest.XMLName.Local != "manifest" {
		return manifestXML{}, false
	}
	return manifest, true
}

func parseManifest(b []byte, inv *Inventory) {
	manifest, ok := decodeManifest(b)
	if !ok {
		inv.Limitations = append(inv.Limitations, "Android manifest unavailable or not decoded XML")
		return
	}
	applyManifest(manifest, inv, ManifestSource{}, true)
}

func applyManifest(manifest manifestXML, inv *Inventory, source ManifestSource, base bool) {
	if base {
		inv.ManifestParsed = true
		inv.AndroidDebuggable = manifest.Application.Debuggable
		inv.AndroidAllowBackup = manifest.Application.AllowBackup
		inv.AndroidCleartext = manifest.Application.UsesCleartext
		if manifest.Application.NetworkSecurityConfig != "" {
			ref := strings.TrimPrefix(manifest.Application.NetworkSecurityConfig, "@xml/")
			ref = strings.TrimSuffix(filepath.Base(ref), ".xml")
			if safeResourceName(ref) {
				inv.NetworkSecurityConfig = ref
			} else {
				inv.NetworkSecurityConfig = "__invalid__"
			}
		}
	}
	for _, permission := range manifest.UsesPermission {
		if permission.Name != "" {
			inv.Permissions = append(inv.Permissions, permission.Name)
			inv.PermissionSources = append(inv.PermissionSources, PermissionEvidence{
				Name: permission.Name, ManifestSource: source,
			})
		}
	}
	for _, component := range manifest.Application.Activity {
		inv.Components = append(inv.Components, Component{
			Kind: "activity", Name: component.Name, Exported: component.Exported,
			Permission: component.Permission, Split: source.Split, Module: source.Module,
			ContainerPath: source.ContainerPath, ContainerSHA256: source.ContainerSHA256,
			SourceArtifact: source.SourceArtifact,
		})
	}
	for _, component := range manifest.Application.Service {
		inv.Components = append(inv.Components, Component{
			Kind: "service", Name: component.Name, Exported: component.Exported,
			Permission: component.Permission, Split: source.Split, Module: source.Module,
			ContainerPath: source.ContainerPath, ContainerSHA256: source.ContainerSHA256,
			SourceArtifact: source.SourceArtifact,
		})
	}
}
func secretKind(s string) string {
	l := strings.ToLower(s)
	if strings.Contains(l, "-----begin ") && strings.Contains(l, "private key-----") {
		return "private_key"
	}
	if strings.HasPrefix(l, "akia") && len(s) == 20 {
		return "cloud_access_key"
	}
	if strings.Contains(l, "api_key=") || strings.Contains(l, "apikey=") {
		return "api_key"
	}
	if strings.Contains(l, "token=") {
		return "token"
	}
	if strings.Contains(l, "password=") {
		return "password"
	}
	if strings.Contains(l, "secret=") {
		return "secret"
	}
	return ""
}
func safeLocation(p string) string {
	if p == "" {
		return ""
	}
	p = strings.ReplaceAll(p, "\\", "/")
	p = filepath.ToSlash(filepath.Clean(p))
	if strings.HasPrefix(p, "../") || filepath.IsAbs(p) || strings.HasPrefix(p, "//") || (len(p) >= 2 && p[1] == ':') {
		return "artifact-path-redacted"
	}
	return p
}
func flagOutcome(value *bool) model.Outcome {
	if value == nil {
		return model.Unavailable
	}
	if *value {
		return model.Observed
	}
	return model.NotDetected
}
func abiForFile(path string, images []ingest.CodeImage) string {
	for _, image := range images {
		p := filepath.ToSlash(filepath.Clean(image.Path))
		if path == p || strings.HasSuffix(path, "/"+p) {
			return strings.Join(image.Architectures, ",")
		}
	}
	return ""
}
func parseInfoPlist(data []byte, inv *Inventory) {
	var root map[string]any
	if _, err := plist.Unmarshal(data, &root); err != nil || root == nil {
		inv.Limitations = append(inv.Limitations, "Info.plist unavailable or malformed")
		return
	}
	inv.InfoPlistParsed = true
	raw, ok := root["NSAppTransportSecurity"].(map[string]any)
	if !ok {
		return
	}
	for _, key := range []string{"NSAllowsArbitraryLoads", "NSAllowsArbitraryLoadsInWebContent", "NSAllowsArbitraryLoadsForMedia"} {
		if v, ok := raw[key].(bool); ok && v {
			inv.ATSExceptions = append(inv.ATSExceptions, key)
		}
	}
	if domains, ok := raw["NSExceptionDomains"].(map[string]any); ok {
		for name := range domains {
			inv.ATSExceptions = append(inv.ATSExceptions, "NSExceptionDomains:"+name)
		}
	}
	sort.Strings(inv.ATSExceptions)
}
func uniqueStrings(in []string) []string {
	if len(in) < 2 {
		return in
	}
	n := 1
	for i := 1; i < len(in); i++ {
		if in[i] != in[n-1] {
			in[n] = in[i]
			n++
		}
	}
	return in[:n]
}
func scanSecretCandidates(path string, data []byte, limit int) []StringEvidence {
	if limit <= 0 {
		return nil
	}
	text := string(data)
	out := make([]StringEvidence, 0)
	for start := 0; start < len(text) && len(out) < limit; {
		end := strings.IndexByte(text[start:], '\n')
		if end < 0 {
			end = len(text) - start
		}
		line := strings.TrimSpace(text[start : start+end])
		if len(line) <= 65536 && secretKind(line) != "" {
			out = append(out, StringEvidence{Value: line, Path: path, Precision: "bounded-resource", Backend: "resource-scan"})
		}
		start += end + 1
	}
	return out
}
