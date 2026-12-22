package analysis

import (
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"
)

type Baseline struct {
	Schema    string    `json:"schema"`
	Inventory Inventory `json:"inventory"`
	CreatedAt string    `json:"created_at"`
}
type Change struct {
	Classification string `json:"classification"`
	Kind           string `json:"kind"`
	Key            string `json:"key"`
	Before         string `json:"before,omitempty"`
	After          string `json:"after,omitempty"`
}
type InventoryDiff struct {
	Schema            string   `json:"schema"`
	Changes           []Change `json:"changes"`
	ProvenanceChanged bool     `json:"provenance_changed"`
	Limitations       []string `json:"limitations"`
}

func inventoryFileKey(file InventoryFile) string {
	return strings.Join([]string{file.Path, file.ABI, file.Module, file.Split}, "\x00")
}

// GenerateBaseline refuses incomplete inventories so unsupported coverage cannot be learned as an expected clean state.
func GenerateBaseline(inv Inventory, createdAt string) (Baseline, error) {
	if inv.Schema != "bulwark/inventory@1" || inv.ArtifactSHA256 == "" || inv.Platform == "" {
		return Baseline{}, errors.New("inventory identity is incomplete")
	}
	if len(inv.Limitations) != 0 {
		return Baseline{}, errors.New("incomplete inventory cannot be a baseline")
	}
	if _, err := time.Parse(time.RFC3339, createdAt); err != nil || !strings.HasSuffix(createdAt, "Z") {
		return Baseline{}, errors.New("baseline timestamp must be RFC3339 UTC")
	}
	nativeIDs := make(map[string]struct{})
	for _, f := range inv.Files {
		if f.SourceArtifact != inv.ArtifactSHA256 {
			return Baseline{}, errors.New("file source provenance mismatch")
		}
		if inv.Platform == "android" && strings.HasSuffix(f.Path, ".so") {
			if f.ABI == "" {
				return Baseline{}, errors.New("Android library ABI provenance is missing")
			}
			if _, exists := nativeIDs[f.Path]; exists {
				return Baseline{}, errors.New("duplicate Android native-library entry ID")
			}
			nativeIDs[f.Path] = struct{}{}
		}
	}
	if inv.Platform == "ios" {
		if len(inv.IOSBundles) == 0 {
			return Baseline{}, errors.New("iOS bundle identity inventory is missing")
		}
		for _, b := range inv.IOSBundles {
			if b.BundleID == "" || b.ExecutableSHA256 == "" {
				return Baseline{}, errors.New("iOS bundle executable identity or hash is missing")
			}
		}
		for _, image := range inv.BundledImages {
			if image.BundleID == "" || image.SourceArtifact != inv.ArtifactSHA256 || image.ABI == "" || image.SHA256 == "" {
				return Baseline{}, errors.New("iOS bundled image provenance is incomplete")
			}
		}
	}
	return Baseline{Schema: "bulwark/baseline@1", Inventory: inv, CreatedAt: createdAt}, nil
}
func DiffInventory(current, baseline Inventory) (InventoryDiff, error) {
	if current.Schema != "bulwark/inventory@1" || baseline.Schema != "bulwark/inventory@1" {
		return InventoryDiff{}, errors.New("unsupported inventory schema")
	}
	out := InventoryDiff{Schema: "bulwark/inventory-diff@1", Changes: []Change{}, Limitations: append([]string{}, current.Limitations...)}
	out.ProvenanceChanged = current.Provenance.Analyzer != baseline.Provenance.Analyzer || current.Provenance.Catalog != baseline.Provenance.Catalog || strings.Join(current.Provenance.BackendVersions, "\x00") != strings.Join(baseline.Provenance.BackendVersions, "\x00")
	left, right := map[string]InventoryFile{}, map[string]InventoryFile{}
	for _, f := range current.Files {
		key := inventoryFileKey(f)
		if _, exists := left[key]; exists {
			return InventoryDiff{}, errors.New("duplicate composite file identity in current inventory")
		}
		left[key] = f
	}
	for _, f := range baseline.Files {
		key := inventoryFileKey(f)
		if _, exists := right[key]; exists {
			return InventoryDiff{}, errors.New("duplicate composite file identity in baseline inventory")
		}
		right[key] = f
	}
	keys := map[string]bool{}
	for k := range left {
		keys[k] = true
	}
	for k := range right {
		keys[k] = true
	}
	ordered := make([]string, 0, len(keys))
	for k := range keys {
		ordered = append(ordered, k)
	}
	sort.Strings(ordered)
	for _, k := range ordered {
		a, okA := left[k]
		b, okB := right[k]
		switch {
		case okA && okB && a.SHA256 != b.SHA256:
			out.Changes = append(out.Changes, Change{Classification: "existing", Kind: "file_changed", Key: a.Path, Before: b.SHA256, After: a.SHA256})
		case okA && !okB:
			out.Changes = append(out.Changes, Change{Classification: "new", Kind: "file", Key: a.Path, After: a.SHA256})
		case !okA && okB:
			out.Changes = append(out.Changes, Change{Classification: "resolved", Kind: "file", Key: b.Path, Before: b.SHA256})
		}
	}
	diffSet := func(kind string, a, b []string) {
		am, bm := map[string]bool{}, map[string]bool{}
		for _, v := range a {
			am[v] = true
		}
		for _, v := range b {
			bm[v] = true
		}
		set := map[string]bool{}
		for v := range am {
			set[v] = true
		}
		for v := range bm {
			set[v] = true
		}
		names := make([]string, 0, len(set))
		for v := range set {
			names = append(names, v)
		}
		sort.Strings(names)
		for _, v := range names {
			if am[v] && !bm[v] {
				out.Changes = append(out.Changes, Change{Classification: "new", Kind: kind, Key: v})
			} else if !am[v] && bm[v] {
				out.Changes = append(out.Changes, Change{Classification: "resolved", Kind: kind, Key: v})
			}
		}
	}
	diffSet("permission", current.Permissions, baseline.Permissions)
	diffSet("framework", current.Frameworks, baseline.Frameworks)
	diffSet("ats_exception", current.ATSExceptions, baseline.ATSExceptions)
	components := func(items []Component) []string {
		v := make([]string, 0, len(items))
		for _, c := range items {
			exported := "unknown"
			if c.Exported != nil {
				exported = fmt.Sprint(*c.Exported)
			}
			v = append(v, c.Kind+":"+c.Name+":exported="+exported+":permission="+c.Permission)
		}
		return v
	}
	diffSet("component", components(current.Components), components(baseline.Components))
	scalar := func(kind, before, after string) {
		if before != after {
			out.Changes = append(out.Changes, Change{Classification: "existing", Kind: kind, Key: kind, Before: before, After: after})
		}
	}
	scalar("version", baseline.Version, current.Version)
	scalar("build", baseline.Build, current.Build)
	scalar("signer_sha256", baseline.SignerSHA256, current.SignerSHA256)
	scalar("android_sdk", fmt.Sprintf("%d/%d", baseline.MinSDK, baseline.TargetSDK), fmt.Sprintf("%d/%d", current.MinSDK, current.TargetSDK))
	scalar("network_security_config", baseline.NetworkSecurityConfig, current.NetworkSecurityConfig)
	beforeEntitlements, err := json.Marshal(baseline.Entitlements)
	if err != nil {
		return InventoryDiff{}, errors.New("invalid baseline entitlements")
	}
	afterEntitlements, err := json.Marshal(current.Entitlements)
	if err != nil {
		return InventoryDiff{}, errors.New("invalid current entitlements")
	}
	scalar("entitlements", string(beforeEntitlements), string(afterEntitlements))
	if current.Platform == "ios" && baseline.Platform == "ios" {
		cb, bb := map[string]IOSBundle{}, map[string]IOSBundle{}
		for _, b := range current.IOSBundles {
			cb[b.Path] = b
		}
		for _, b := range baseline.IOSBundles {
			bb[b.Path] = b
		}
		bundleKeys := map[string]bool{}
		for k := range cb {
			bundleKeys[k] = true
		}
		for k := range bb {
			bundleKeys[k] = true
		}
		orderedBundles := make([]string, 0, len(bundleKeys))
		for k := range bundleKeys {
			orderedBundles = append(orderedBundles, k)
		}
		sort.Strings(orderedBundles)
		for _, k := range orderedBundles {
			a, oka := cb[k]
			b, okb := bb[k]
			if oka && !okb {
				out.Changes = append(out.Changes, Change{Classification: "new", Kind: "ios_bundle", Key: k, After: a.BundleID})
			} else if !oka && okb {
				out.Changes = append(out.Changes, Change{Classification: "resolved", Kind: "ios_bundle", Key: k, Before: b.BundleID})
			} else if oka && okb {
				if a.BundleID != b.BundleID {
					out.Changes = append(out.Changes, Change{Classification: "existing", Kind: "ios_bundle_identity", Key: k, Before: b.BundleID, After: a.BundleID})
				}
				if a.ExecutableSHA256 != b.ExecutableSHA256 {
					out.Changes = append(out.Changes, Change{Classification: "existing", Kind: "ios_bundle_executable", Key: k, Before: b.ExecutableSHA256, After: a.ExecutableSHA256})
				}
			}
		}
		ci, bi := map[string]BundledImage{}, map[string]BundledImage{}
		for _, im := range current.BundledImages {
			ci[im.BundlePath+"/"+im.Path+"@"+im.ABI] = im
		}
		for _, im := range baseline.BundledImages {
			bi[im.BundlePath+"/"+im.Path+"@"+im.ABI] = im
		}
		imageKeys := map[string]bool{}
		for k := range ci {
			imageKeys[k] = true
		}
		for k := range bi {
			imageKeys[k] = true
		}
		orderedImages := make([]string, 0, len(imageKeys))
		for k := range imageKeys {
			orderedImages = append(orderedImages, k)
		}
		sort.Strings(orderedImages)
		for _, k := range orderedImages {
			a, oka := ci[k]
			b, okb := bi[k]
			if oka && !okb {
				out.Changes = append(out.Changes, Change{Classification: "new", Kind: "ios_bundled_image", Key: k, After: a.SHA256})
			} else if !oka && okb {
				out.Changes = append(out.Changes, Change{Classification: "resolved", Kind: "ios_bundled_image", Key: k, Before: b.SHA256})
			} else if oka && okb && a.SHA256 != b.SHA256 {
				out.Changes = append(out.Changes, Change{Classification: "existing", Kind: "ios_bundled_image", Key: k, Before: b.SHA256, After: a.SHA256})
			}
		}
	}
	if current.Platform != baseline.Platform {
		out.Changes = append(out.Changes, Change{Classification: "unsupported", Kind: "platform", Key: "platform", Before: baseline.Platform, After: current.Platform})
	}
	return out, nil
}
