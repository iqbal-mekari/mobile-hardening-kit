package ingest

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

// inspectSplitMembers validates every APK candidate before applying an exact,
// canonical member-path selection. Only selected APKs contribute evidence.
func (i Inspector) inspectSplitMembers(ctx context.Context, ms []member, out *Inspection) error {
	if i.Options.APKSignerPath == "" {
		return requiredToolError{"apksigner"}
	}
	if i.Options.AAPTPath == "" {
		return requiredToolError{"aapt"}
	}
	if i.Options.ScratchDir == "" || !filepath.IsAbs(i.Options.ScratchDir) {
		return errors.New("absolute job scratch directory required")
	}
	stage, err := os.MkdirTemp(i.Options.ScratchDir, "split-inspect-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(stage)
	for _, m := range ms {
		if m.name == ".split-content" || strings.HasPrefix(m.name, ".split-content/") {
			return errors.New("archive uses reserved nested-content path")
		}
	}
	type candidate struct {
		member       member
		info         Inspection
		nested       []member
		hash, signer string
	}
	candidates := make([]candidate, 0)
	for idx, m := range ms {
		b, readErr := readMember(m, MaxMemberBytes)
		if readErr != nil {
			return readErr
		}
		nested, nestedErr := validateNestedAPK(b)
		if nestedErr != nil { // APK candidates are discovered by content, even under a renamed path.
			if strings.EqualFold(filepath.Ext(m.name), ".apk") {
				return fmt.Errorf("unsafe or malformed embedded APK: %w", nestedErr)
			}
			continue
		}
		if !containsManifest(nested) {
			continue
		}
		digest := sha256.Sum256(b)
		hash := hex.EncodeToString(digest[:])
		path := filepath.Join(stage, fmt.Sprintf("split-%d.apk", idx))
		if err := os.WriteFile(path, b, 0600); err != nil {
			return err
		}
		sig, runErr := i.run(ctx, i.Options.APKSignerPath, []string{"verify", "--verbose", "--print-certs", path})
		if runErr != nil {
			return runErr
		}
		if sig.ExitCode != 0 {
			return errors.New("apksigner rejected a split APK")
		}
		finger := signerDigest(string(sig.Stdout))
		if finger == "" {
			return errors.New("split signer identity unavailable")
		}
		var info Inspection
		if err := i.androidManifest(ctx, path, &info); err != nil {
			return fmt.Errorf("could not decode split manifest: %w", err)
		}
		if info.Android == nil {
			return errors.New("split Android metadata unavailable")
		}
		candidates = append(candidates, candidate{m, info, nested, hash, finger})
	}
	if len(candidates) == 0 {
		return errors.New("split container contains no APK members")
	}
	// Every candidate must describe one install identity, not merely the selected subset.
	var baseIdentity *Identity
	var knownVersion, knownBuild string
	baseSigner := ""
	for n := range candidates {
		c := &candidates[n]
		id := c.info.Identity
		if id.AppID == "" {
			return errors.New("split candidate package identity unavailable")
		}
		if baseSigner == "" {
			baseSigner = c.signer
		} else if !strings.EqualFold(c.signer, baseSigner) {
			return errors.New("split candidate signer identity conflict")
		}
		if knownBuild != "" && id.Build != "" && knownBuild != id.Build {
			return errors.New("split candidate version-code conflict")
		}
		if id.Build != "" {
			knownBuild = id.Build
		}
		if knownVersion != "" && id.Version != "" && knownVersion != id.Version {
			return errors.New("split candidate version conflict")
		}
		if id.Version != "" {
			knownVersion = id.Version
		}
		if baseIdentity != nil && id.AppID != baseIdentity.AppID {
			return errors.New("split candidate package identity conflict")
		}
		if id.AppID != "" && baseIdentity == nil {
			copy := id
			baseIdentity = &copy
		}
		if c.info.Android.Split == "" {
			if baseIdentity != nil && baseIdentity.Build != "" && id.Build != "" && baseIdentity.Build != id.Build {
				return errors.New("split candidate version-code conflict")
			}
			copy := id
			baseIdentity = &copy
		}
	}
	if baseIdentity == nil || baseIdentity.AppID == "" {
		return errors.New("split base package identity unavailable")
	}
	byPath := make(map[string]int, len(candidates))
	choices := make([]APKMember, 0, len(candidates))
	for n, c := range candidates {
		if _, ok := byPath[c.member.name]; ok {
			return errors.New("duplicate APK candidate path")
		}
		byPath[c.member.name] = n
		md := c.info.Android
		abis := candidateABIs(c.nested)
		choices = append(choices, APKMember{Path: c.member.name, SHA256: c.hash, SplitID: md.Split, Module: md.Module, ABIs: abis, MinSDK: md.MinSDK, TargetSDK: md.TargetSDK, Base: md.Split == ""})
	}
	selected := make([]int, 0, len(candidates))
	if len(i.Options.SelectedAPKs) != 0 {
		seen := make(map[string]bool, len(i.Options.SelectedAPKs))
		for _, path := range i.Options.SelectedAPKs {
			if err := validateSelectedMemberPath(path, seen, byPath); err != nil {
				return err
			}
			seen[path] = true
			selected = append(selected, byPath[path])
		}
	} else {
		bases, configs := 0, 0
		for n, c := range candidates {
			if c.info.Android.Split == "" {
				bases++
			} else {
				configs++
			}
			selected = append(selected, n)
		}
		if bases != 1 || configs > 1 {
			if len(choices) > 64 {
				return errors.New("APK candidate set exceeds selection response limit")
			}
			sort.Slice(choices, func(a, b int) bool { return choices[a].Path < choices[b].Path })
			return &SelectionRequiredError{Candidates: choices}
		}
	}
	seenSplit := make(map[string]bool)
	baseCount := 0
	for _, n := range selected {
		splitID := candidates[n].info.Android.Split
		if seenSplit[splitID] {
			return errors.New("duplicate split manifest identity")
		}
		seenSplit[splitID] = true
		if splitID == "" {
			baseCount++
		}
	}
	if baseCount != 1 {
		return errors.New("selected APK set must contain exactly one base APK")
	}
	for _, n := range selected {
		md := candidates[n].info.Android
		if md.configForSplit != "" && !seenSplit[md.configForSplit] {
			return fmt.Errorf("selected config split %q requires unselected split %q", md.Split, md.configForSplit)
		}
	}
	selectedModules := make(map[string]bool, len(selected))
	for _, n := range selected {
		selectedModules[candidates[n].info.Android.Module] = true
	}
	for _, n := range selected {
		for _, dependency := range candidates[n].info.Android.usesSplit {
			if !selectedModules[dependency] {
				return fmt.Errorf("selected module %q requires unselected module %q", candidates[n].info.Android.Module, dependency)
			}
		}
	}
	sort.Slice(selected, func(a, b int) bool { return candidates[selected[a]].member.name < candidates[selected[b]].member.name })
	for _, n := range selected {
		if candidates[n].info.Android.Split == "" {
			out.Identity.Version = candidates[n].info.Identity.Version
			out.Identity.Build = candidates[n].info.Identity.Build
			break
		}
	}
	fingerprint := sha256.New()
	budget := &nestedBudget{}
	var merged *AndroidMetadata
	for _, n := range selected {
		c := candidates[n]
		info := c.info
		if err := mergeSplitAndroidMetadata(&merged, info.Android); err != nil {
			return err
		}
		if out.Identity.AppID != "" && out.Identity.AppID != info.Identity.AppID {
			return errors.New("split package identity conflict")
		}
		if out.Identity.Version != "" && info.Identity.Version != "" && out.Identity.Version != info.Identity.Version {
			return errors.New("split version conflict")
		}
		if out.Identity.Build != "" && info.Identity.Build != "" && out.Identity.Build != info.Identity.Build {
			return errors.New("split version-code conflict")
		}
		if out.Identity.SignerSHA256 != "" && !strings.EqualFold(out.Identity.SignerSHA256, c.signer) {
			return errors.New("split signer identity conflict")
		}
		out.Identity.AppID, out.Identity.SignerSHA256 = info.Identity.AppID, c.signer
		if out.Identity.Version == "" {
			out.Identity.Version = info.Identity.Version
		}
		if out.Identity.Build == "" {
			out.Identity.Build = info.Identity.Build
		}
		for _, m := range info.AndroidManifests() {
			m.sourcePath = c.member.name + "!/AndroidManifest.xml"
			m.containerPath = c.member.name
			m.containerSHA256 = c.hash
			m.splitID = info.Android.Split
			m.module = info.Android.Module
			out.androidManifests = append(out.androidManifests, m)
		}
		out.Limitations = append(out.Limitations, info.Limitations...)
		if err := materializeNestedLibraries(ctx, i.Options.ScratchDir, c.member.name, c.hash, info.Android.Split, info.Android.Module, c.nested, budget, out); err != nil {
			return err
		}
		if err := materializeSelectedResources(ctx, i.Options.ScratchDir, c.member.name, c.hash, info.Android.Split, info.Android.Module, c.nested, budget, out); err != nil {
			return err
		}
		fingerprint.Write([]byte(c.member.name))
		fingerprint.Write([]byte{0})
		fingerprint.Write([]byte(c.hash))
		fingerprint.Write([]byte{0})
		out.SelectedAPKs = append(out.SelectedAPKs, c.member.name)
	}
	if merged != nil {
		merged.Split = ""
		merged.hasManifestSplit = false
		merged.multipleManifestSplits = false
	}
	out.Android = merged
	out.APKMembers = choices
	out.VariantSHA256 = hex.EncodeToString(fingerprint.Sum(nil))
	return nil
}
func candidateABIs(ms []member) []string {
	set := make(map[string]bool)
	for _, m := range ms {
		parts := strings.Split(m.name, "/")
		if len(parts) == 3 && parts[0] == "lib" && strings.HasSuffix(parts[2], ".so") && validABI(parts[1]) {
			set[parts[1]] = true
		}
	}
	out := make([]string, 0, len(set))
	for abi := range set {
		out = append(out, abi)
	}
	sort.Strings(out)
	return out
}

func validABI(s string) bool {
	switch s {
	case "armeabi", "armeabi-v7a", "arm64-v8a", "x86", "x86_64", "mips", "mips64":
		return true
	default:
		return false
	}
}
func containsManifest(ms []member) bool {
	for _, m := range ms {
		if m.name == "AndroidManifest.xml" {
			return true
		}
	}
	return false
}
func validateSelectedMemberPath(path string, seen map[string]bool, available map[string]int) error {
	if path == "" || filepath.ToSlash(filepath.Clean(path)) != path || strings.HasPrefix(path, "/") || strings.Contains(path, "\\") || seen[path] {
		return errors.New("invalid or duplicate APK member selection")
	}
	if _, ok := available[path]; !ok {
		return errors.New("selected APK member does not exist")
	}
	return nil
}

func mergeSplitAndroidMetadata(dst **AndroidMetadata, src *AndroidMetadata) error {
	if src == nil {
		return errors.New("split Android metadata unavailable")
	}
	if *dst == nil {
		copy := *src
		*dst = &copy
		return nil
	}
	target := *dst
	sourceIsBase, targetIsBase := !src.hasManifestSplit, !target.hasManifestSplit
	if sourceIsBase && src.Module != "" {
		target.Module = src.Module
	}
	if src.hasManifestSplit {
		if target.multipleManifestSplits {
			target.Split = ""
		} else if target.hasManifestSplit && target.Split != src.Split {
			target.Split = ""
			target.hasManifestSplit = false
			target.multipleManifestSplits = true
		} else if !target.hasManifestSplit {
			target.Split = src.Split
			target.hasManifestSplit = true
		}
	}
	if sourceIsBase || !targetIsBase {
		if src.hasMinSDK {
			if !sourceIsBase && target.hasMinSDK && target.MinSDK != src.MinSDK {
				return errors.New("split min-SDK metadata conflict")
			}
			target.MinSDK = src.MinSDK
			target.hasMinSDK = true
		}
		if src.hasTargetSDK {
			if !sourceIsBase && target.hasTargetSDK && target.TargetSDK != src.TargetSDK {
				return errors.New("split target-SDK metadata conflict")
			}
			target.TargetSDK = src.TargetSDK
			target.hasTargetSDK = true
		}
		if src.hasDebuggable {
			if !sourceIsBase && target.hasDebuggable && target.Debuggable != src.Debuggable {
				return errors.New("split debuggable metadata conflict")
			}
			target.Debuggable = src.Debuggable
			target.hasDebuggable = true
		}
	}
	return nil
}
func signerDigest(output string) string {
	const prefix = "Signer #1 certificate SHA-256 digest:"
	count, countLines, digest, digestLines := 0, 0, "", 0
	for _, line := range strings.Split(output, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "Number of signers:") {
			countLines++
			n, err := strconv.Atoi(strings.TrimSpace(strings.TrimPrefix(line, "Number of signers:")))
			if err != nil {
				return ""
			}
			count = n
		}
		if !strings.Contains(line, "certificate SHA-256 digest:") {
			continue
		}
		if !strings.HasPrefix(line, prefix) {
			return ""
		}
		digestLines++
		value := strings.ToLower(strings.TrimSpace(strings.TrimPrefix(line, prefix)))
		if len(value) != 64 {
			return ""
		}
		for _, c := range value {
			if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
				return ""
			}
		}
		digest = value
	}
	if countLines != 1 || count != 1 || digestLines != 1 {
		return ""
	}
	return digest
}
