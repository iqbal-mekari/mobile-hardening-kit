package analysis

import (
	"encoding/base64"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/axml"
	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/model"
)

const (
	maxNetworkConfigBytes = 4 << 20
	maxResourceTableBytes = 128 << 20
	maxReportedDomains    = 8
)

// networkPinning is the judgement for the network security config that the
// base manifest references.
type networkPinning struct {
	state    model.ProtectionState
	reason   string
	evidence []model.Evidence
}

func unknownPinning(reason string) networkPinning {
	return networkPinning{state: model.ProtectionUnknown, reason: reason}
}

func inspectNetworkPinning(req Request, inv *Inventory, packages []*packageFiles) networkPinning {
	reference, base, debuggable, ok := networkConfigReference(req, inv, packages)
	if !ok {
		return unknownPinning("the base manifest could not be read, so the network security config reference is not known")
	}
	if reference == "" {
		return unknownPinning("the manifest references no network security config, so no pin-set can be read from one; pinning in code is reported separately")
	}
	if base == nil {
		return unknownPinning("the APK that holds the network security config could not be opened")
	}
	paths := networkConfigPaths(base, reference)
	if len(paths) == 0 {
		return unknownPinning("the referenced network security config could not be resolved to a file")
	}
	now := req.Now
	if now.IsZero() {
		now = time.Now()
	}
	// Alternative configurations can carry different files. The weakest one is
	// reported, because which one a device picks is not known here.
	var result networkPinning
	for i, name := range paths {
		data, err := base.read(name, maxNetworkConfigBytes)
		if err != nil {
			return unknownPinning("the referenced network security config could not be read")
		}
		root, err := axml.Parse(data)
		if err != nil || root.Name != "network-security-config" {
			return unknownPinning("the referenced network security config could not be decoded")
		}
		current := evaluatePins(root, debuggable, now)
		for j := range current.evidence {
			current.evidence[j].Location = base.location(name)
		}
		if i == 0 || pinningRank(current.state) < pinningRank(result.state) {
			result = current
		}
	}
	return result
}

// networkConfigReference reads the base manifest from the evidence that ingest
// validated. Ingest drops manifests with value types it cannot normalize, so
// the compiled manifest is the fallback.
func networkConfigReference(req Request, inv *Inventory, packages []*packageFiles) (reference string, base *packageFiles, debuggable, ok bool) {
	open := func(container string) *packageFiles {
		for _, p := range packages {
			if p.container == container {
				return p
			}
		}
		return nil
	}
	debuggable = req.Inspection.Android.Debuggable || inv.AndroidDebuggable != nil && *inv.AndroidDebuggable
	if inv.ManifestParsed {
		for _, m := range req.Inspection.AndroidManifests() {
			if m.SplitID() != "" || m.Module() != "" && m.Module() != "base" {
				continue
			}
			if manifest, valid := decodeManifest(m.XML()); valid {
				return manifest.Application.NetworkSecurityConfig, open(m.ContainerPath()), debuggable, true
			}
		}
		return inv.NetworkSecurityConfig, open(""), debuggable, true
	}
	container := ""
	for _, m := range req.Inspection.APKMembers {
		if m.Base && slices.Contains(req.Inspection.SelectedAPKs, m.Path) {
			container = m.Path
		}
	}
	if base = open(container); base == nil {
		return "", nil, false, false
	}
	data, err := base.read("AndroidManifest.xml", maxNetworkConfigBytes)
	if err != nil {
		return "", nil, false, false
	}
	root, err := axml.Parse(data)
	if err != nil || root.Name != "manifest" {
		return "", nil, false, false
	}
	for _, n := range root.Children {
		if n.Name == "application" {
			return n.Attrs["networkSecurityConfig"], base, debuggable || n.Attrs["debuggable"] == "true", true
		}
	}
	return "", base, debuggable, true
}

func pinningRank(s model.ProtectionState) int {
	return slices.Index([]model.ProtectionState{model.ProtectionUnknown, model.ProtectionPresent, model.ProtectionConfigured}, s)
}

// networkConfigPaths resolves a manifest reference, either a compiled resource
// ID or the @xml/name form that app bundles keep.
func networkConfigPaths(p *packageFiles, reference string) []string {
	if hexID, ok := strings.CutPrefix(reference, "@0x"); ok {
		id, err := strconv.ParseUint(hexID, 16, 32)
		if err != nil {
			return nil
		}
		table, err := p.read("resources.arsc", maxResourceTableBytes)
		if err != nil {
			return nil
		}
		paths, err := axml.FilePaths(table, uint32(id))
		if err != nil || len(paths) > 32 {
			return nil
		}
		return paths
	}
	name := strings.TrimPrefix(reference, "@xml/")
	var out []string
	for _, candidate := range p.names {
		if safeResourceName(name) && networkResourceMatches("/"+candidate, name) && len(out) < 32 {
			out = append(out, candidate)
		}
	}
	return out
}

type pinSet struct {
	pins    int
	expires string
	expired bool
}

type pinTotals struct {
	effective, expired, overridden, empty int
	pins                                  int
	domains                               []string
	expirations                           []string
	invalid                               string
}

// evaluatePins follows the platform's XmlConfigSource rules: pins belong to a
// domain-config, nested configs inherit pins and trust anchors, and a pin-set
// stops being enforced once its expiration date has passed.
func evaluatePins(root *axml.Node, debuggable bool, now time.Time) networkPinning {
	var totals pinTotals
	var baseOverrides, debugOverrides bool
	outside := 0
	for _, n := range root.Children {
		switch n.Name {
		case "base-config":
			baseOverrides, _ = overridesPins(n, false)
			outside += countNodes(n, "pin-set")
		case "debug-overrides":
			debugOverrides, _ = overridesPins(n, true)
			outside += countNodes(n, "pin-set")
		}
	}
	for _, n := range root.Children {
		if n.Name == "domain-config" {
			totals.visit(n, nil, baseOverrides, debuggable && debugOverrides, now)
		}
	}
	declared := totals.effective + totals.expired + totals.overridden + totals.empty
	evidence := []model.Evidence{{Kind: "network_security_config", Source: "resource", Detail: totals.describe()}}
	switch {
	case totals.invalid != "":
		return networkPinning{model.ProtectionPresent, "a pin-set is declared, but " + totals.invalid + "; the platform is expected to reject this file", evidence}
	case totals.effective > 0:
		reason := fmt.Sprintf("the referenced network security config declares an unexpired pin-set for %d domain(s)", len(totals.domains))
		if other := declared - totals.effective; other > 0 {
			reason += fmt.Sprintf("; %d other pin-set domain-config(s) are expired, empty or overridden", other)
		}
		return networkPinning{model.ProtectionConfigured, reason, evidence}
	case declared > 0:
		return networkPinning{model.ProtectionPresent, "a pin-set is declared, but every one is expired, empty or bypassed by overridePins, so it is not expected to be enforced", evidence}
	case outside > 0:
		evidence[0].Detail = fmt.Sprintf("%d pin-set element(s) outside a domain-config", outside)
		return networkPinning{model.ProtectionPresent, "a pin-set appears only under base-config or debug-overrides, where it does not pin release traffic", evidence}
	}
	return unknownPinning("the referenced network security config was read and declares no pin-set; pinning in code is reported separately")
}

func (t *pinTotals) describe() string {
	shown := t.domains
	suffix := ""
	if len(shown) > maxReportedDomains {
		suffix = fmt.Sprintf(" and %d more", len(shown)-maxReportedDomains)
		shown = shown[:maxReportedDomains]
	}
	detail := fmt.Sprintf("domain-configs with enforced pins: %d; expired: %d; overridden: %d; empty: %d; valid pins: %d", t.effective, t.expired, t.overridden, t.empty, t.pins)
	if len(shown) > 0 {
		detail += "; pinned domains: " + strings.Join(shown, ", ") + suffix
	}
	if len(t.expirations) > 0 {
		detail += "; expiration: " + strings.Join(t.expirations, ", ")
	}
	return detail
}

func (t *pinTotals) visit(n *axml.Node, inherited *pinSet, inheritedOverride, debugOverride bool, now time.Time) {
	var domains []string
	pins := inherited
	for _, c := range n.Children {
		switch c.Name {
		case "domain":
			if name := strings.TrimSpace(c.Text); name != "" {
				domains = append(domains, boundedText(strings.ToLower(name), 253))
			}
		case "pin-set":
			pins = t.parsePinSet(c, now)
		}
	}
	override := inheritedOverride
	if own, declared := overridesPins(n, false); declared {
		override = own
	}
	if pins != nil && len(domains) > 0 {
		switch {
		case pins.pins == 0:
			t.empty++
		case pins.expired:
			t.expired++
		case override || debugOverride:
			t.overridden++
		default:
			t.effective++
			t.pins += pins.pins
			t.domains = append(t.domains, domains...)
		}
		if pins.expires != "" && len(t.expirations) < maxReportedDomains && !slices.Contains(t.expirations, pins.expires) {
			t.expirations = append(t.expirations, pins.expires)
		}
	}
	for _, c := range n.Children {
		if c.Name == "domain-config" {
			t.visit(c, pins, override, debugOverride, now)
		}
	}
}

func (t *pinTotals) parsePinSet(n *axml.Node, now time.Time) *pinSet {
	set := &pinSet{}
	if value, ok := n.Attrs["expiration"]; ok {
		date, err := time.Parse(time.DateOnly, value)
		if err != nil {
			t.invalid = "its expiration date is not a valid yyyy-MM-dd date"
			return set
		}
		set.expires, set.expired = value, now.After(date)
	}
	for _, c := range n.Children {
		if c.Name != "pin" {
			continue
		}
		digest, err := base64.RawStdEncoding.DecodeString(strings.TrimRight(strings.Join(strings.Fields(c.Text), ""), "="))
		if !strings.EqualFold(c.Attrs["digest"], "SHA-256") || err != nil || len(digest) != 32 {
			t.invalid = "a pin is not a SHA-256 digest"
			continue
		}
		set.pins++
	}
	return set
}

// overridesPins reports whether any certificates entry in the node's own
// trust-anchors overrides pins, and whether the node declares trust-anchors.
func overridesPins(n *axml.Node, byDefault bool) (overrides, declared bool) {
	for _, anchors := range n.Children {
		if anchors.Name != "trust-anchors" {
			continue
		}
		for _, c := range anchors.Children {
			if c.Name != "certificates" {
				continue
			}
			declared = true
			value, ok := c.Attrs["overridePins"]
			if !ok {
				overrides = overrides || byDefault
			} else if !strings.EqualFold(value, "false") && value != "0" {
				overrides = true
			}
		}
	}
	return overrides, declared
}

func countNodes(n *axml.Node, name string) int {
	total := 0
	for _, c := range n.Children {
		if c.Name == name {
			total++
		}
		total += countNodes(c, name)
	}
	return total
}
