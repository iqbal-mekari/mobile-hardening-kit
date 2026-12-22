package analysis

import (
	"encoding/base64"
	"fmt"
	"regexp"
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
	now := req.Now
	if now.IsZero() {
		now = time.Now()
	}
	// Alternative configurations and configuration splits can carry different
	// files. The weakest one is reported, because which one a device picks is
	// not known here.
	var result networkPinning
	judged := false
	unresolved := len(packages) < max(1, len(req.Inspection.SelectedAPKs))
	for _, p := range packages {
		paths, incomplete := networkConfigPaths(p, reference)
		unresolved = unresolved || incomplete
		if p == base && len(paths) == 0 {
			return unknownPinning("the referenced network security config could not be resolved to a file")
		}
		for _, name := range paths {
			data, err := p.read(name, maxNetworkConfigBytes)
			if err != nil {
				return unknownPinning("the referenced network security config could not be read")
			}
			parse := axml.Parse
			if p.bundle {
				parse = axml.ParseProto
			}
			root, err := parse(data)
			if err != nil || root.Name != "network-security-config" {
				return unknownPinning("the referenced network security config could not be decoded")
			}
			current := evaluatePins(root, debuggable, now)
			for j := range current.evidence {
				current.evidence[j].Location = p.location(name)
			}
			if !judged || pinningRank(current.state) < pinningRank(result.state) {
				result, judged = current, true
			}
		}
	}
	if unresolved && result.state == model.ProtectionConfigured {
		result.state = model.ProtectionPresent
		result.reason += ", but another configuration of the same resource could not be read, so pinning may differ between devices"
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
			return n.AndroidAttrs["networkSecurityConfig"], base, debuggable || n.AndroidAttrs["debuggable"] == "true", true
		}
	}
	return "", base, debuggable, true
}

func pinningRank(s model.ProtectionState) int {
	return slices.Index([]model.ProtectionState{model.ProtectionUnknown, model.ProtectionPresent, model.ProtectionConfigured}, s)
}

// networkConfigPaths resolves a manifest reference, either a compiled resource
// ID or the @xml/name form that app bundles keep. unresolved reports that some
// configuration of the resource does not name a file.
func networkConfigPaths(p *packageFiles, reference string) (paths []string, unresolved bool) {
	if hexID, ok := strings.CutPrefix(reference, "@0x"); ok {
		id, err := strconv.ParseUint(hexID, 16, 32)
		if err != nil {
			return nil, false
		}
		table, err := p.read("resources.arsc", maxResourceTableBytes)
		if err != nil {
			return nil, slices.Contains(p.names, "resources.arsc")
		}
		paths, unresolved, err = axml.FilePaths(table, uint32(id))
		if err != nil {
			return nil, true
		}
		return paths, unresolved
	}
	name := strings.TrimPrefix(reference, "@xml/")
	if table := "base/resources.pb"; p.bundle && slices.Contains(p.names, table) {
		data, err := p.read(table, maxResourceTableBytes)
		if err != nil {
			return nil, true
		}
		paths, unresolved, err = axml.ProtoFilePaths(data, "xml", name)
		if err != nil {
			return nil, true
		}
		for i := range paths {
			paths[i] = "base/" + paths[i]
		}
		return paths, unresolved
	}
	for _, candidate := range p.names {
		if safeResourceName(name) && networkResourceMatches("/"+candidate, name) && len(paths) < 32 {
			paths = append(paths, candidate)
		}
	}
	return paths, false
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
	for _, n := range root.Children {
		switch n.Name {
		case "base-config":
			baseOverrides, _ = overridesPins(n, false)
		case "debug-overrides":
			debugOverrides, _ = overridesPins(n, true)
		}
	}
	for _, n := range root.Children {
		if n.Name == "domain-config" {
			totals.visit(n, nil, baseOverrides, debuggable && debugOverrides, now)
		}
	}
	if totals.invalid == "" {
		totals.invalid = rejectedConfig(root, debuggable)
	}
	declared := totals.effective + totals.expired + totals.overridden + totals.empty
	evidence := []model.Evidence{{Kind: "network_security_config", Source: "resource", Detail: totals.describe()}}
	total := countNodes(root, "pin-set")
	switch {
	case total == 0:
		return unknownPinning("the referenced network security config was read and declares no pin-set; pinning in code is reported separately")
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
	}
	evidence[0].Detail = fmt.Sprintf("%d pin-set element(s) outside an active domain-config", total)
	return networkPinning{model.ProtectionPresent, "a pin-set appears only where the platform ignores it for release traffic, such as under debug-overrides", evidence}
}

// rejectedConfig names the first structural rule of the platform's
// XmlConfigSource that the file breaks. The platform rejects the whole file.
func rejectedConfig(root *axml.Node, debuggable bool) string {
	domains := map[string]bool{}
	seen := map[string]bool{}
	for _, n := range root.Children {
		reason := ""
		switch n.Name {
		case "base-config", "debug-overrides":
			if seen[n.Name] {
				return "the file has more than one " + n.Name
			}
			seen[n.Name] = true
			if n.Name == "base-config" || debuggable { // release builds skip debug-overrides
				reason = rejectedEntry(n, domains)
			}
		case "domain-config":
			reason = rejectedEntry(n, domains)
		}
		if reason != "" {
			return reason
		}
	}
	return ""
}

func rejectedEntry(n *axml.Node, domains map[string]bool) string {
	isDomainConfig := n.Name == "domain-config"
	seen := map[string]bool{}
	for _, c := range n.Children {
		switch c.Name {
		case "domain", "pin-set", "domain-config":
			if !isDomainConfig {
				return "the file has a " + c.Name + " in " + n.Name
			}
		case "trust-anchors":
		default:
			continue
		}
		if seen[c.Name] && (c.Name == "pin-set" || c.Name == "trust-anchors") {
			return "one " + n.Name + " has more than one " + c.Name
		}
		seen[c.Name] = true
		switch c.Name {
		case "domain":
			name := strings.ToLower(strings.TrimSpace(c.Text))
			if name == "" || len(c.Children) > 0 {
				return "a domain element is empty or holds other elements"
			}
			if domains[name] {
				return "a domain is listed more than once"
			}
			domains[name] = true
		case "domain-config":
			if reason := rejectedEntry(c, domains); reason != "" {
				return reason
			}
		}
	}
	if isDomainConfig && !seen["domain"] {
		return "a domain-config names no domain"
	}
	return ""
}

var expirationPattern = regexp.MustCompile(`^[ \t]*(\d{1,9})-[ \t]*(\d{1,9})-[ \t]*(\d{1,9})`)

// parseExpiration accepts what the platform's strict SimpleDateFormat accepts
// for yyyy-MM-dd: fields without leading zeros, and text after the date.
func parseExpiration(value string) (time.Time, bool) {
	m := expirationPattern.FindStringSubmatch(value)
	if m == nil {
		return time.Time{}, false
	}
	year, _ := strconv.Atoi(m[1])
	month, _ := strconv.Atoi(m[2])
	day, _ := strconv.Atoi(m[3])
	if year < 1 || year > 9999 || month < 1 || month > 12 || day < 1 || day > 31 {
		return time.Time{}, false
	}
	date := time.Date(year, time.Month(month), day, 0, 0, 0, 0, time.UTC)
	return date, date.Day() == day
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
		date, valid := parseExpiration(value)
		if !valid {
			t.invalid = "its expiration date is not a valid yyyy-MM-dd date"
			return set
		}
		set.expires, set.expired = date.Format(time.DateOnly), now.After(date)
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
