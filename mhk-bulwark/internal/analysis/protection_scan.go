package analysis

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/dex"
	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/model"
)

const (
	maxDEXFiles     = 256
	maxDEXBytes     = 64 << 20
	maxDEXTotal     = 1 << 30
	maxLibappBytes  = 256 << 20
	maxHitExamples  = 3
	flagSecure      = 0x2000
	pinStringMarker = "sha256/"
)

type hit struct {
	class    string
	location string
}

// callers counts code references by the owner of the containing class. Only a
// few example classes per owner are kept.
type callers struct {
	count    map[string]int
	examples map[string][]hit
}

func (c *callers) add(owner string, h hit) {
	if c.count == nil {
		c.count, c.examples = map[string]int{}, map[string][]hit{}
	}
	c.count[owner]++
	if len(c.examples[owner]) < maxHitExamples && !slices.Contains(c.examples[owner], h) {
		c.examples[owner] = append(c.examples[owner], h)
	}
}

type definedClasses struct {
	count    int
	location string
}

type stringHit struct {
	location string
	loaders  callers
}

// protectionFacts is what the bounded scan of one artifact established.
type protectionFacts struct {
	appPrefix string

	dexFiles      int
	dexIncomplete int
	unreadable    int

	classes   map[int]*definedClasses // index into classSignatures
	strings   map[string]*stringHit   // key of exactStrings
	calls     map[callKind]*callers
	pins      int
	pinsAt    string
	pinInCall callers // CertificatePinner.add in a method that also loads a pin
	secure    callers // FLAG_SECURE shown to reach Window.addFlags or setFlags

	r8Marker      string
	namedClasses  int
	shortClasses  int
	nativeFiles   map[int]string // index into nativeSignatures
	libapp        string
	dartKernel    bool // debug builds ship Dart as kernel, not as libapp.so
	libappSkipped bool
	dartURIs      map[int]bool // index into dartSignatures
	dartPins      int
	dartPEMs      int
}

func newProtectionFacts(appID string) *protectionFacts {
	return &protectionFacts{
		appPrefix: appClassPrefix(appID), classes: map[int]*definedClasses{}, strings: map[string]*stringHit{},
		calls: map[callKind]*callers{}, nativeFiles: map[int]string{}, dartURIs: map[int]bool{},
	}
}

func (f *protectionFacts) scan(ctx context.Context, packages []*packageFiles) error {
	total := 0
	for _, p := range packages {
		for _, name := range p.names {
			if err := ctx.Err(); err != nil {
				return err
			}
			base := strings.ToLower(path.Base(name))
			for i, s := range nativeSignatures {
				if base == s.file && f.nativeFiles[i] == "" {
					f.nativeFiles[i] = p.location(name)
				}
			}
			if strings.HasSuffix("/"+name, "/flutter_assets/kernel_blob.bin") {
				f.dartKernel = true
			}
		}
		for _, name := range p.primaryDEX() {
			if err := ctx.Err(); err != nil {
				return err
			}
			f.dexFiles++
			if f.dexFiles > maxDEXFiles || total >= maxDEXTotal {
				f.dexIncomplete++
				continue
			}
			data, err := p.read(name, maxDEXBytes)
			total += len(data)
			if err == nil {
				err = f.scanDEX(ctx, p.location(name), data)
			}
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if err != nil {
				f.dexIncomplete++
			}
		}
	}
	f.scanLibapp(packages)
	return ctx.Err()
}

// scanLibapp reads one ABI only; the Dart code is the same in each.
func (f *protectionFacts) scanLibapp(packages []*packageFiles) {
	for _, abi := range []string{"arm64-v8a", "armeabi-v7a", "x86_64", "x86"} {
		for _, p := range packages {
			for _, name := range p.names {
				if !strings.HasSuffix("/"+name, "/lib/"+abi+"/libapp.so") {
					continue
				}
				f.libapp = p.location(name)
				data, err := p.read(name, maxLibappBytes)
				if err != nil {
					f.libappSkipped = true
					return
				}
				for i, s := range dartSignatures {
					f.dartURIs[i] = bytes.Contains(data, []byte(s.uri))
				}
				f.dartPins = countPins(data)
				f.dartPEMs = countPEMs(data)
				return
			}
		}
	}
}

func countPins(data []byte) int {
	found := map[string]bool{}
	for {
		i := bytes.Index(data, []byte(pinStringMarker))
		if i < 0 {
			return len(found)
		}
		data = data[i:]
		if len(data) >= 51 && isPin(data[:51]) {
			found[string(data[:51])] = true
		}
		data = data[len(pinStringMarker):]
	}
}

func countPEMs(data []byte) int {
	const header = "-----BEGIN CERTIFICATE-----"
	n := 0
	for {
		i := bytes.Index(data, []byte(header))
		if i < 0 {
			return n
		}
		data = data[i+len(header):]
		// A bare header is common in PEM parsers; a body starts with a DER SEQUENCE.
		if bytes.HasPrefix(bytes.TrimLeft(data[:min(len(data), 8)], "\r\n "), []byte("MI")) {
			n++
		}
	}
}

// isPin accepts "sha256/" followed by the base64 form of a 32-byte digest.
func isPin(s []byte) bool {
	digest, ok := bytes.CutPrefix(s, []byte(pinStringMarker))
	if !ok || len(digest) != 44 {
		return false
	}
	decoded, err := base64.StdEncoding.DecodeString(string(digest))
	return err == nil && len(decoded) == 32
}

func (f *protectionFacts) scanDEX(ctx context.Context, location string, data []byte) error {
	d, err := dex.Parse(data)
	if err != nil {
		return err
	}
	// A later failure in this file does not invalidate what was already read.
	var failures []error
	labels, pins, err := f.scanStrings(ctx, d, location)
	failures = append(failures, err)
	targets := map[uint16]callKind{}
	for i := uint32(0); i < d.NumMethods(); i++ {
		m, err := d.Method(i)
		if err != nil {
			failures = append(failures, err)
			break
		}
		if kind := classifyCall(m.Class, m.Name); kind != 0 {
			targets[uint16(i)] = kind
		}
	}
	constants := &registerConstants{epoch: 1}
	for i := uint32(0); i < d.NumClasses(); i++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		c, err := d.Class(i)
		if err != nil {
			failures = append(failures, err)
			break
		}
		f.recordClass(c.Descriptor, location)
		if len(targets) == 0 && len(labels) == 0 {
			continue
		}
		scanner := codeScanner{
			ctx: ctx, constants: constants, facts: f, targets: targets, labels: labels, pins: pins,
			owner: classOwner(c.Descriptor, f.appPrefix), at: hit{boundedText(className(c.Descriptor), 200), location},
			inPinner:    strings.HasPrefix(c.Descriptor, "Lokhttp3/") || strings.HasPrefix(c.Descriptor, "Lcom/squareup/okhttp/"),
			inIntegrity: strings.HasPrefix(c.Descriptor, "Lcom/google/android/play/core/integrity/"),
		}
		if err := d.EachCode(c, scanner.method); err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			failures = append(failures, err)
			if errors.Is(err, dex.ErrBudget) {
				break
			}
		}
	}
	return errors.Join(failures...)
}

func (f *protectionFacts) scanStrings(ctx context.Context, d *dex.File, location string) (map[uint32]string, map[uint32]bool, error) {
	labels, pins := map[uint32]string{}, map[uint32]bool{}
	for i := uint32(0); i < d.NumStrings(); i++ {
		if i%4096 == 0 && ctx.Err() != nil {
			return labels, pins, ctx.Err()
		}
		s, err := d.String(i)
		if err != nil {
			return labels, pins, err
		}
		if len(s) > 1024 {
			continue
		}
		if _, ok := exactStrings[string(s)]; ok {
			labels[i] = string(s)
			if f.strings[string(s)] == nil {
				f.strings[string(s)] = &stringHit{location: location}
			}
		} else if isPin(s) {
			pins[i] = true
			f.pins++
			if f.pinsAt == "" {
				f.pinsAt = location
			}
		} else if bytes.HasPrefix(s, []byte("~~R8{")) && f.r8Marker == "" {
			f.r8Marker = location
		}
	}
	return labels, pins, nil
}

func className(descriptor string) string {
	return strings.ReplaceAll(strings.TrimSuffix(strings.TrimPrefix(descriptor, "L"), ";"), "/", ".")
}

func (f *protectionFacts) recordClass(descriptor, location string) {
	for i, s := range classSignatures {
		if strings.HasPrefix(descriptor, s.prefix) {
			if f.classes[i] == nil {
				f.classes[i] = &definedClasses{location: location}
			}
			f.classes[i].count++
		}
	}
	// Known libraries are excluded because several ship already shortened names.
	if classOwner(descriptor, "") == ownerThirdParty {
		return
	}
	name := strings.TrimSuffix(strings.TrimPrefix(descriptor, "L"), ";")
	name, _, _ = strings.Cut(name[strings.LastIndexByte(name, '/')+1:], "$")
	if name == "" || name == "R" { // R classes are generated under that name
		return
	}
	f.namedClasses++
	if utf8.RuneCountInString(name) <= maxShortName {
		f.shortClasses++
	}
}

// registerConstants maps registers to known constants. Clearing it is constant
// time, because hostile code can force a clear at every instruction.
type registerConstants struct {
	values [1 << 16]int32
	epochs [1 << 16]uint64
	epoch  uint64
}

func (r *registerConstants) set(register uint16, value int32) {
	r.values[register], r.epochs[register] = value, r.epoch
}
func (r *registerConstants) forget(register uint16) { r.epochs[register] = 0 }
func (r *registerConstants) clear()                 { r.epoch++ }
func (r *registerConstants) get(register uint16) argument {
	return argument{r.values[register], r.epochs[register] == r.epoch}
}

type codeScanner struct {
	ctx         context.Context
	facts       *protectionFacts
	targets     map[uint16]callKind
	labels      map[uint32]string
	pins        map[uint32]bool
	owner       string
	at          hit
	inPinner    bool
	inIntegrity bool
	constants   *registerConstants
}

// method records references in one method body. Register constants are tracked
// only across straight-line instructions, so a recorded FLAG_SECURE argument
// always reaches the call from the constant that precedes it.
func (s *codeScanner) method(code dex.Code) error {
	if err := s.ctx.Err(); err != nil {
		return err
	}
	constants := s.constants
	constants.clear()
	loadsPin, addsPin := false, false
	for i := 0; i < code.Len(); {
		width, err := code.Width(i)
		if err != nil {
			return err
		}
		unit := code.Unit(i)
		op, wide, narrow := byte(unit), unit>>8, unit>>8&0xf
		switch {
		case op == 0x12:
			constants.set(narrow, int32(int16(unit))>>12)
		case op == 0x13:
			constants.set(wide, int32(int16(code.Unit(i+1))))
		case op == 0x14:
			constants.set(wide, int32(uint32(code.Unit(i+1))|uint32(code.Unit(i+2))<<16))
		case op == 0x15:
			constants.set(wide, int32(uint32(code.Unit(i+1))<<16))
		case op == 0x1a || op == 0x1b:
			constants.forget(wide)
			index := uint32(code.Unit(i + 1))
			if op == 0x1b {
				index |= uint32(code.Unit(i+2)) << 16
			}
			if label, ok := s.labels[index]; ok {
				s.facts.strings[label].loaders.add(s.owner, s.at)
			}
			loadsPin = loadsPin || s.pins[index]
		case op >= 0x6e && op <= 0x72 || op >= 0x74 && op <= 0x78:
			if kind := s.targets[code.Unit(i+1)]; kind != 0 {
				addsPin = addsPin || kind == callPinnerAdd
				s.call(kind, invokeArguments(code, i, constants))
			}
		case op == 0x0b || op == 0x04 || op == 0x05 || op == 0x53 || op == 0x61 || op >= 0x16 && op <= 0x19:
			register := wide
			if op == 0x04 || op == 0x53 {
				register = narrow
			}
			constants.forget(register)
			constants.forget(register + 1)
		case op == 0x01 || op == 0x07 || op >= 0x52 && op <= 0x58:
			constants.forget(narrow)
		case op == 0x02 || op == 0x08 || op == 0x0a || op == 0x0c || op == 0x1c || op == 0x22 || op >= 0x60 && op <= 0x66:
			constants.forget(wide)
		case unit == 0x0000 || op == 0x1f || op >= 0x59 && op <= 0x5f || op >= 0x67 && op <= 0x6d:
			// No register is written.
		default:
			constants.clear()
		}
		i += width
	}
	if loadsPin && addsPin && !s.inPinner {
		s.facts.pinInCall.add(s.owner, s.at)
	}
	return nil
}

// argument is an invoke operand whose constant value is known.
type argument struct {
	value int32
	known bool
}

func invokeArguments(code dex.Code, i int, constants *registerConstants) [3]argument {
	unit, first := code.Unit(i), code.Unit(i+2)
	count := unit >> 12
	register := func(n uint16) uint16 { return first >> (4 * n) & 0xf }
	if byte(unit) >= 0x74 {
		count = unit >> 8
		register = func(n uint16) uint16 { return first + n }
	}
	var out [3]argument
	for n := range min(count, 3) {
		out[n] = constants.get(register(n))
	}
	return out
}

func (s *codeScanner) call(kind callKind, args [3]argument) {
	secure := args[1].known && args[1].value&flagSecure != 0
	switch kind {
	case callPinnerAdd:
		if s.inPinner {
			return
		}
	case callIntegrityToken:
		if s.inIntegrity {
			return
		}
	case callSetFlags:
		secure = secure && args[2].known && args[2].value&flagSecure != 0
		fallthrough
	case callAddFlags:
		if secure {
			s.facts.secure.add(s.owner, s.at)
		}
		return
	}
	if s.facts.calls[kind] == nil {
		s.facts.calls[kind] = &callers{}
	}
	s.facts.calls[kind].add(s.owner, s.at)
}

// analyzeProtections builds the protection inventory of an Android artifact.
// Problems with the artifact make entries less certain; only cancellation and
// host failures are returned as errors.
func analyzeProtections(ctx context.Context, req Request, inv *Inventory) ([]model.Protection, []string, error) {
	root, err := os.OpenRoot(req.Root)
	if err != nil {
		return nil, nil, err
	}
	defer root.Close()
	packages, unreadable, err := openPackages(ctx, req, root)
	if err != nil {
		return nil, nil, err
	}
	defer closePackages(packages)
	facts := newProtectionFacts(req.Artifact.Identity.AppID)
	facts.unreadable = unreadable
	if err := facts.scan(ctx, packages); err != nil {
		return nil, nil, err
	}
	pinning := inspectNetworkPinning(req, inv, packages)
	var limitations []string
	if facts.dexIncomplete > 0 || facts.unreadable > 0 {
		limitations = append(limitations, fmt.Sprintf("protection inventory is incomplete: %d of %d DEX file(s) were not fully read and %d split container(s) could not be opened", facts.dexIncomplete, facts.dexFiles, facts.unreadable))
	}
	return facts.protections(pinning), limitations, nil
}
