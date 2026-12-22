package lab

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"sync"

	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/ingest"
)

// Descriptor names one visibly separate owned lab application. Requests never carry these values;
// the target application ID of the immutable artifact must match a reviewed descriptor.
type Descriptor struct {
	Platform string // android | ios_simulator
	AppID    string // must end in .lab
	Flavor   string // native | flutter
	// Activity is the Android launcher component class ("pkg/.Class" is built from AppID + Activity).
	Activity string
	// ArgStyle is how the first command is passed: "split" (--mhk-lab-command JSON
	// as two argv entries) or "joined" (one argv entry "--mhk-lab-command JSON").
	ArgStyle string
	// ExtraFramework marks the iOS lab fixture that adds an extra bundled framework.
	ExtraFramework bool
}

func (d Descriptor) validate() error {
	if !labAppIDPattern.MatchString(d.AppID) {
		return errors.New("lab descriptor application ID must end in .lab")
	}
	switch d.Platform {
	case PlatformAndroid:
		if d.Activity == "" || strings.ContainsAny(d.Activity, " '\"\\;|&$`") {
			return errors.New("lab descriptor requires a safe Android activity")
		}
	case PlatformIOSSimulator:
		if d.ArgStyle != "split" && d.ArgStyle != "joined" {
			return errors.New("lab descriptor requires an iOS arg style")
		}
	default:
		return errors.New("lab descriptor has unsupported platform")
	}
	return nil
}

func (d Descriptor) component() string {
	return d.AppID + "/" + d.Activity
}

// defaultLabs are the reviewed lab applications built from this repository.
var defaultLabs = []Descriptor{
	{Platform: PlatformAndroid, AppID: "com.mekari.mobile_hardening_kit.sample.lab", Flavor: "native", Activity: ".LabActivity"},
	{Platform: PlatformAndroid, AppID: "com.mekari.mobile_hardening_kit_example.lab", Flavor: "flutter", Activity: "com.mekari.mobile_hardening_kit_example.OwnedLabActivity"},
	{Platform: PlatformIOSSimulator, AppID: "com.mekari.mobilehardeningkit.lab", Flavor: "native", ArgStyle: "split"},
	{Platform: PlatformIOSSimulator, AppID: "com.mekari.mobilehardeningkit.extra.lab", Flavor: "native", ArgStyle: "split", ExtraFramework: true},
	{Platform: PlatformIOSSimulator, AppID: "com.mekari.mobileHardeningKitExample.lab", Flavor: "flutter", ArgStyle: "joined"},
}

func (s *Service) descriptorFor(platform, appID string) (Descriptor, bool) {
	for _, d := range s.labs {
		if d.Platform == platform && d.AppID == appID {
			return d, true
		}
	}
	return Descriptor{}, false
}

// shellQuote single-quotes a string for the Android device shell that adb shell invokes.
func shellQuote(v string) string { return "'" + strings.ReplaceAll(v, "'", `'\''`) + "'" }

// fileSHA256 streams a regular file (no symlink) through SHA-256.
func fileSHA256(path string) (string, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return "", errors.New("input is unavailable")
	}
	if !fi.Mode().IsRegular() {
		return "", errors.New("input is not a regular file")
	}
	f, err := os.Open(path)
	if err != nil {
		return "", errors.New("input is unavailable")
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", errors.New("input read failed")
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

const maxDigestFiles = ingest.MaxFiles

// dirDigest is the canonical content-tree digest used for source snapshots and installed apps.
func dirDigest(root string) (string, error) {
	return canonicalDirDigest(root, nil, false)
}

type digestEntry struct {
	kind   byte
	size   int64
	sha256 string
	target string
}

// canonicalDirDigest serializes relative paths, file types, sizes and file hashes without host
// permission bits, which can be normalized by the platform installer. Optional inspection records
// make the same bounded walk verify the extracted tree against its immutable container members.
func canonicalDirDigest(root string, expected map[string]ingest.File, rejectSymlinks bool) (string, error) {
	if !filepath.IsAbs(root) {
		return "", errors.New("bundle digest failed")
	}
	rootInfo, err := os.Lstat(root)
	if err != nil || !rootInfo.IsDir() || rootInfo.Mode()&os.ModeSymlink != 0 {
		return "", errors.New("bundle digest failed")
	}
	rootFS, err := os.OpenRoot(root)
	if err != nil {
		return "", errors.New("bundle digest failed")
	}
	defer rootFS.Close()
	openedRoot, err := rootFS.Stat(".")
	if err != nil || !openedRoot.IsDir() || !os.SameFile(rootInfo, openedRoot) {
		return "", errors.New("bundle digest failed")
	}

	entries := make(map[string]digestEntry)
	var totalBytes int64
	count := 0
	err = fs.WalkDir(rootFS.FS(), ".", func(relative string, _ fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		count++
		if count > maxDigestFiles {
			return errors.New("bundle exceeds file limit")
		}
		if relative == "." {
			return nil
		}
		info, err := rootFS.Lstat(relative)
		if err != nil {
			return err
		}
		switch {
		case info.Mode()&os.ModeSymlink != 0:
			if rejectSymlinks {
				return errors.New("bundle contains a symlink")
			}
			target, err := rootFS.Readlink(relative)
			if err != nil {
				return err
			}
			entries[relative] = digestEntry{kind: 'L', target: target}
		case info.IsDir():
			entries[relative] = digestEntry{kind: 'D'}
		case info.Mode().IsRegular():
			if info.Size() < 0 || info.Size() > ingest.MaxMemberBytes || totalBytes > ingest.MaxExpandedBytes-info.Size() {
				return errors.New("bundle exceeds expanded byte limit")
			}
			totalBytes += info.Size()
			var expectedSHA string
			if expected != nil {
				record, exists := expected[relative]
				if !exists || info.Size() != record.Size {
					return errors.New("bundle contents do not match inspected members")
				}
				expectedSHA = record.SHA256
				delete(expected, relative)
			}
			file, err := rootFS.Open(relative)
			if err != nil {
				return err
			}
			openedInfo, statErr := file.Stat()
			if statErr != nil || !openedInfo.Mode().IsRegular() || !os.SameFile(info, openedInfo) || openedInfo.Size() != info.Size() {
				_ = file.Close()
				return errors.New("bundle file changed while opening")
			}
			h := sha256.New()
			n, copyErr := io.Copy(h, io.LimitReader(file, info.Size()+1))
			afterInfo, afterErr := file.Stat()
			closeErr := file.Close()
			if copyErr != nil || afterErr != nil || closeErr != nil || n != info.Size() ||
				!os.SameFile(openedInfo, afterInfo) || afterInfo.Size() != info.Size() {
				return errors.New("bundle file could not be hashed within its size bound")
			}
			digest := hex.EncodeToString(h.Sum(nil))
			if expected != nil && digest != expectedSHA {
				return errors.New("bundle contents do not match inspected members")
			}
			entries[relative] = digestEntry{kind: 'F', size: info.Size(), sha256: digest}
		default:
			return errors.New("bundle contains unsupported file type")
		}
		return nil
	})
	if err != nil || (expected != nil && len(expected) != 0) {
		return "", errors.New("bundle contents do not match inspected members")
	}
	paths := make([]string, 0, len(entries))
	for p := range entries {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	h := sha256.New()
	for _, p := range paths {
		entry := entries[p]
		switch entry.kind {
		case 'L':
			fmt.Fprintf(h, "L %s %s\n", p, entry.target)
		case 'D':
			fmt.Fprintf(h, "D %s\n", p)
		case 'F':
			fmt.Fprintf(h, "F %s %d %s\n", p, entry.size, entry.sha256)
		}
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// inspectedDirDigest binds an extracted app tree to the immutable member records produced while
// inspecting its canonical container.
func inspectedDirDigest(bundle string, extractionRoot string, files []ingest.File) (string, error) {
	if !filepath.IsAbs(bundle) || !filepath.IsAbs(extractionRoot) || len(files) == 0 || len(files) > maxDigestFiles {
		return "", errors.New("bundle inspection binding failed")
	}
	rootInfo, err := os.Lstat(extractionRoot)
	if err != nil || !rootInfo.IsDir() || rootInfo.Mode()&os.ModeSymlink != 0 {
		return "", errors.New("bundle inspection binding failed")
	}
	rel, err := filepath.Rel(extractionRoot, bundle)
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return "", errors.New("bundle inspection binding failed")
	}
	currentDir := extractionRoot
	for _, segment := range strings.Split(rel, string(filepath.Separator)) {
		currentDir = filepath.Join(currentDir, segment)
		info, err := os.Lstat(currentDir)
		if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			return "", errors.New("bundle inspection binding failed")
		}
	}
	prefix := filepath.ToSlash(rel) + "/"
	expected := make(map[string]ingest.File, len(files))
	var expectedBytes int64
	for _, file := range files {
		if !strings.HasPrefix(file.Path, prefix) {
			return "", errors.New("bundle inspection binding failed")
		}
		member := strings.TrimPrefix(file.Path, prefix)
		if member == "" || path.Clean(member) != member || path.IsAbs(member) || strings.ContainsAny(member, "\\\x00") ||
			file.Size < 0 || file.Size > ingest.MaxMemberBytes || expectedBytes > ingest.MaxExpandedBytes-file.Size ||
			!hashPattern.MatchString(file.SHA256) {
			return "", errors.New("bundle inspection binding failed")
		}
		expectedBytes += file.Size
		if _, exists := expected[member]; exists {
			return "", errors.New("bundle inspection binding failed")
		}
		expected[member] = file
	}
	return canonicalDirDigest(bundle, expected, true)
}

// containedFile resolves base/rel... and proves the real path stays inside base and is a regular file.
func containedFile(base string, rel ...string) (string, error) {
	realBase, err := filepath.EvalSymlinks(base)
	if err != nil {
		return "", errors.New("container is unavailable")
	}
	p := filepath.Join(append([]string{realBase}, rel...)...)
	real, err := filepath.EvalSymlinks(p)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return "", errNoEvidenceYet
		}
		return "", errors.New("evidence file is unreadable")
	}
	if real != realBase && !strings.HasPrefix(real, realBase+string(filepath.Separator)) {
		return "", errors.New("evidence path escapes the owned container")
	}
	fi, err := os.Lstat(real)
	if err != nil || !fi.Mode().IsRegular() {
		return "", errors.New("evidence file is not a regular file")
	}
	return real, nil
}

// gatedInput is a controlled stdin for interactive debugger/instrument clients: it yields the first
// text immediately, blocks until release (or ctx end), then yields the closing text and EOF.
type gatedInput struct {
	ctx     context.Context
	first   string
	closing string
	release chan struct{}
	once    sync.Once
	stage   int
	buf     []byte
}

func newGatedInput(ctx context.Context, first, closing string) *gatedInput {
	return &gatedInput{ctx: ctx, first: first, closing: closing, release: make(chan struct{})}
}

// Release lets the closing text flow. It is idempotent.
func (g *gatedInput) Release() { g.once.Do(func() { close(g.release) }) }

// Close unblocks a pending read and permits the configured closing text to flow.
func (g *gatedInput) Close() error {
	g.Release()
	return nil
}

func (g *gatedInput) Read(p []byte) (int, error) {
	for {
		if len(g.buf) > 0 {
			n := copy(p, g.buf)
			g.buf = g.buf[n:]
			return n, nil
		}
		switch g.stage {
		case 0:
			g.stage = 1
			g.buf = []byte(g.first)
		case 1:
			select {
			case <-g.release:
			case <-g.ctx.Done():
			}
			g.stage = 2
			g.buf = []byte(g.closing)
		default:
			return 0, io.EOF
		}
	}
}
