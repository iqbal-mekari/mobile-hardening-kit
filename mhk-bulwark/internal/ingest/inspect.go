package ingest

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"debug/macho"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/jobs"
	"howett.net/plist"
)

const (
	MaxInputBytes    int64 = 2 << 30
	MaxExpandedBytes int64 = 8 << 30
	MaxMemberBytes   int64 = 1 << 30
	MaxFiles               = 100000
	MaxDepth               = 3
)

type CommandRunner func(context.Context, jobs.ProcessSpec) (jobs.ProcessResult, error)
type Options struct {
	ScratchDir, Platform, AAPTPath, APKSignerPath, BundletoolPath, JavaPath, CodesignPath, ExpectedSignerIdentity string
	SelectedAPKs                                                                                                  []string
	Runner                                                                                                        CommandRunner
}
type APKMember struct {
	Path      string   `json:"path"`
	SHA256    string   `json:"sha256"`
	SplitID   string   `json:"split_id"`
	Module    string   `json:"module"`
	ABIs      []string `json:"abis"`
	MinSDK    int      `json:"min_sdk"`
	TargetSDK int      `json:"target_sdk"`
	Base      bool     `json:"base"`
}
type SelectionRequiredError struct{ Candidates []APKMember }

func (e *SelectionRequiredError) Error() string { return "APK member selection required" }

type Identity struct{ AppID, Version, Build, Platform, SignerSHA256, SignerIdentity string }
type AndroidMetadata struct {
	MinSDK, TargetSDK      int
	Debuggable             bool
	Split                  string
	Module                 string
	configForSplit         string
	usesSplit              []string
	isFeatureSplit         bool
	hasMinSDK              bool
	hasTargetSDK           bool
	hasDebuggable          bool
	hasManifestSplit       bool
	multipleManifestSplits bool
}
type IOSMetadata struct {
	BundleID, Version, Build, Executable string
	MinimumOS                            string
}
type File struct {
	Path   string
	Size   int64
	SHA256 string
	// StoredPath is where the file was extracted when that is not Path.
	StoredPath string `json:",omitempty"`
}

// ExtractedPath is the file's location below the extraction directory.
func (f File) ExtractedPath() string {
	if f.StoredPath != "" {
		return f.StoredPath
	}
	return f.Path
}

type NestedFile struct {
	EntryID, RelativeExtractedPath string
	ContainerPath, ContainerSHA256 string
	SHA256, ABI, SplitID, Module   string
	Architecture                   string
	Size                           int64
}
type SelectedResource struct {
	EntryID, RelativeExtractedPath string
	ContainerPath, ContainerSHA256 string
	SHA256, SplitID, Module        string
	Size                           int64
}
type CodeImage struct {
	Path           string
	Architectures  []string
	Encrypted      bool
	EncryptionInfo []string
}
type AndroidManifestEvidence struct {
	xml             []byte
	sourcePath      string
	containerPath   string
	containerSHA256 string
	splitID         string
	module          string
}

func (e AndroidManifestEvidence) XML() []byte {
	return append([]byte(nil), e.xml...)
}
func (e AndroidManifestEvidence) SourcePath() string      { return e.sourcePath }
func (e AndroidManifestEvidence) ContainerPath() string   { return e.containerPath }
func (e AndroidManifestEvidence) ContainerSHA256() string { return e.containerSHA256 }
func (e AndroidManifestEvidence) SplitID() string         { return e.splitID }
func (e AndroidManifestEvidence) Module() string          { return e.module }

type Inspection struct {
	Kind              string
	Identity          Identity
	Android           *AndroidMetadata
	IOS               *IOSMetadata
	Files             []File
	CodeImages        []CodeImage
	NestedFiles       []NestedFile
	SelectedResources []SelectedResource
	APKMembers        []APKMember
	SelectedAPKs      []string
	VariantSHA256     string
	Limitations       []string
	androidManifests  []AndroidManifestEvidence
}

func (i Inspection) AndroidManifests() []AndroidManifestEvidence {
	return append([]AndroidManifestEvidence(nil), i.androidManifests...)
}

type Inspector struct{ Options Options }
type requiredToolError struct{ Tool string }

func (e requiredToolError) Error() string { return "required inspection tool unavailable: " + e.Tool }
func RequiredTool(err error) string {
	var e requiredToolError
	if errors.As(err, &e) {
		return e.Tool
	}
	return ""
}

type member struct {
	name string
	file *zip.File
	size int64
	// stored replaces name on disk for a case twin, otherwise it is empty.
	stored string
}

func (m member) diskPath() string {
	if m.stored != "" {
		return m.stored
	}
	return m.name
}

func (i Inspector) Inspect(ctx context.Context, inputPath string) (Inspection, error) {
	var out Inspection
	st, err := os.Lstat(inputPath)
	if err != nil {
		return out, err
	}
	if st.Mode()&os.ModeSymlink != 0 || !st.IsDir() && !st.Mode().IsRegular() {
		return out, errors.New("artifact input must be a regular file or bundle directory")
	}
	if st.Size() > MaxInputBytes && !st.IsDir() {
		return out, errors.New("artifact exceeds input byte limit")
	}
	if st.IsDir() {
		return i.inspectDirectory(ctx, inputPath)
	}
	if i.Options.ScratchDir == "" || !filepath.IsAbs(i.Options.ScratchDir) {
		return out, errors.New("absolute job scratch directory required")
	}
	scratchInfo, err := os.Lstat(i.Options.ScratchDir)
	if err != nil || !scratchInfo.IsDir() || scratchInfo.Mode()&os.ModeSymlink != 0 {
		return out, errors.New("job scratch must be an existing real directory")
	}
	zr, err := zip.OpenReader(inputPath)
	if err != nil {
		return out, errors.New("unsupported or malformed artifact container")
	}
	defer zr.Close()
	members, err := validateZip(zr.File)
	if err != nil {
		return out, err
	}
	if err = validateNestedArchivesWithRootCount(members, 1, len(zr.File), MaxFiles, MaxExpandedBytes); err != nil {
		return out, err
	}
	kind := recognize(members)
	if kind == "" {
		return out, errors.New("unrecognized artifact contents")
	}
	if len(i.Options.SelectedAPKs) > 0 && kind != "apks" && kind != "xapk" {
		return out, errors.New("APK member selectors are only valid for APK-set inputs")
	}
	out.Kind = kind
	out.Identity.Platform = map[string]string{"apk": "android", "aab": "android", "apks": "android", "xapk": "android", "ipa": "ios", "app": "ios"}[kind]
	root := ""
	var info []byte
	if kind == "ipa" {
		for _, m := range members {
			appRoot, isMainAppPlist := iosAppPlistRoot(m.name)
			if !isMainAppPlist {
				continue
			}
			if info != nil {
				return out, errors.New("ambiguous app roots")
			}
			root = appRoot
			info, err = readMember(m, 16<<20)
			if err != nil {
				return out, err
			}
		}
	}
	var expanded int64
	for _, m := range members {
		if expanded > MaxExpandedBytes-m.size {
			return out, errors.New("expanded artifact exceeds byte limit")
		}
		expanded += m.size
	}
	if out.Identity.Platform == "ios" {
		if info == nil {
			return out, errors.New("iOS bundle Info.plist missing")
		}
		if err = decodeIOS(&out, info); err != nil {
			return out, err
		}
	}
	if kind == "aab" {
		if i.Options.BundletoolPath == "" || i.Options.JavaPath == "" {
			return out, requiredToolError{"bundletool and Java"}
		}
		if err = i.aabManifest(ctx, inputPath, &out); err != nil {
			return out, err
		}
		out.Limitations = append(out.Limitations, "AAB upload certificate is not an installed-app signing identity")
	}
	for _, m := range members {
		if root != "" && !strings.HasPrefix(m.name, root) {
			continue
		}
		b, e := readMember(m, MaxMemberBytes)
		if e != nil {
			return Inspection{}, e
		}
		if kind != "apks" && kind != "xapk" {
			sum := sha256.Sum256(b)
			out.Files = append(out.Files, File{Path: m.name, Size: int64(len(b)), SHA256: hex.EncodeToString(sum[:]), StoredPath: m.stored})
		}
		if kind == "ipa" && isMachO(b) {
			ci, e := inspectMachO(m.name, b)
			if e != nil {
				return Inspection{}, e
			}
			out.CodeImages = append(out.CodeImages, ci)
		}
		if kind == "apk" && strings.HasPrefix(m.name, "lib/") && strings.HasSuffix(strings.ToLower(m.name), ".so") {
			ci, nativeErr := inspectAndroidNativeLibrary(m.name, b)
			if nativeErr != nil {
				return Inspection{}, nativeErr
			}
			out.CodeImages = append(out.CodeImages, ci)
		}
	}
	if kind == "apk" {
		if i.Options.APKSignerPath == "" {
			return out, requiredToolError{"apksigner"}
		}
		if i.Options.AAPTPath == "" {
			return out, requiredToolError{"aapt"}
		}
		if err = i.androidSigner(ctx, inputPath, &out); err != nil {
			return Inspection{}, err
		}
		if err = i.androidManifest(ctx, inputPath, &out); err != nil {
			return Inspection{}, err
		}
	}
	if kind == "apks" || kind == "xapk" {
		if err = i.inspectSplitMembers(ctx, members, &out); err != nil {
			return Inspection{}, err
		}
	}
	if kind == "apks" || kind == "xapk" {
		selected := make(map[string]bool, len(out.SelectedAPKs))
		for _, path := range out.SelectedAPKs {
			selected[path] = true
		}
		selectedMembers := make([]member, 0, len(selected))
		for _, m := range members {
			if selected[m.name] {
				selectedMembers = append(selectedMembers, m)
			}
		}
		if err = extractValidated(selectedMembers, i.Options.ScratchDir); err != nil {
			return Inspection{}, err
		}
	} else if err = extractValidated(members, i.Options.ScratchDir); err != nil {
		return Inspection{}, err
	}
	if out.Identity.Platform == "ios" {
		if err = i.verifyIOSSignature(ctx, filepath.Join(i.Options.ScratchDir, filepath.FromSlash(strings.TrimSuffix(root, "/"))), &out); err != nil {
			return Inspection{}, err
		}
	}
	sort.Slice(out.Files, func(a, b int) bool { return out.Files[a].Path < out.Files[b].Path })
	return out, nil
}

// validateZip rejects unsafe archives. Names that differ only in case would
// share one file on a case-insensitive disk. Resource shortening produces such
// names under res/, so there the later twin gets its own path on disk.
func validateZip(fs []*zip.File) ([]member, error) {
	if len(fs) > MaxFiles {
		return nil, errors.New("archive file count exceeds limit")
	}
	seen := map[string]string{} // case-folded name to first spelling
	dirs := map[string]string{} // the same for parent directories
	exact := map[string]bool{}
	out := make([]member, 0, len(fs))
	var total int64
	for _, f := range fs {
		n := strings.ReplaceAll(f.Name, "\\", "/")
		if strings.ContainsRune(n, 0) || strings.HasPrefix(n, "/") || filepath.IsAbs(n) || hasWindowsDrivePrefix(n) {
			return nil, errors.New("unsafe archive path")
		}
		clean := make([]string, 0)
		for _, p := range strings.Split(n, "/") {
			if p == "" || p == "." {
				continue
			}
			if p == ".." {
				return nil, errors.New("archive traversal path")
			}
			clean = append(clean, p)
		}
		n = strings.Join(clean, "/")
		if n == "" || hasWindowsDrivePrefix(n) {
			return nil, errors.New("unsafe archive path")
		}
		key := strings.ToLower(n)
		resource := strings.HasPrefix(n, "res/")
		stored := ""
		if prev, ok := seen[key]; ok {
			if exact[n] || !resource || !strings.HasPrefix(prev, "res/") {
				return nil, fmt.Errorf("duplicate/case-colliding archive member %q and %q", prev, n)
			}
			stored = twinPath(n)
		} else {
			seen[key] = n
		}
		exact[n] = true
		dir := path.Dir(n)
		if prev, ok := dirs[strings.ToLower(dir)]; !ok {
			dirs[strings.ToLower(dir)] = dir
		} else if prev != dir && resource {
			stored = twinPath(n)
		}
		mode := f.Mode()
		if mode&os.ModeSymlink != 0 || mode&os.ModeType != 0 && !mode.IsDir() && !mode.IsRegular() {
			return nil, errors.New("archive contains link or special file")
		}
		if f.UncompressedSize64 > uint64(MaxMemberBytes) {
			return nil, errors.New("archive member exceeds limit")
		}
		total += int64(f.UncompressedSize64)
		if total > MaxExpandedBytes {
			return nil, errors.New("expanded artifact exceeds byte limit")
		}
		if !mode.IsDir() {
			out = append(out, member{n, f, int64(f.UncompressedSize64), stored})
		}
	}
	return out, nil
}

func twinPath(name string) string {
	sum := sha256.Sum256([]byte(name))
	return ".case-twins/" + hex.EncodeToString(sum[:])
}

func hasWindowsDrivePrefix(path string) bool {
	return len(path) >= 2 &&
		((path[0] >= 'A' && path[0] <= 'Z') || (path[0] >= 'a' && path[0] <= 'z')) &&
		path[1] == ':'
}

type nestedArchiveBudget struct {
	files    int
	expanded int64
}

func validateNestedArchives(ms []member, depth int) error {
	return validateNestedArchivesWithLimits(ms, depth, MaxFiles, MaxExpandedBytes)
}

func validateNestedArchivesWithLimits(ms []member, depth int, fileLimit int, byteLimit int64) error {
	return validateNestedArchivesWithRootCount(ms, depth, len(ms), fileLimit, byteLimit)
}

func validateNestedArchivesWithRootCount(ms []member, depth int, rootCount int, fileLimit int, byteLimit int64) error {
	budget := nestedArchiveBudget{files: rootCount}
	for _, m := range ms {
		if !budget.addBytes(m.size, byteLimit) {
			return errors.New("nested expanded bytes exceed limit")
		}
	}
	return validateNestedArchivesWithBudget(ms, depth, fileLimit, byteLimit, &budget)
}

func (b *nestedArchiveBudget) addBytes(size, limit int64) bool {
	if size < 0 || size > limit-b.expanded {
		return false
	}
	b.expanded += size
	return true
}

func validateNestedArchivesWithBudget(ms []member, depth int, fileLimit int, byteLimit int64, budget *nestedArchiveBudget) error {
	if budget.files > fileLimit {
		return errors.New("nested archive file count exceeds limit")
	}
	for _, m := range ms {
		b, e := readMember(m, MaxMemberBytes)
		if e != nil {
			return e
		}
		if len(b) < 4 || !bytes.Equal(b[:4], []byte{'P', 'K', 3, 4}) {
			continue
		}
		if depth >= MaxDepth {
			return errors.New("archive nesting depth exceeded")
		}
		z, e := zip.NewReader(bytes.NewReader(b), int64(len(b)))
		if e != nil {
			return fmt.Errorf("malformed nested archive %q: %w", m.name, e)
		}
		child, e := validateZip(z.File)
		if e != nil {
			return e
		}
		if len(z.File) > fileLimit-budget.files {
			return errors.New("nested archive file count exceeds limit")
		}
		budget.files += len(z.File)
		for _, entry := range z.File {
			size := int64(entry.UncompressedSize64)
			if !budget.addBytes(size, byteLimit) {
				return errors.New("nested expanded bytes exceed limit")
			}
		}
		if e = validateNestedArchivesWithBudget(child, depth+1, fileLimit, byteLimit, budget); e != nil {
			return e
		}
	}
	return nil
}
func recognize(ms []member) string {
	names := map[string]bool{}
	for _, m := range ms {
		names[strings.ToLower(m.name)] = true
	}
	if names["androidmanifest.xml"] {
		return "apk"
	}
	if names["base/manifest/androidmanifest.xml"] {
		return "aab"
	}
	if names["toc.pb"] {
		return "apks"
	}
	if names["manifest.json"] {
		return "xapk"
	}
	for n := range names {
		if strings.HasPrefix(n, "payload/") && strings.Contains(n, ".app/") && strings.HasSuffix(n, "/info.plist") {
			return "ipa"
		}
	}
	return ""
}
func iosAppPlistRoot(name string) (string, bool) {
	parts := strings.Split(strings.ReplaceAll(name, "\\", "/"), "/")
	if len(parts) != 3 || !strings.EqualFold(parts[0], "Payload") ||
		!strings.HasSuffix(strings.ToLower(parts[1]), ".app") ||
		!strings.EqualFold(parts[2], "Info.plist") {
		return "", false
	}
	return strings.Join(parts[:2], "/") + "/", true
}
func readMember(m member, limit int64) ([]byte, error) {
	r, e := m.file.Open()
	if e != nil {
		return nil, e
	}
	defer r.Close()
	b, e := io.ReadAll(io.LimitReader(r, limit+1))
	if e != nil {
		return nil, e
	}
	if int64(len(b)) > limit {
		return nil, errors.New("archive member exceeds read limit")
	}
	if int64(len(b)) != m.size {
		return nil, errors.New("archive member size mismatch")
	}
	return b, nil
}
func decodeIOS(out *Inspection, b []byte) error {
	var v map[string]interface{}
	if _, e := plist.Unmarshal(b, &v); e != nil {
		return fmt.Errorf("invalid Info.plist: %w", e)
	}
	s := func(k string) string { x, _ := v[k].(string); return x }
	id := s("CFBundleIdentifier")
	if id == "" {
		return errors.New("Info.plist lacks CFBundleIdentifier")
	}
	out.Identity.AppID = id
	out.Identity.Version = s("CFBundleShortVersionString")
	out.Identity.Build = s("CFBundleVersion")
	out.IOS = &IOSMetadata{BundleID: id, Version: out.Identity.Version, Build: out.Identity.Build, Executable: s("CFBundleExecutable"), MinimumOS: s("MinimumOSVersion")}
	if out.IOS.Executable == "" {
		return errors.New("Info.plist lacks CFBundleExecutable")
	}
	return nil
}
func isMachO(b []byte) bool {
	if len(b) < 4 {
		return false
	}
	switch string(b[:4]) {
	case "\xfe\xed\xfa\xce", "\xce\xfa\xed\xfe", "\xfe\xed\xfa\xcf", "\xcf\xfa\xed\xfe", "\xca\xfe\xba\xbe", "\xbe\xba\xfe\xca", "\xca\xfe\xba\xbf", "\xbf\xba\xfe\xca":
		return true
	}
	return false
}
func inspectMachO(path string, b []byte) (CodeImage, error) {
	ci := CodeImage{Path: path}
	if len(b) < 4 {
		return ci, errors.New("truncated Mach-O")
	}
	if e := validateMachOContainer(b); e != nil {
		return ci, fmt.Errorf("malformed Mach-O %s: %w", path, e)
	}
	if bytes.Equal(b[:4], []byte{0xca, 0xfe, 0xba, 0xbe}) || bytes.Equal(b[:4], []byte{0xbe, 0xba, 0xfe, 0xca}) || bytes.Equal(b[:4], []byte{0xca, 0xfe, 0xba, 0xbf}) || bytes.Equal(b[:4], []byte{0xbf, 0xba, 0xfe, 0xca}) {
		ff, e := macho.NewFatFile(bytesReaderAt(b))
		if e != nil {
			return ci, fmt.Errorf("malformed fat Mach-O %s: %w", path, e)
		}
		defer ff.Close()
		for _, a := range ff.Arches {
			arch, archErr := canonicalMachOArchitecture(a.Cpu, a.SubCpu)
			if archErr != nil {
				return CodeImage{}, fmt.Errorf("unsupported Mach-O architecture in %s: %w", path, archErr)
			}
			ci.Architectures = append(ci.Architectures, arch)
			if e = inspectEncryption(a.File, uint64(a.Size), &ci); e != nil {
				return CodeImage{}, e
			}
		}
		return ci, nil
	}
	f, e := macho.NewFile(bytesReaderAt(b))
	if e != nil {
		return ci, fmt.Errorf("malformed Mach-O %s: %w", path, e)
	}
	defer f.Close()
	arch, e := canonicalMachOArchitecture(f.Cpu, f.SubCpu)
	if e != nil {
		return CodeImage{}, fmt.Errorf("unsupported Mach-O architecture in %s: %w", path, e)
	}
	ci.Architectures = []string{arch}
	if e = inspectEncryption(f, uint64(len(b)), &ci); e != nil {
		return CodeImage{}, e
	}
	return ci, nil
}

func canonicalMachOArchitecture(cpu macho.Cpu, subtype uint32) (string, error) {
	sub := subtype & 0x00ffffff
	switch cpu {
	case macho.CpuArm64:
		switch sub {
		case 0, 1:
			return "arm64", nil
		case 2:
			return "arm64e", nil
		default:
			return "", fmt.Errorf("unsupported arm64 subtype %d", sub)
		}
	case macho.CpuAmd64:
		switch sub {
		case 3:
			return "x86_64", nil
		case 8:
			return "x86_64h", nil
		default:
			return "", fmt.Errorf("unsupported x86_64 subtype %d", sub)
		}
	case macho.CpuArm:
		return "arm", nil
	case macho.Cpu386:
		return "i386", nil
	default:
		return "", fmt.Errorf("unsupported CPU type 0x%x", uint32(cpu))
	}
}
func inspectEncryption(f *macho.File, size uint64, ci *CodeImage) error {
	for _, l := range f.Loads {
		rawLoad, ok := l.(interface{ Raw() []byte })
		if !ok {
			continue
		}
		raw := rawLoad.Raw()
		if len(raw) < 8 {
			continue
		}
		cmd := f.ByteOrder.Uint32(raw[:4])
		if cmd != 0x21 && cmd != 0x2c {
			continue
		}
		need := 20
		if cmd == 0x2c {
			need = 24
		}
		if len(raw) < need {
			return errors.New("truncated Mach-O encryption load command")
		}
		off := uint64(f.ByteOrder.Uint32(raw[8:12]))
		length := uint64(f.ByteOrder.Uint32(raw[12:16]))
		if off > size || length > size-off {
			return errors.New("Mach-O encryption range outside image")
		}
		cryptID := f.ByteOrder.Uint32(raw[16:20])
		ci.EncryptionInfo = append(ci.EncryptionInfo, fmt.Sprintf("cryptid=%d", cryptID))
		if cryptID != 0 {
			ci.Encrypted = true
		}
	}
	return nil
}

// inMemory implements ReaderAt without copying.
type memoryReader []byte

func (m memoryReader) ReadAt(p []byte, off int64) (int, error) {
	if off < 0 || off >= int64(len(m)) {
		return 0, io.EOF
	}
	n := copy(p, m[off:])
	if n < len(p) {
		return n, io.EOF
	}
	return n, nil
}
func bytesReaderAt(b []byte) io.ReaderAt { return memoryReader(b) }
func (i Inspector) androidSigner(ctx context.Context, path string, out *Inspection) error {
	result, e := i.run(ctx, i.Options.APKSignerPath, []string{"verify", "--verbose", "--print-certs", path})
	if e != nil {
		return e
	}
	if result.ExitCode != 0 {
		return errors.New("apksigner rejected artifact")
	}
	out.Identity.SignerSHA256 = signerDigest(string(result.Stdout))
	if out.Identity.SignerSHA256 == "" {
		return errors.New("apksigner output lacks one unambiguous signer identity")
	}
	return nil
}
func (i Inspector) androidManifest(ctx context.Context, path string, out *Inspection) error {
	r, e := i.run(ctx, i.Options.AAPTPath, []string{"dump", "xmltree", path, "AndroidManifest.xml"})
	if e != nil {
		return e
	}
	if r.ExitCode != 0 {
		return errors.New("aapt could not decode APK manifest")
	}
	return parseAndroidManifestTree(string(r.Stdout), out)
}

func parseAndroidManifestTree(output string, out *Inspection) error {
	type element struct {
		indent int
		name   string
	}
	var elements []element
	rootSeen := false
	var packageID, version, build string
	var minSDK, targetSDK int
	var splitID, configForSplit string
	var usesSplit []string
	hasMinSDK, hasTargetSDK, hasDebuggable, hasManifestSplit := false, false, false, false
	hasConfigForSplit, featureSplit := false, false
	var debuggable, unresolvedVersion bool
	var e error
	seenNodes := make(map[string]bool, 2)
	seenAttrs := make(map[string]bool, 7)
	var normalized strings.Builder
	namespaces := make(map[string]string)
	seenXMLAttrs := make(map[string]bool)
	normalizedSupported := true
	unsupportedAAPTValue := false
	startOpen := false

	for _, line := range strings.Split(output, "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		indent := len(line) - len(strings.TrimLeft(line, " "))
		if strings.Contains(line, "\t") {
			return errors.New("malformed aapt XML-tree indentation")
		}
		content := strings.TrimSpace(line)
		if strings.HasPrefix(content, "N: ") {
			if rootSeen {
				return errors.New("malformed aapt XML-tree namespace")
			}
			declaration := strings.TrimSpace(strings.TrimPrefix(content, "N:"))
			eq := strings.IndexByte(declaration, '=')
			if eq <= 0 {
				return errors.New("malformed aapt XML-tree namespace")
			}
			prefix, uri := declaration[:eq], declaration[eq+1:]
			if (prefix != "" && !validXMLQName(prefix)) || uri == "" ||
				strings.ContainsAny(uri, "<>\\\"'") || !validXMLText(uri) {
				return errors.New("invalid aapt XML-tree namespace")
			}
			if _, exists := namespaces[prefix]; exists {
				return errors.New("duplicate aapt XML-tree namespace")
			}
			if prefix == "android" && uri != "http://schemas.android.com/apk/res/android" {
				return errors.New("unexpected Android manifest namespace URI")
			}
			namespaces[prefix] = uri
			continue
		}
		if strings.HasPrefix(content, "E: ") {
			fields := strings.Fields(strings.TrimPrefix(content, "E: "))
			if len(fields) == 0 || indent < 2 || indent%2 != 0 {
				return errors.New("malformed aapt XML-tree element")
			}
			name := fields[0]
			if !validXMLQName(name) {
				return errors.New("invalid aapt XML-tree element name")
			}
			isRoot := !rootSeen
			for len(elements) > 0 && elements[len(elements)-1].indent >= indent {
				if normalizedSupported {
					closeAAPTXMLNode(&normalized, &startOpen, elements[len(elements)-1].name)
				}
				elements = elements[:len(elements)-1]
			}
			if !rootSeen {
				if indent != 2 || name != "manifest" {
					return errors.New("aapt XML tree lacks manifest root")
				}
				rootSeen = true
			} else if len(elements) == 0 || indent != elements[len(elements)-1].indent+2 {
				return errors.New("malformed aapt XML-tree element depth")
			}
			if len(elements) == 1 && elements[0].name == "manifest" &&
				(name == "uses-sdk" || name == "application") {
				if seenNodes[name] {
					return errors.New("duplicate Android manifest child")
				}
				seenNodes[name] = true
			}
			if normalizedSupported {
				if len(elements) > 0 && startOpen {
					normalized.WriteByte('>')
					startOpen = false
				}
				normalized.WriteByte('<')
				normalized.WriteString(name)
				if isRoot {
					if _, ok := namespaces["android"]; !ok {
						namespaces["android"] = "http://schemas.android.com/apk/res/android"
					}
					prefixes := make([]string, 0, len(namespaces))
					for prefix := range namespaces {
						prefixes = append(prefixes, prefix)
					}
					sort.Strings(prefixes)
					for _, prefix := range prefixes {
						attrName := "xmlns"
						if prefix != "" {
							attrName += ":" + prefix
						}
						writeAAPTXMLAttribute(&normalized, attrName, namespaces[prefix])
					}
				}
				startOpen = true
			}
			seenXMLAttrs = make(map[string]bool)
			elements = append(elements, element{indent, name})
			continue
		}
		if strings.HasPrefix(content, "A: ") {
			if !rootSeen || len(elements) == 0 || indent != elements[len(elements)-1].indent+2 {
				return errors.New("malformed aapt XML-tree attribute placement")
			}
			attr, value, ok := aaptTreeAttribute(content)
			if !ok {
				return errors.New("malformed aapt XML-tree attribute")
			}
			if !validXMLQName(attr) {
				return errors.New("invalid aapt XML-tree attribute name")
			}
			if seenXMLAttrs[attr] {
				return errors.New("duplicate aapt XML-tree attribute")
			}
			seenXMLAttrs[attr] = true
			if colon := strings.IndexByte(attr, ':'); colon >= 0 {
				prefix := attr[:colon]
				if _, exists := namespaces[prefix]; !exists && prefix != "xml" {
					return errors.New("undeclared aapt XML-tree attribute namespace")
				}
			}
			xmlValue, valueErr := aaptTreeXMLValue(value)
			if valueErr != nil {
				normalizedSupported = false
				unsupportedAAPTValue = true
			} else if normalizedSupported {
				writeAAPTXMLAttribute(&normalized, attr, xmlValue)
			}
			switch {
			case len(elements) == 1 && elements[0].name == "manifest" && attr == "package":
				if seenAttrs[attr] {
					return errors.New("duplicate Android manifest package")
				}
				seenAttrs[attr] = true
				var unresolved bool
				packageID, unresolved, e = aaptTreeString(value)
				if e != nil || unresolved {
					return errors.New("invalid Android manifest package")
				}
			case len(elements) == 1 && elements[0].name == "manifest" && attr == "split":
				if seenAttrs[attr] {
					return errors.New("duplicate Android manifest split")
				}
				seenAttrs[attr] = true
				var unresolved bool
				splitID, unresolved, e = aaptTreeString(value)
				if e != nil || unresolved || !validManifestSplitID(splitID) {
					return errors.New("invalid Android manifest split")
				}
				hasManifestSplit = true
			case len(elements) == 1 && elements[0].name == "manifest" && attr == "android:configForSplit":
				if seenAttrs[attr] {
					return errors.New("duplicate Android configForSplit attribute")
				}
				seenAttrs[attr] = true
				var unresolved bool
				configForSplit, unresolved, e = aaptTreeString(value)
				if e != nil || unresolved || !validManifestSplitID(configForSplit) {
					return errors.New("invalid Android configForSplit attribute")
				}
				hasConfigForSplit = true
			case len(elements) == 1 && elements[0].name == "manifest" && attr == "android:isFeatureSplit":
				if seenAttrs[attr] {
					return errors.New("duplicate Android isFeatureSplit attribute")
				}
				seenAttrs[attr] = true
				featureSplit, e = aaptTreeBool(value)
				if e != nil {
					return e
				}
			case len(elements) == 2 && elements[0].name == "manifest" && elements[1].name == "uses-split" && attr == "android:name":
				name, unresolved, parseErr := aaptTreeString(value)
				if parseErr != nil || unresolved || !validManifestSplitID(name) {
					return errors.New("invalid Android uses-split dependency")
				}
				usesSplit = append(usesSplit, name)
			case len(elements) == 1 && elements[0].name == "manifest" && attr == "android:versionCode":
				if seenAttrs[attr] {
					return errors.New("duplicate Android manifest versionCode")
				}
				seenAttrs[attr] = true
				build, e = aaptTreeInteger(value)
				if e != nil {
					return e
				}
			case len(elements) == 1 && elements[0].name == "manifest" && attr == "android:versionName":
				if seenAttrs[attr] {
					return errors.New("duplicate Android manifest versionName")
				}
				seenAttrs[attr] = true
				version, unresolvedVersion, e = aaptTreeString(value)
				if e != nil {
					return e
				}
			case len(elements) == 2 && elements[0].name == "manifest" && elements[1].name == "uses-sdk" &&
				(attr == "android:minSdkVersion" || attr == "android:targetSdkVersion"):
				if seenAttrs[attr] {
					return errors.New("duplicate Android SDK attribute")
				}
				seenAttrs[attr] = true
				n, parseErr := aaptTreeInt(value)
				if parseErr != nil || n > int64(^uint(0)>>1) {
					return errors.New("invalid typed Android SDK attribute")
				}
				if attr == "android:minSdkVersion" {
					minSDK = int(n)
					hasMinSDK = true
				} else {
					targetSDK = int(n)
					hasTargetSDK = true
				}
			case len(elements) == 2 && elements[0].name == "manifest" && elements[1].name == "application" && attr == "android:debuggable":
				if seenAttrs[attr] {
					return errors.New("duplicate Android debuggable attribute")
				}
				seenAttrs[attr] = true
				debuggable, e = aaptTreeBool(value)
				if e != nil {
					return e
				}
				hasDebuggable = true
			}
			continue
		}
		return errors.New("malformed aapt XML-tree output")
	}
	if !rootSeen {
		return errors.New("aapt XML tree lacks manifest root")
	}
	if packageID == "" {
		return errors.New("APK manifest lacks package identity")
	}
	if hasManifestSplit && out.Android != nil && out.Android.Split != "" && out.Android.Split != splitID {
		return errors.New("Android manifest split identity conflict")
	}
	out.Identity.AppID = packageID
	out.Identity.Version = version
	out.Identity.Build = build
	if out.Android == nil {
		out.Android = &AndroidMetadata{}
	}
	module := ""
	moduleExplicit := false
	if featureSplit {
		if !hasManifestSplit || hasConfigForSplit {
			return errors.New("invalid feature-split manifest semantics")
		}
		module = splitID
		moduleExplicit = true
	}
	if hasConfigForSplit {
		if !hasManifestSplit || featureSplit {
			return errors.New("invalid config-split manifest semantics")
		}
		module = configForSplit
		moduleExplicit = true
	}
	if module == "" {
		module = "base"
	}
	if moduleExplicit && out.Android.Module != "" && out.Android.Module != module {
		return errors.New("Android manifest module identity conflict")
	}
	if out.Android.Module == "" {
		out.Android.Module = module
	}
	out.Android.configForSplit = configForSplit
	out.Android.isFeatureSplit = featureSplit
	out.Android.usesSplit = append(out.Android.usesSplit, usesSplit...)
	if hasManifestSplit {
		out.Android.Split = splitID
		out.Android.hasManifestSplit = true
	}
	if hasMinSDK {
		out.Android.MinSDK = minSDK
		out.Android.hasMinSDK = true
	}
	if hasTargetSDK {
		out.Android.TargetSDK = targetSDK
		out.Android.hasTargetSDK = true
	}
	if hasDebuggable {
		out.Android.Debuggable = debuggable
		out.Android.hasDebuggable = true
	}
	for len(elements) > 0 {
		if normalizedSupported {
			closeAAPTXMLNode(&normalized, &startOpen, elements[len(elements)-1].name)
		}
		elements = elements[:len(elements)-1]
	}
	if unsupportedAAPTValue {
		out.Limitations = append(out.Limitations, "full Android manifest unavailable: unsupported AAPT value type")
	} else if normalizedSupported {
		decoded := []byte(normalized.String())
		if err := validateAndroidManifestXML(decoded); err != nil {
			return fmt.Errorf("invalid normalized Android manifest: %w", err)
		}
		out.androidManifests = append(out.androidManifests, AndroidManifestEvidence{
			xml: decoded, sourcePath: "AndroidManifest.xml", splitID: out.Android.Split, module: out.Android.Module,
		})
	}
	if unresolvedVersion {
		out.Limitations = append(out.Limitations, "Android versionName references an unresolved resource")
	}
	return nil
}

func aaptTreeAttribute(line string) (name, value string, ok bool) {
	rest := strings.TrimPrefix(line, "A: ")
	eq := strings.IndexByte(rest, '=')
	if eq <= 0 {
		return "", "", false
	}
	name = rest[:eq]
	if i := strings.IndexByte(name, '('); i >= 0 {
		name = name[:i]
	}
	return name, strings.TrimSpace(rest[eq+1:]), true
}
func validManifestSplitID(value string) bool {
	if value == "" {
		return false
	}
	for i, r := range value {
		alphanumeric := r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9'
		if !alphanumeric && r != '_' && r != '-' && r != '.' {
			return false
		}
		if (i == 0 || i == len(value)-1) && !alphanumeric {
			return false
		}
		if r == '.' && i > 0 && value[i-1] == '.' {
			return false
		}
	}
	return true
}

func aaptTreeString(value string) (string, bool, error) {
	if strings.HasPrefix(value, "@") {
		if len(value) == 1 {
			return "", false, errors.New("invalid Android resource reference")
		}
		for _, r := range value[1:] {
			if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' ||
				strings.ContainsRune("_./:$+", r)) {
				return "", false, errors.New("invalid Android resource reference")
			}
		}
		return "", true, nil
	}
	decoded, rest, err := aaptQuotedString(value)
	if err != nil {
		return "", false, err
	}
	rest = strings.TrimSpace(rest)
	if rest == "" {
		return decoded, false, nil
	}
	if !strings.HasPrefix(rest, "(Raw: ") || !strings.HasSuffix(rest, ")") {
		return "", false, errors.New("unexpected data after Android manifest string")
	}
	raw := strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(rest, "(Raw:"), ")"))
	if _, trailing, err := aaptQuotedString(raw); err != nil || strings.TrimSpace(trailing) != "" {
		return "", false, errors.New("malformed raw Android manifest string")
	}
	return decoded, false, nil
}

func validXMLText(value string) bool {
	if !utf8.ValidString(value) {
		return false
	}
	for _, r := range value {
		if unicode.IsControl(r) || r == 0xfffe || r == 0xffff {
			return false
		}
	}
	return true
}

func validXMLQName(name string) bool {
	if name == "" || strings.Count(name, ":") > 1 {
		return false
	}
	for _, part := range strings.Split(name, ":") {
		if part == "" {
			return false
		}
		for i, c := range part {
			valid := c == '_' || c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' ||
				i > 0 && (c >= '0' && c <= '9' || c == '.' || c == '-')
			if !valid {
				return false
			}
		}
	}
	return true
}

func writeAAPTXMLAttribute(out *strings.Builder, name, value string) {
	out.WriteByte(' ')
	out.WriteString(name)
	out.WriteString(`="`)
	for _, r := range value {
		switch r {
		case '&':
			out.WriteString("&amp;")
		case '<':
			out.WriteString("&lt;")
		case '>':
			out.WriteString("&gt;")
		case '"':
			out.WriteString("&#34;")
		case '\'':
			out.WriteString("&#39;")
		default:
			out.WriteRune(r)
		}
	}
	out.WriteByte('"')

}

func closeAAPTXMLNode(out *strings.Builder, startOpen *bool, name string) {
	if *startOpen {
		out.WriteString("/>")
		*startOpen = false
		return
	}
	out.WriteString("</")
	out.WriteString(name)
	out.WriteByte('>')
}

func aaptTreeXMLValue(value string) (string, error) {
	if strings.HasPrefix(value, "@") || strings.HasPrefix(value, "?") {
		for _, c := range value[1:] {
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' ||
				strings.ContainsRune("_./:$+?", c)) {
				return "", errors.New("invalid Android resource reference")
			}
		}
		if len(value) < 2 {
			return "", errors.New("invalid Android resource reference")
		}
		return value, nil
	}
	if strings.HasPrefix(value, `"`) {
		text, unresolved, err := aaptTreeString(value)
		if err != nil {
			return "", err
		}
		if unresolved {
			return value, nil
		}
		if !validXMLText(text) {
			return "", errors.New("invalid XML character in Android manifest string")
		}
		return text, nil
	}
	for _, typed := range []struct{ prefix string }{
		{"(type 0x10)"}, {"(type 0x11)"},
	} {
		if strings.HasPrefix(value, typed.prefix) {
			n, err := strconv.ParseUint(strings.TrimSpace(strings.TrimPrefix(value, typed.prefix)), 0, 32)
			if err != nil {
				return "", err
			}
			return strconv.FormatUint(n, 10), nil
		}
	}
	if strings.HasPrefix(value, "(type 0x12)") {
		parsed, err := aaptTreeBool(value)
		if err != nil {
			return "", err
		}
		return strconv.FormatBool(parsed), nil
	}
	for _, typed := range []struct {
		prefix string
		digits int
	}{
		{"(type 0x1c)", 8}, {"(type 0x1d)", 6}, {"(type 0x1e)", 4}, {"(type 0x1f)", 3},
	} {
		if strings.HasPrefix(value, typed.prefix) {
			n, err := strconv.ParseUint(strings.TrimSpace(strings.TrimPrefix(value, typed.prefix)), 0, 32)
			if err != nil || n >= uint64(1)<<(typed.digits*4) {
				return "", errors.New("invalid Android manifest color")
			}
			return fmt.Sprintf("#%0*x", typed.digits, n), nil
		}
	}
	for _, typed := range []struct {
		prefix string
		mark   byte
	}{
		{"(type 0x01)", '@'}, {"(type 0x02)", '?'},
	} {
		if strings.HasPrefix(value, typed.prefix) {
			n, err := strconv.ParseUint(strings.TrimSpace(strings.TrimPrefix(value, typed.prefix)), 0, 32)
			if err != nil {
				return "", err
			}
			return fmt.Sprintf("%c0x%08x", typed.mark, n), nil
		}
	}
	return "", errors.New("unsupported Android manifest AAPT value type")
}

func validateAndroidManifestXML(data []byte) error {
	decoder := xml.NewDecoder(bytes.NewReader(data))
	depth := 0
	rootSeen := false
	for {
		token, err := decoder.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		switch value := token.(type) {
		case xml.StartElement:
			if depth == 0 {
				if rootSeen || value.Name.Local != "manifest" || value.Name.Space != "" {
					return errors.New("Android manifest XML has invalid root")
				}
				rootSeen = true
			}
			attrs := make(map[xml.Name]bool, len(value.Attr))
			for _, attr := range value.Attr {
				if attrs[attr.Name] {
					return errors.New("Android manifest XML has duplicate attributes")
				}
				attrs[attr.Name] = true
			}
			depth++
		case xml.EndElement:
			depth--
			if depth < 0 {
				return errors.New("Android manifest XML has unbalanced elements")
			}
		case xml.Directive:
			return errors.New("Android manifest XML directives are unsupported")
		}
	}
	if !rootSeen || depth != 0 {
		return errors.New("Android manifest XML is incomplete")
	}
	return nil
}

func aaptQuotedString(value string) (string, string, error) {
	if len(value) < 2 || value[0] != '"' {
		return "", "", errors.New("invalid Android manifest string attribute")
	}
	for end := 1; end < len(value); end++ {
		if value[end] != '"' {
			continue
		}
		backslashes := 0
		for i := end - 1; i >= 0 && value[i] == '\\'; i-- {
			backslashes++
		}
		if backslashes%2 != 0 {
			continue
		}
		s, err := strconv.Unquote(value[:end+1])
		if err != nil {
			return "", "", err
		}
		for _, r := range s {
			if unicode.IsControl(r) {
				return "", "", errors.New("control character in Android manifest string")
			}
		}
		return s, value[end+1:], nil
	}
	return "", "", errors.New("unterminated Android manifest string attribute")
}

func aaptTreeInteger(value string) (string, error) {
	n, err := aaptTreeInt(value)
	if err != nil {
		return "", err
	}
	return strconv.FormatInt(n, 10), nil
}

func aaptTreeInt(value string) (int64, error) {
	if !strings.HasPrefix(value, "(type 0x10)") {
		return 0, errors.New("Android manifest integer has unsupported type")
	}
	value = strings.TrimSpace(strings.TrimPrefix(value, "(type 0x10)"))
	n, err := strconv.ParseUint(value, 0, 32)
	return int64(n), err
}

func aaptTreeBool(value string) (bool, error) {
	if !strings.HasPrefix(value, "(type 0x12)") {
		return false, errors.New("Android debuggable attribute has unsupported type")
	}
	n, err := strconv.ParseUint(strings.TrimSpace(strings.TrimPrefix(value, "(type 0x12)")), 0, 32)
	if err != nil {
		return false, err
	}
	if n != 0 && n != 1 && n != 0xffffffff {
		return false, errors.New("invalid Android debuggable boolean")
	}
	return n != 0, nil
}

func (i Inspector) aabManifest(ctx context.Context, path string, out *Inspection) error {
	r, e := i.run(ctx, i.Options.JavaPath, []string{"-jar", i.Options.BundletoolPath, "dump", "manifest", "--bundle=" + path, "--module=base"})
	if e != nil {
		return e
	}
	if r.ExitCode != 0 {
		return errors.New("bundletool could not decode base module manifest")
	}
	if e = validateAndroidManifestXML(r.Stdout); e != nil {
		return fmt.Errorf("invalid bundletool manifest: %w", e)
	}
	var d struct {
		Package     string `xml:"package,attr"`
		Version     string `xml:"versionName,attr"`
		VersionCode string `xml:"versionCode,attr"`
		UsesSDK     struct {
			MinSDK    string `xml:"minSdkVersion,attr"`
			TargetSDK string `xml:"targetSdkVersion,attr"`
		} `xml:"uses-sdk"`
		Application struct {
			Debuggable string `xml:"debuggable,attr"`
		} `xml:"application"`
	}
	if e = xml.Unmarshal(r.Stdout, &d); e != nil {
		return fmt.Errorf("invalid bundletool manifest: %w", e)
	}
	if d.Package == "" {
		return errors.New("AAB manifest lacks package identity")
	}
	out.Identity.AppID = d.Package
	out.Identity.Version = d.Version
	out.Identity.Build = d.VersionCode
	metadata := &AndroidMetadata{Module: "base"}
	if d.UsesSDK.MinSDK != "" {
		if n, err := strconv.Atoi(d.UsesSDK.MinSDK); err == nil && n > 0 {
			metadata.MinSDK, metadata.hasMinSDK = n, true
		} else {
			out.Limitations = append(out.Limitations, "AAB minimum SDK value is unresolved")
		}
	}
	if d.UsesSDK.TargetSDK != "" {
		if n, err := strconv.Atoi(d.UsesSDK.TargetSDK); err == nil && n > 0 {
			metadata.TargetSDK, metadata.hasTargetSDK = n, true
		} else {
			out.Limitations = append(out.Limitations, "AAB target SDK value is unresolved")
		}
	}
	switch d.Application.Debuggable {
	case "true":
		metadata.Debuggable, metadata.hasDebuggable = true, true
	case "false":
		metadata.hasDebuggable = true
	case "":
	default:
		out.Limitations = append(out.Limitations, "AAB debuggable value is unresolved")
	}
	out.Android = metadata
	out.androidManifests = append(out.androidManifests, AndroidManifestEvidence{
		xml: append([]byte(nil), r.Stdout...), sourcePath: "base/manifest/AndroidManifest.xml", module: "base",
	})
	return nil
}
func (i Inspector) run(ctx context.Context, path string, args []string) (jobs.ProcessResult, error) {
	if path == "" {
		return jobs.ProcessResult{}, requiredToolError{"configured host tool"}
	}
	if !filepath.IsAbs(path) {
		return jobs.ProcessResult{}, errors.New("tool path must be absolute")
	}
	runner := i.Options.Runner
	if runner == nil {
		runner = jobs.RunProcess
	}
	return runner(ctx, jobs.ProcessSpec{Executable: path, Args: args, Dir: i.Options.ScratchDir, Home: i.Options.ScratchDir, TempDir: i.Options.ScratchDir, Timeout: 2 * time.Minute, MaxOutputBytes: 1 << 20})
}
func extractValidated(ms []member, scratch string) error {
	if scratch == "" || !filepath.IsAbs(scratch) {
		return errors.New("contained absolute scratch directory is required")
	}
	st, e := os.Lstat(scratch)
	if e != nil {
		return fmt.Errorf("scratch directory unavailable: %w", e)
	}
	if !st.IsDir() || st.Mode()&os.ModeSymlink != 0 {
		return errors.New("scratch path must be a real directory")
	}
	root, e := os.OpenRoot(scratch)
	if e != nil {
		return e
	}
	defer root.Close()
	created := make([]string, 0, len(ms))
	rollback := func() {
		for n := len(created) - 1; n >= 0; n-- {
			_ = root.Remove(created[n])
		}
	}
	for _, m := range ms {
		rel := filepath.FromSlash(m.diskPath())
		if filepath.IsAbs(rel) || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			rollback()
			return errors.New("member escapes scratch directory")
		}
		if e = root.MkdirAll(filepath.Dir(rel), 0700); e != nil {
			rollback()
			return e
		}
		f, e := root.OpenFile(rel, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if e != nil {
			rollback()
			return e
		}
		created = append(created, rel)
		r, e := m.file.Open()
		if e == nil {
			var n int64
			n, e = io.CopyN(f, r, m.size)
			if e == nil && n != m.size {
				e = io.ErrUnexpectedEOF
			}
			_ = r.Close()
		}
		ce := f.Close()
		if e == nil {
			e = ce
		}
		if e != nil {
			rollback()
			return e
		}
	}
	return nil
}
func (i Inspector) verifyIOSSignature(ctx context.Context, app string, out *Inspection) error {
	if runtime.GOOS != "darwin" {
		out.Limitations = append(out.Limitations, "authoritative Apple code-signature verification unsupported on this host")
		return nil
	}
	if i.Options.CodesignPath == "" {
		return requiredToolError{"codesign"}
	}
	r, e := i.run(ctx, i.Options.CodesignPath, []string{"--verify", "--strict", app})
	if e != nil {
		return e
	}
	if r.ExitCode != 0 {
		return errors.New("codesign strict verification failed")
	}
	d, e := i.run(ctx, i.Options.CodesignPath, []string{"-d", "--verbose=4", app})
	if e != nil {
		return e
	}
	if d.ExitCode != 0 {
		return errors.New("codesign identity query failed")
	}
	out.Identity.SignerIdentity = parseCodeIdentity(string(d.Stderr))
	if out.Identity.SignerIdentity == "" {
		out.Limitations = append(out.Limitations, "cryptographic signing identity unavailable (ad-hoc or missing team identifier)")
		if i.Options.ExpectedSignerIdentity != "" {
			return errors.New("iOS signing identity differs from configured baseline")
		}
		return nil
	}
	if i.Options.ExpectedSignerIdentity != "" && !strings.EqualFold(i.Options.ExpectedSignerIdentity, out.Identity.SignerIdentity) {
		return errors.New("iOS signing identity differs from configured baseline")
	}
	return nil
}
func (i Inspector) inspectDirectory(ctx context.Context, root string) (Inspection, error) {
	var out Inspection
	abs, e := filepath.Abs(root)
	if e != nil {
		return out, e
	}
	st, e := os.Lstat(abs)
	if e != nil {
		return out, e
	}
	if !st.IsDir() || st.Mode()&os.ModeSymlink != 0 {
		return out, errors.New("bundle root must be an approved real directory")
	}
	rootFS, e := os.OpenRoot(abs)
	if e != nil {
		return out, e
	}
	defer rootFS.Close()
	var paths []string
	var bytes int64
	e = filepath.WalkDir(abs, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, x := filepath.Rel(abs, p)
		if x != nil {
			return x
		}
		if rel == "." {
			return nil
		}
		if filepath.IsAbs(rel) || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return errors.New("bundle path escapes approved root")
		}
		info, x := d.Info()
		if x != nil {
			return x
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() && !info.Mode().IsRegular() {
			return errors.New("bundle contains link or special file")
		}
		if info.IsDir() {
			return nil
		}
		if len(paths) >= MaxFiles {
			return errors.New("bundle file count exceeds limit")
		}
		bytes += info.Size()
		if bytes > MaxExpandedBytes {
			return errors.New("bundle exceeds expanded byte limit")
		}
		paths = append(paths, p)
		return nil
	})
	if e != nil {
		return out, e
	}
	infoPath := ""
	for _, p := range paths {
		rel, e := filepath.Rel(abs, p)
		if e == nil && filepath.Dir(rel) == "." && strings.EqualFold(filepath.Base(rel), "Info.plist") {
			if infoPath != "" {
				return out, errors.New("ambiguous app roots")
			}
			infoPath = p
		}
	}
	if infoPath == "" {
		return out, errors.New("directory is not an app bundle: Info.plist missing")
	}
	readRoot := func(p string) ([]byte, error) {
		rel, e := filepath.Rel(abs, p)
		if e != nil {
			return nil, e
		}
		f, e := rootFS.Open(rel)
		if e != nil {
			return nil, e
		}
		defer f.Close()
		return io.ReadAll(io.LimitReader(f, MaxMemberBytes+1))
	}
	b, e := readRoot(infoPath)
	if e != nil {
		return out, e
	}
	if int64(len(b)) > MaxMemberBytes {
		return out, errors.New("bundle file exceeds limit")
	}
	if e = decodeIOS(&out, b); e != nil {
		return out, e
	}
	out.Kind = "app"
	out.Identity.Platform = "ios"
	out.IOS.BundleID = out.Identity.AppID
	for _, p := range paths {
		rel, _ := filepath.Rel(abs, p)
		b, e := readRoot(p)
		if e != nil {
			return Inspection{}, e
		}
		if int64(len(b)) > MaxMemberBytes {
			return Inspection{}, errors.New("bundle file exceeds limit")
		}
		h := sha256.Sum256(b)
		rel = filepath.ToSlash(rel)
		out.Files = append(out.Files, File{Path: rel, Size: int64(len(b)), SHA256: hex.EncodeToString(h[:])})
		if isMachO(b) {
			ci, e := inspectMachO(rel, b)
			if e != nil {
				return Inspection{}, e
			}
			out.CodeImages = append(out.CodeImages, ci)
		}
	}
	if len(out.CodeImages) == 0 {
		return Inspection{}, errors.New("app bundle contains no readable Mach-O code image")
	}
	if e = i.verifyIOSSignature(ctx, abs, &out); e != nil {
		return Inspection{}, e
	}
	sort.Slice(out.Files, func(a, b int) bool { return out.Files[a].Path < out.Files[b].Path })
	return out, nil
}
func parseCodeIdentity(s string) string {
	identity := ""
	seen := false
	for _, line := range strings.Split(s, "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "TeamIdentifier=") {
			continue
		}
		if seen {
			return ""
		}
		seen = true
		value := strings.TrimSpace(strings.TrimPrefix(line, "TeamIdentifier="))
		if value == "" || strings.EqualFold(value, "not set") {
			return ""
		}
		identity = value
	}
	return identity
}
