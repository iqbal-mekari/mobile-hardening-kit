package engines

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync/atomic"
	"time"

	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/ingest"
	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/jobs"
	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/model"
	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/toolchain"
)

const maxOutputBytes int64 = 8 << 30
const maxOutputFiles = 100000
const maxOutputEntries = 120000
const maxCapturedBytes int64 = 16 << 20

type ProcessRunner func(context.Context, jobs.ProcessSpec) (jobs.ProcessResult, error)
type Config struct {
	Tools  map[string]string
	Pins   map[string]toolchain.Pin
	Runner ProcessRunner
}
type processExitError struct{ code int }

func (e processExitError) Error() string {
	return fmt.Sprintf("analysis process exited with status %d", e.code)
}

type Request struct {
	JobID                                                     string
	Artifact                                                  model.Artifact
	Inspection                                                ingest.Inspection
	InputPath, ExtractedDir, OutputDir, ABI, Backend, Profile string
	SourceAccess                                              bool
}
type Result struct {
	Files       []model.FileMetadata `json:"files"`
	Checks      []model.Check        `json:"checks"`
	Provenance  []model.Evidence     `json:"provenance"`
	Limitations []string             `json:"limitations"`
	Strings     []StringEvidence     `json:"-"`
}
type StringEvidence struct {
	Value     string  `json:"-"`
	Path      string  `json:"path"`
	Offset    *uint64 `json:"offset,omitempty"`
	Precision string  `json:"precision"`
	Backend   string  `json:"backend"`
}
type SearchMatch struct {
	FileID string `json:"file_id"`
	Path   string `json:"path"`
	Line   int    `json:"line"`
	Text   string `json:"text"`
}
type Engine struct{ cfg Config }

func New(c Config) (*Engine, error) {
	for name, p := range c.Tools {
		if !filepath.IsAbs(p) {
			return nil, errors.New("engine executable path must be absolute")
		}
		if _, err := os.Stat(p); err != nil {
			return nil, errors.New("engine executable is unavailable")
		}
		if !strings.ContainsRune(name, 0) {
			continue
		}
		return nil, errors.New("invalid engine name")
	}
	if c.Runner == nil {
		c.Runner = jobs.RunProcess
	}
	return &Engine{cfg: c}, nil
}
func (e *Engine) Run(ctx context.Context, r Request) (Result, error) {
	var out Result
	var pin toolchain.Pin
	if ctx == nil || r.JobID == "" || r.InputPath == "" || r.OutputDir == "" {
		return out, errors.New("invalid engine request")
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Minute)
	defer cancel()
	if !filepath.IsAbs(r.InputPath) || !filepath.IsAbs(r.OutputDir) {
		return out, errors.New("invalid engine request")
	}
	if selectedBase, selected, err := selectedBaseAPK(r); err != nil {
		return out, err
	} else if selected {
		r.InputPath = selectedBase
		for _, member := range r.Inspection.APKMembers {
			if member.Base && contains(r.Inspection.SelectedAPKs, member.Path) {
				out.Provenance = append(out.Provenance, model.Evidence{Kind: "selected_apk", Source: member.Path, Detail: member.SHA256})
				break
			}
		}
	}
	inputInfo, inputErr := os.Lstat(r.InputPath)
	if inputErr != nil || !inputInfo.Mode().IsRegular() {
		return out, errors.New("analysis input is unavailable")
	}
	if r.Profile != "" && r.Profile != "default" && r.Profile != "strict" {
		return out, errors.New("unsupported analysis profile")
	}
	backend := r.Backend
	if backend == "" {
		if r.Artifact.Identity.Platform == model.Android {
			backend = "jadx"
			for _, f := range r.Inspection.Files {
				if filepath.Base(filepath.FromSlash(f.Path)) == "libapp.so" {
					backend = "r2flutter"
					break
				}
			}
		} else if r.Artifact.Identity.Platform == model.IOS {
			backend = "native"
		} else {
			return out, errors.New("unsupported artifact platform")
		}
	}
	if backend != "jadx" && backend != "apktool" && backend != "r2flutter" && backend != "aotopsy" && backend != "native" {
		return out, errors.New("unsupported analysis backend")
	}
	if (backend == "jadx" || backend == "apktool") && r.Artifact.Identity.Platform != model.Android {
		return out, errors.New("unsupported backend for artifact")
	}
	if backend == "native" && r.Artifact.Identity.Platform != model.IOS {
		return out, errors.New("unsupported backend for artifact")
	}
	if backend == "aotopsy" && r.Artifact.Identity.Platform == model.IOS {
		return out, &model.UnsupportedInputError{Capability: "ios_aotopsy", Reason: "unsupported_aotopsy_platform"}
	}
	if r.Artifact.Identity.Platform == model.Android && len(r.Inspection.SelectedAPKs) > 1 && (backend == "jadx" || backend == "apktool") {
		out.Limitations = append(out.Limitations, "selected feature APK resources are not decoded by this backend")
		out.Provenance = append(out.Provenance, model.Evidence{Kind: "coverage_unsupported", Source: backend, Detail: "selected_feature_resources"})
	}
	if backend != "native" {
		expectedPinKind := ""
		switch backend {
		case "jadx":
			expectedPinKind = "zip"
		case "apktool":
			expectedPinKind = "jar"
		case "r2flutter", "aotopsy":
			expectedPinKind = "source"
		}
		var ok bool
		pin, ok = e.cfg.Pins[backend]
		if !ok || pin.Kind != expectedPinKind || pin.Version == "" || !validPinDigest(pin.SHA256) {
			return out, errors.New("pinned analysis tool metadata is unavailable")
		}
		if expectedPinKind == "source" {
			if len(pin.Revision) != 40 {
				return out, errors.New("pinned analysis tool metadata is invalid")
			}
			if _, err := hex.DecodeString(pin.Revision); err != nil {
				return out, errors.New("pinned analysis tool metadata is invalid")
			}
		}
	}
	var backendErr error
	switch backend {
	case "jadx":
		backendErr = e.runJadx(ctx, r)
	case "apktool":
		backendErr = e.runApktool(ctx, r)
	case "r2flutter":
		backendErr = e.runR2Flutter(ctx, r, &out)
	case "aotopsy":
		backendErr = e.runAotopsy(ctx, r, &out)
	case "native":
		backendErr = e.runNative(ctx, r, &out)
	}
	if backendErr != nil {
		var exitErr processExitError
		if backend != "jadx" || !errors.As(backendErr, &exitErr) || ctx.Err() != nil {
			if ctx.Err() != nil {
				if cleanupErr := removeCancelledOutput(r.OutputDir, r.JobID); cleanupErr != nil {
					return out, errors.Join(backendErr, &model.OutputCleanupError{Err: cleanupErr})
				}
			}
			return out, backendErr
		}
	}
	files, err := IndexOutput(ctx, r.OutputDir)
	if err != nil {
		if ctx.Err() != nil {
			if cleanupErr := removeCancelledOutput(r.OutputDir, r.JobID); cleanupErr != nil {
				return out, errors.Join(err, &model.OutputCleanupError{Err: cleanupErr})
			}
		}
		return out, err
	}
	if len(files) == 0 {
		if backendErr != nil {
			return out, backendErr
		}
		return out, errors.New("analysis backend produced no output")
	}
	out.Files = files
	if backendErr != nil {
		out.Limitations = append(out.Limitations, "JADX returned a nonzero exit status; indexed output may be incomplete")
		out.Provenance = append(out.Provenance, model.Evidence{Kind: "analysis_incomplete", Source: "jadx", Detail: "nonzero_exit"})
	}
	if backend != "native" {
		out.Provenance = append(out.Provenance, model.Evidence{Kind: "engine_version", Source: backend, Detail: pin.Version})
		if pin.Revision != "" {
			out.Provenance = append(out.Provenance, model.Evidence{Kind: "engine_revision", Source: backend, Detail: pin.Revision})
		}
	}
	return out, backendErr
}
func (e *Engine) invoke(ctx context.Context, key string, args []string, dir string) (jobs.ProcessResult, error) {
	p := e.cfg.Tools[key]
	if p == "" {
		return jobs.ProcessResult{}, errors.New("required analysis tool unavailable")
	}
	home, err := os.MkdirTemp(filepath.Dir(dir), ".bulwark-engine-home-")
	if err != nil {
		return jobs.ProcessResult{}, errors.New("analysis workspace unavailable")
	}
	defer os.RemoveAll(home)
	tmp, err := os.MkdirTemp(filepath.Dir(dir), ".bulwark-engine-tmp-")
	if err != nil {
		return jobs.ProcessResult{}, errors.New("analysis workspace unavailable")
	}
	defer os.RemoveAll(tmp)
	runCtx, cancel := context.WithCancel(ctx)
	var budgetExceeded int32
	stopMonitor := make(chan struct{})
	monitorDone := make(chan struct{})
	go monitorOutput(runCtx, []string{dir, home, tmp}, stopMonitor, monitorDone, &budgetExceeded, cancel)
	res, err := e.cfg.Runner(runCtx, jobs.ProcessSpec{Executable: p, Args: args, Dir: dir, Home: home, TempDir: tmp, Timeout: 15 * time.Minute, TermGrace: time.Second, MaxOutputBytes: maxCapturedBytes})
	close(stopMonitor)
	<-monitorDone
	cancel()
	if atomic.LoadInt32(&budgetExceeded) != 0 {
		return jobs.ProcessResult{}, errors.New("analysis output tree unsafe or exceeds configured budget")
	}
	if ctxErr := ctx.Err(); ctxErr != nil {
		if errors.Is(ctxErr, context.DeadlineExceeded) {
			return jobs.ProcessResult{}, errors.New("analysis process timed out")
		}
		return jobs.ProcessResult{}, errors.New("analysis process canceled")
	}
	if err != nil {
		if errors.Is(err, jobs.ErrOutputLimit) {
			return jobs.ProcessResult{}, errors.New("analysis process exceeded output limit")
		}
		if errors.Is(err, context.DeadlineExceeded) {
			return jobs.ProcessResult{}, errors.New("analysis process timed out")
		}
		if errors.Is(err, context.Canceled) || ctx.Err() != nil {
			return jobs.ProcessResult{}, errors.New("analysis process canceled")
		}
		return jobs.ProcessResult{}, errors.New("analysis process failed")
	}
	if int64(len(res.Stdout))+int64(len(res.Stderr)) > maxCapturedBytes {
		return jobs.ProcessResult{}, errors.New("analysis process exceeded output limit")
	}
	if res.ExitCode != 0 {
		return res, processExitError{code: res.ExitCode}
	}
	return res, nil
}
func (e *Engine) runJadx(ctx context.Context, r Request) error {
	if err := ensureOutputDir(r.OutputDir); err != nil {
		return err
	}
	_, err := e.invoke(ctx, "jadx", []string{"-d", r.OutputDir, r.InputPath}, r.OutputDir)
	return err
}
func (e *Engine) runApktool(ctx context.Context, r Request) error {
	if err := ensureOutputDir(r.OutputDir); err != nil {
		return err
	}
	jar := e.cfg.Tools["apktool"]
	if jar == "" {
		return errors.New("required analysis tool unavailable")
	}
	_, err := e.invoke(ctx, "java", []string{"-jar", jar, "decode", "--force", "--output", r.OutputDir, r.InputPath}, r.OutputDir)
	return err
}
func (e *Engine) runR2Flutter(ctx context.Context, r Request, out *Result) error {
	if err := ensureOutputDir(r.OutputDir); err != nil {
		return err
	}
	input := r.InputPath
	logicalInput := filepath.Base(r.InputPath)
	if r.Artifact.Identity.Platform == model.IOS {
		var resolveErr error
		input, logicalInput, resolveErr = selectIOSFlutterAOT(r)
		if resolveErr != nil {
			return resolveErr
		}
	} else {
		if input == r.InputPath && r.ExtractedDir != "" {
			for _, image := range r.Inspection.CodeImages {
				if r.ABI != "" && !contains(image.Architectures, r.ABI) {
					continue
				}
				candidate, resolveErr := containedRegularFile(r.ExtractedDir, image.Path)
				if resolveErr == nil {
					input = candidate
					logicalInput = filepath.ToSlash(filepath.Clean(filepath.FromSlash(image.Path)))
					break
				}
			}
		}
		if input == r.InputPath && r.ExtractedDir != "" {
			for _, file := range r.Inspection.Files {
				logical := filepath.Clean(filepath.FromSlash(file.Path))
				if filepath.Base(logical) != "libapp.so" {
					continue
				}
				candidate, resolveErr := containedRegularFile(r.ExtractedDir, logical)
				if resolveErr == nil {
					input = candidate
					logicalInput = filepath.ToSlash(logical)
					break
				}
			}
		}
	}
	if logicalInput == "" || logicalInput == "." {
		logicalInput = "analysis-input"
	}
	for _, action := range []string{"-jH", "-jf", "-jc", "-jz", "-jzz", "-jT"} {
		res, err := e.invoke(ctx, "r2flutter", []string{action, input}, r.OutputDir)
		if err != nil {
			return err
		}
		if err := validateR2ActionOutput(action, res.Stdout); err != nil {
			return err
		}
		if action == "-jH" {
			if err := validateR2HeaderSupport(res.Stdout); err != nil {
				return err
			}
		}
		if r.SourceAccess && (action == "-jz" || action == "-jzz") {
			precision, _ := r2ActionPrecision(action)
			stringsFound, parseErr := parseR2Strings(res.Stdout, logicalInput, precision)
			if parseErr != nil {
				return parseErr
			}
			out.Strings = append(out.Strings, stringsFound...)
		}
		name := r2ActionOutputName(action)
		if err := os.WriteFile(filepath.Join(r.OutputDir, name), append(res.Stdout, '\n'), 0600); err != nil {
			return errors.New("cannot store r2flutter output")
		}
		out.Provenance = append(out.Provenance, model.Evidence{Kind: "engine_action", Source: "r2flutter", Detail: action})
	}
	return nil
}
func contains(a []string, s string) bool {
	for _, v := range a {
		if v == s {
			return true
		}
	}
	return false
}
func r2ActionOutputName(action string) string {
	switch action {
	case "-jH":
		return "header.json"
	case "-jf":
		return "functions.json"
	case "-jc":
		return "classes.json"
	case "-jz":
		return "strings-referenced.json"
	case "-jzz":
		return "strings-carved.json"
	case "-jT":
		return "types.json"
	default:
		return ""
	}
}
func validPinDigest(s string) bool {
	if len(s) != 64 {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

func IndexOutput(ctx context.Context, root string) ([]model.FileMetadata, error) {
	if ctx == nil || !filepath.IsAbs(root) {
		return nil, errors.New("invalid output root")
	}
	base, err := filepath.Abs(root)
	if err != nil {
		return nil, errors.New("invalid output root")
	}
	rootInfo, err := os.Lstat(base)
	if err != nil || !rootInfo.IsDir() || rootInfo.Mode()&os.ModeSymlink != 0 {
		return nil, errors.New("invalid output root")
	}
	if err = os.Chmod(base, 0700); err != nil {
		return nil, errors.New("cannot secure analysis output")
	}
	var files []model.FileMetadata
	var total int64
	entries := 0
	err = filepath.WalkDir(base, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return errors.New("cannot index analysis output")
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		entries++
		if entries > maxOutputEntries {
			return errors.New("analysis output exceeds configured limit")
		}
		if d.Type()&os.ModeSymlink != 0 {
			return errors.New("analysis output contains a symlink")
		}
		if d.IsDir() {
			if err := os.Chmod(p, 0700); err != nil {
				return errors.New("cannot secure analysis output")
			}
			return nil
		}
		info, err := d.Info()
		if err != nil || !info.Mode().IsRegular() {
			return errors.New("analysis output contains unsupported file")
		}
		if err = os.Chmod(p, 0600); err != nil {
			return errors.New("cannot secure analysis output")
		}
		total += info.Size()
		if total > maxOutputBytes || len(files) >= maxOutputFiles {
			return errors.New("analysis output exceeds configured limit")
		}
		rel, err := filepath.Rel(base, p)
		if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return errors.New("analysis output path escapes root")
		}
		f, err := os.Open(p)
		if err != nil {
			return errors.New("cannot read analysis output")
		}
		h := sha256.New()
		_, copyErr := ioCopy(h, contextReader{ctx: ctx, reader: f}, info.Size())
		closeErr := f.Close()
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if copyErr != nil || closeErr != nil {
			return errors.New("cannot hash analysis output")
		}
		path := filepath.ToSlash(rel)
		sum := hex.EncodeToString(h.Sum(nil))
		idHash := sha256.Sum256([]byte(path + "\x00" + sum))
		files = append(files, model.FileMetadata{ID: hex.EncodeToString(idHash[:12]), Path: path, Size: info.Size(), SHA256: sum, Classification: classify(path)})
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Slice(files, func(i, j int) bool { return files[i].Path < files[j].Path })
	return files, nil
}

func removeCancelledOutput(root, jobID string) error {
	if jobID == "" {
		return errors.New("cannot establish canceled output ownership")
	}
	abs, err := filepath.Abs(root)
	if err != nil || filepath.Base(abs) != jobID || filepath.Base(filepath.Dir(abs)) != "outputs" {
		return errors.New("cannot establish canceled output ownership")
	}
	outputsInfo, err := os.Lstat(filepath.Dir(abs))
	if err != nil || !outputsInfo.IsDir() || outputsInfo.Mode()&os.ModeSymlink != 0 {
		return errors.New("canceled output parent is unsafe")
	}
	info, err := os.Lstat(abs)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return errors.New("canceled output root is unsafe")
	}
	if err := os.RemoveAll(abs); err != nil {
		return errors.New("cannot remove canceled analysis output")
	}
	return nil
}
func selectedBaseAPK(r Request) (string, bool, error) {
	if len(r.Inspection.SelectedAPKs) == 0 {
		return "", false, nil
	}
	selected := make(map[string]bool, len(r.Inspection.SelectedAPKs))
	for _, path := range r.Inspection.SelectedAPKs {
		selected[path] = true
	}
	var base *ingest.APKMember
	for i := range r.Inspection.APKMembers {
		member := &r.Inspection.APKMembers[i]
		if !selected[member.Path] || !member.Base {
			continue
		}
		if base != nil {
			return "", false, errors.New("selected APK set has multiple base members")
		}
		base = member
	}
	if base == nil {
		return "", false, errors.New("selected APK set has no base member")
	}
	if r.ExtractedDir == "" {
		return "", false, errors.New("selected APK extraction is unavailable")
	}
	path, err := containedRegularFile(r.ExtractedDir, base.Path)
	if err != nil {
		return "", false, errors.New("selected base APK is unavailable")
	}
	f, err := os.Open(path)
	if err != nil {
		return "", false, errors.New("selected base APK is unavailable")
	}
	h := sha256.New()
	_, copyErr := io.Copy(h, f)
	closeErr := f.Close()
	if copyErr != nil || closeErr != nil || hex.EncodeToString(h.Sum(nil)) != base.SHA256 {
		return "", false, errors.New("selected base APK digest mismatch")
	}
	return path, true, nil
}
