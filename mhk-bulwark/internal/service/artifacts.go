package service

import (
	"archive/zip"
	"context"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/ingest"
	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/model"
)

var idPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)

func validID(s string) bool { return idPattern.MatchString(s) }

const (
	inspectionSchema         = "bulwark/inspection@1"
	maxInspectionRecordBytes = 256 << 20
)

// inspectionRecord is the retained, validated extraction metadata. The
// extraction itself lives beside it in inspections/<artifact>/tree and is
// reused by every later scan instead of being re-copied or re-hashed.
type inspectionRecord struct {
	Schema         string            `json:"schema"`
	ArtifactID     string            `json:"artifact_id"`
	ArtifactSHA256 string            `json:"artifact_sha256"`
	Inspection     ingest.Inspection `json:"inspection"`
	InspectedAt    time.Time         `json:"inspected_at"`
}

type limitedReader struct {
	r io.Reader
	n int64
}

// Read fails with errTooLarge as soon as one byte beyond the limit is seen.
func (l *limitedReader) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if int64(len(p)) > l.n+1 {
		p = p[:l.n+1]
	}
	n, err := l.r.Read(p)
	l.n -= int64(n)
	if l.n < 0 {
		return n, errTooLarge
	}
	return n, err
}

// Upload stores the exact bytes in the private immutable artifact store once,
// inspects that stored blob, retains the validated extraction and enriches only
// metadata derived by the inspector. displayName is a validated hint only: the
// artifact kind always comes from the inspected content.
func (s *Service) Upload(ctx context.Context, actor Actor, r io.Reader, displayName string, selectedAPKs []string) (model.Artifact, error) {
	if !actor.operator() {
		return model.Artifact{}, forbidden("operator access is required to upload artifacts")
	}
	if ctx == nil || r == nil {
		return model.Artifact{}, invalid("artifact upload requires content")
	}
	if len(displayName) > 255 || strings.ContainsAny(displayName, "\x00\r\n") {
		return model.Artifact{}, invalid("display name is invalid")
	}
	done, err := s.enter()
	if err != nil {
		return model.Artifact{}, err
	}
	defer done()
	return s.register(ctx, &limitedReader{r: r, n: maxUploadBytes}, false, selectedAPKs)
}

// Import reads an app artifact from an approved root. Paths are resolved, then
// opened relative to the approved root so symlink swaps cannot escape it.
// Regular files are copied byte-for-byte; .app directories are packaged
// deterministically with a bounded, symlink-free walk.
type ImportRequest struct {
	Path         string   `json:"path"`
	SelectedAPKs []string `json:"selected_apks,omitempty"`
}

func (s *Service) Import(ctx context.Context, actor Actor, req ImportRequest) (model.Artifact, error) {
	if !actor.valid() {
		return model.Artifact{}, forbidden("authentication is required")
	}
	if ctx == nil || req.Path == "" || strings.ContainsRune(req.Path, 0) || !filepath.IsAbs(req.Path) {
		return model.Artifact{}, invalid("an absolute path is required")
	}
	if len(s.roots) == 0 {
		return model.Artifact{}, forbidden("no approved import roots are configured")
	}
	done, err := s.enter()
	if err != nil {
		return model.Artifact{}, err
	}
	defer done()
	real, err := filepath.EvalSymlinks(filepath.Clean(req.Path))
	if err != nil {
		return model.Artifact{}, notFound("import path not found")
	}
	var root, rel string
	for _, r := range s.roots {
		candidate, rerr := filepath.Rel(r, real)
		if rerr != nil || candidate == "." || candidate == ".." || strings.HasPrefix(candidate, ".."+string(filepath.Separator)) {
			continue
		}
		root, rel = r, candidate
		break
	}
	if root == "" {
		return model.Artifact{}, forbidden("path is outside the approved import roots")
	}
	rootFS, err := os.OpenRoot(root)
	if err != nil {
		return model.Artifact{}, unprocessable("import_unavailable", "approved import root is unavailable")
	}
	defer rootFS.Close()
	f, err := rootFS.Open(rel)
	if err != nil {
		return model.Artifact{}, notFound("import path not found")
	}
	st, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return model.Artifact{}, notFound("import path not found")
	}
	switch {
	case st.Mode().IsRegular():
		defer f.Close()
		if st.Size() > maxUploadBytes {
			return model.Artifact{}, tooLarge("artifact exceeds input limit")
		}
		return s.register(ctx, &limitedReader{r: f, n: maxUploadBytes}, false, req.SelectedAPKs)
	case st.IsDir():
		_ = f.Close()
		if len(req.SelectedAPKs) != 0 {
			return model.Artifact{}, invalid("APK member selection requires an archive file")
		}
		return s.importDirectory(ctx, rootFS, rel)
	default:
		_ = f.Close()
		return model.Artifact{}, invalid("path must be a regular file or an app bundle directory")
	}
}

func (s *Service) importDirectory(ctx context.Context, rootFS *os.Root, rel string) (model.Artifact, error) {
	name := filepath.Base(rel)
	if !strings.HasSuffix(strings.ToLower(name), ".app") || strings.ContainsAny(name, "\\\x00") {
		return model.Artifact{}, unprocessable("unsupported_directory", "directory imports must be .app bundles")
	}
	sub, err := rootFS.OpenRoot(rel)
	if err != nil {
		return model.Artifact{}, notFound("import path not found")
	}
	defer sub.Close()
	pr, pw := io.Pipe()
	errc := make(chan error, 1)
	go func() {
		perr := packageBundle(ctx, sub, name, pw)
		_ = pw.CloseWithError(perr)
		errc <- perr
	}()
	art, regErr := s.register(ctx, &limitedReader{r: pr, n: maxUploadBytes}, true, nil)
	_ = pr.Close()
	pkgErr := <-errc
	if regErr != nil {
		var se *Error
		if pkgErr != nil && errors.As(pkgErr, &se) {
			return model.Artifact{}, se
		}
		return model.Artifact{}, regErr
	}
	return art, nil
}

// packageBundle writes a deterministic Payload/<name>.app zip of the bundle.
func packageBundle(ctx context.Context, sub *os.Root, appName string, w io.Writer) error {
	zw := zip.NewWriter(w)
	fsys := sub.FS()
	files := 0
	var total int64
	walkErr := fs.WalkDir(fsys, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return unprocessable("bundle_unreadable", "bundle could not be read")
		}
		if cerr := ctx.Err(); cerr != nil {
			return cerr
		}
		if p == "." {
			return nil
		}
		if d.Type()&fs.ModeSymlink != 0 || (!d.IsDir() && !d.Type().IsRegular()) {
			return unprocessable("bundle_unsafe", "bundle contains a link or special file")
		}
		if d.IsDir() {
			return nil
		}
		files++
		if files > ingest.MaxFiles {
			return unprocessable("bundle_too_large", "bundle file count exceeds limit")
		}
		info, ierr := d.Info()
		if ierr != nil {
			return unprocessable("bundle_unreadable", "bundle could not be read")
		}
		total += info.Size()
		if total > ingest.MaxExpandedBytes {
			return unprocessable("bundle_too_large", "bundle exceeds expanded byte limit")
		}
		hdr, herr := zip.FileInfoHeader(info)
		if herr != nil {
			return unprocessable("bundle_unreadable", "bundle could not be read")
		}
		hdr.Name = "Payload/" + appName + "/" + p
		hdr.Method = zip.Deflate
		hdr.Modified = time.Unix(0, 0).UTC()
		dst, cerr := zw.CreateHeader(hdr)
		if cerr != nil {
			return cerr
		}
		src, oerr := fsys.Open(p)
		if oerr != nil {
			return unprocessable("bundle_unreadable", "bundle could not be read")
		}
		_, copyErr := io.CopyN(dst, src, info.Size())
		_ = src.Close()
		if copyErr != nil {
			if errors.Is(copyErr, errTooLarge) {
				return copyErr
			}
			return unprocessable("bundle_unreadable", "bundle could not be read")
		}
		return nil
	})
	if walkErr != nil {
		return walkErr
	}
	return zw.Close()
}

// register imports one byte stream, inspects it and persists the retained
// extraction record. A failed inspection removes everything it created.
func (s *Service) register(ctx context.Context, r io.Reader, directory bool, selectedAPKs []string) (model.Artifact, error) {
	if err := ctx.Err(); err != nil {
		return model.Artifact{}, err
	}
	select {
	case s.importSem <- struct{}{}:
	case <-ctx.Done():
		return model.Artifact{}, ctx.Err()
	}
	defer func() { <-s.importSem }()
	art, err := s.ws.ImportArtifact(r, model.Artifact{Schema: model.ArtifactSchema, Kind: "unknown"})
	if err != nil {
		var se *Error
		switch {
		case errors.Is(err, errTooLarge):
			return model.Artifact{}, tooLarge("artifact exceeds input limit")
		case errors.As(err, &se):
			return model.Artifact{}, se
		case ctx.Err() != nil:
			return model.Artifact{}, ctx.Err()
		}
		return model.Artifact{}, unprocessable("import_failed", "artifact could not be stored")
	}
	updated, _, err := s.inspectAndRecord(ctx, art, directory, selectedAPKs)
	if err != nil {
		s.discard(art.Identity.ID)
		return model.Artifact{}, err
	}
	return updated, nil
}

func (s *Service) inspectorOptions(scratch string) ingest.Options {
	o := s.cfg.Inspector
	o.ScratchDir = scratch
	set := func(dst *string, v string) {
		if *dst == "" {
			*dst = v
		}
	}
	set(&o.AAPTPath, s.cfg.ToolPaths["aapt"])
	set(&o.APKSignerPath, s.cfg.ToolPaths["apksigner"])
	set(&o.BundletoolPath, s.cfg.ToolPaths["bundletool"])
	set(&o.JavaPath, s.cfg.JavaPath)
	set(&o.CodesignPath, s.cfg.ToolPaths["codesign"])
	if o.BundletoolPath == "" && s.cfg.ToolPrefix != "" {
		jar := filepath.Join(s.cfg.ToolPrefix, "bundletool", "bundletool.jar")
		if st, err := os.Stat(jar); err == nil && st.Mode().IsRegular() {
			o.BundletoolPath = jar
		}
	}
	return o
}

func (s *Service) inspectionDir(id string) string { return filepath.Join(s.root, "inspections", id) }
func (s *Service) treePath(id string) string      { return filepath.Join(s.inspectionDir(id), "tree") }

// inspectAndRecord inspects the stored blob exactly once, retaining the
// validated extraction and its metadata for later scans.
func (s *Service) inspectAndRecord(ctx context.Context, art model.Artifact, directory bool, selectedAPKs []string) (model.Artifact, *inspectionRecord, error) {
	id := art.Identity.ID
	if !validID(id) {
		return model.Artifact{}, nil, internal(errors.New("invalid stored artifact id"))
	}
	blob, err := s.ws.ArtifactPath(id)
	if err != nil {
		return model.Artifact{}, nil, notFound("artifact not found")
	}
	dir := s.inspectionDir(id)
	_ = os.RemoveAll(dir)
	tree := s.treePath(id)
	if err = os.MkdirAll(tree, 0o700); err != nil {
		return model.Artifact{}, nil, internal(err)
	}
	options := s.inspectorOptions(tree)
	options.SelectedAPKs = append([]string(nil), selectedAPKs...)
	insp, err := ingest.Inspector{Options: options}.Inspect(ctx, blob)
	if err != nil {
		_ = os.RemoveAll(dir)
		if ctx.Err() != nil {
			return model.Artifact{}, nil, ctx.Err()
		}
		if selectionErr := new(ingest.SelectionRequiredError); errors.As(err, &selectionErr) {
			candidateJSON, marshalErr := json.Marshal(selectionErr.Candidates)
			if marshalErr != nil || len(selectionErr.Candidates) > 128 || len(candidateJSON) > 64<<10 {
				return model.Artifact{}, nil, unprocessable("artifact_invalid", "APK selection candidates exceed the response limit")
			}
			return model.Artifact{}, nil, selectionRequired(selectionErr.Candidates)
		}
		if tool := ingest.RequiredTool(err); tool != "" {
			return model.Artifact{}, nil, unprocessable("inspection_tool_unavailable", "required inspection tool unavailable: "+cleanText(tool, 64))
		}
		return model.Artifact{}, nil, unprocessable("artifact_invalid", "artifact could not be inspected")
	}
	enriched := model.Artifact{Kind: insp.Kind, Identity: identityFrom(insp), SelectedAPKs: append([]string(nil), insp.SelectedAPKs...)}
	if enriched.Identity.Signing != nil {
		enriched.Identity.Signing.Identity = SigningIdentity(enriched)
	}
	if directory && insp.Kind == "ipa" {
		enriched.Kind = "app"
	}
	updated, err := s.ws.EnrichArtifact(id, enriched)
	if err != nil {
		_ = os.RemoveAll(dir)
		return model.Artifact{}, nil, internal(err)
	}
	rec := &inspectionRecord{Schema: inspectionSchema, ArtifactID: id, ArtifactSHA256: updated.Identity.SHA256, Inspection: insp, InspectedAt: s.now()}
	if err = writeJSONAtomicLimit(filepath.Join(dir, "inspection.json"), rec, maxInspectionRecordBytes); err != nil {
		_ = os.RemoveAll(dir)
		return model.Artifact{}, nil, internal(err)
	}
	s.mu.Lock()
	s.records[id] = rec
	s.mu.Unlock()
	return updated, rec, nil
}

func identityFrom(insp ingest.Inspection) model.ArtifactIdentity {
	id := model.ArtifactIdentity{AppID: insp.Identity.AppID, Platform: model.Platform(insp.Identity.Platform), Version: insp.Identity.Version, Build: insp.Identity.Build, VariantSHA256: insp.VariantSHA256}
	seen := map[string]bool{}
	for _, image := range insp.CodeImages {
		for _, arch := range image.Architectures {
			if arch != "" && !seen[arch] {
				seen[arch] = true
				id.Architecture = append(id.Architecture, arch)
			}
		}
	}
	sort.Strings(id.Architecture)
	if insp.Identity.SignerSHA256 != "" || insp.Identity.SignerIdentity != "" {
		status := "verified"
		if insp.Kind == "aab" {
			status = "upload_certificate"
		}
		id.Signing = &model.SigningEvidence{SHA256: insp.Identity.SignerSHA256, Identity: insp.Identity.SignerIdentity, Status: status}
	}
	return id
}

func writeJSONAtomic(path string, v any) error {
	return writeJSONAtomicLimit(path, v, 0)
}

func writeJSONAtomicLimit(path string, v any, maxBytes int64) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	if maxBytes > 0 && int64(len(b)) > maxBytes {
		return errors.New("JSON record exceeds persistence limit")
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".write-")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if err = f.Chmod(0o600); err == nil {
		_, err = f.Write(b)
	}
	if err == nil {
		err = f.Sync()
	}
	if ce := f.Close(); err == nil {
		err = ce
	}
	if err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// discard removes an artifact whose inspection failed from disk and hides it
// from this process.
func (s *Service) discard(id string) {
	if !validID(id) {
		return
	}
	s.mu.Lock()
	s.discarded[id] = true
	delete(s.records, id)
	s.mu.Unlock()
	_ = os.RemoveAll(s.inspectionDir(id))
	_ = os.RemoveAll(filepath.Join(s.root, "originals", id))
	_ = os.Remove(filepath.Join(s.root, "artifacts", id+".json"))
}

func (s *Service) hidden(id string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.discarded[id]
}

// readRecord loads a retained inspection and verifies it still describes the
// stored artifact and a real extraction directory. It returns nil when the
// record is absent or no longer valid.
func (s *Service) readRecord(art model.Artifact) *inspectionRecord {
	id := art.Identity.ID
	path := filepath.Join(s.inspectionDir(id), "inspection.json")
	st, err := os.Lstat(path)
	if err != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0o077 != 0 || st.Size() > maxInspectionRecordBytes {
		return nil
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var rec inspectionRecord
	if json.Unmarshal(b, &rec) != nil || rec.Schema != inspectionSchema || rec.ArtifactID != id || rec.ArtifactSHA256 != art.Identity.SHA256 {
		return nil
	}
	ts, err := os.Lstat(s.treePath(id))
	if err != nil || !ts.IsDir() || ts.Mode()&os.ModeSymlink != 0 {
		return nil
	}
	return &rec
}

// loadInspected returns the artifact with its retained inspection. When the
// retained extraction was pruned by retention it is rebuilt once from the
// immutable blob.
func (s *Service) loadInspected(ctx context.Context, id string) (model.Artifact, *inspectionRecord, error) {
	if !validID(id) {
		return model.Artifact{}, nil, invalid("invalid artifact id")
	}
	if s.hidden(id) {
		return model.Artifact{}, nil, notFound("artifact not found")
	}
	art, err := s.ws.Artifact(id)
	if err != nil {
		return model.Artifact{}, nil, notFound("artifact not found")
	}
	s.mu.Lock()
	rec := s.records[id]
	s.mu.Unlock()
	if rec != nil {
		return art, rec, nil
	}
	s.inspectMu.Lock()
	defer s.inspectMu.Unlock()
	s.mu.Lock()
	rec = s.records[id]
	s.mu.Unlock()
	if rec != nil {
		return art, rec, nil
	}
	rec = s.readRecord(art)
	if rec == nil {
		updated, fresh, ierr := s.inspectAndRecord(ctx, art, art.Kind == "app", art.SelectedAPKs)
		if ierr != nil {
			return model.Artifact{}, nil, ierr
		}
		art, rec = updated, fresh
	} else {
		s.mu.Lock()
		s.records[id] = rec
		s.mu.Unlock()
	}
	return art, rec, nil
}

// Artifact returns one imported artifact.
func (s *Service) Artifact(id string) (model.Artifact, error) {
	if !validID(id) || s.hidden(id) {
		return model.Artifact{}, notFound("artifact not found")
	}
	a, err := s.ws.Artifact(id)
	if err != nil {
		return model.Artifact{}, notFound("artifact not found")
	}
	return a, nil
}

// Artifacts lists imported artifacts newest first.
func (s *Service) Artifacts(req model.PageRequest) (model.Page[model.Artifact], error) {
	all := s.ws.ListArtifacts()
	items := all[:0:0]
	for _, a := range all {
		if !s.hidden(a.Identity.ID) {
			items = append(items, a)
		}
	}
	sort.Slice(items, func(i, j int) bool {
		if !items[i].ImportedAt.Equal(items[j].ImportedAt) {
			return items[i].ImportedAt.After(items[j].ImportedAt)
		}
		return items[i].Identity.ID > items[j].Identity.ID
	})
	return pageByKey(items, req, func(a model.Artifact) string { return a.Identity.ID })
}

func (s *Service) findBySelection(sha, variant string) (model.Artifact, bool) {
	var best model.Artifact
	found := false
	for _, a := range s.ws.ListArtifacts() {
		if a.Identity.SHA256 != sha || a.Identity.VariantSHA256 != variant || s.hidden(a.Identity.ID) {
			continue
		}
		if !found || a.ImportedAt.After(best.ImportedAt) {
			best, found = a, true
		}
	}
	return best, found
}

// SigningIdentity is the canonical signer binding shared by consent,
// execution authorization, preflight and external clients.
func SigningIdentity(a model.Artifact) string {
	if a.Identity.Signing == nil {
		return ""
	}
	if a.Identity.Signing.SHA256 != "" {
		return a.Identity.Signing.SHA256
	}
	return a.Identity.Signing.Identity
}

func signerBinding(a model.Artifact) string { return SigningIdentity(a) }

func pageByIndex[T any](items []T, req model.PageRequest) (model.Page[T], error) {
	if err := req.Validate(); err != nil {
		return model.Page[T]{}, invalid("invalid page request")
	}
	start := 0
	if req.Cursor != "" {
		n, err := strconv.Atoi(req.Cursor)
		if err != nil || n < 0 || n > len(items) {
			return model.Page[T]{}, invalid("invalid page cursor")
		}
		start = n
	}
	limit := req.Limit
	if limit == 0 {
		limit = 50
	}
	end := start + limit
	if end > len(items) {
		end = len(items)
	}
	page := model.Page[T]{Items: append([]T{}, items[start:end]...)}
	if end < len(items) {
		page.NextCursor = strconv.Itoa(end)
	}
	return page, nil
}

func pageByKey[T any](items []T, req model.PageRequest, key func(T) string) (model.Page[T], error) {
	if err := req.Validate(); err != nil {
		return model.Page[T]{}, invalid("invalid page request")
	}
	start := 0
	if req.Cursor != "" {
		found := false
		for i, item := range items {
			if key(item) == req.Cursor {
				start, found = i+1, true
				break
			}
		}
		if !found {
			return model.Page[T]{}, invalid("invalid page cursor")
		}
	}
	limit := req.Limit
	if limit == 0 {
		limit = 50
	}
	end := start + limit
	if end > len(items) {
		end = len(items)
	}
	page := model.Page[T]{Items: append([]T{}, items[start:end]...)}
	if end < len(items) && end > start {
		page.NextCursor = key(items[end-1])
	}
	return page, nil
}
