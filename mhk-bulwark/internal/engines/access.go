package engines

import (
	"bufio"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/model"
)

func ioCopy(dst io.Writer, src io.Reader, size int64) (int64, error) {
	return io.Copy(dst, io.LimitReader(src, size))
}
func classify(path string) string {
	ext := strings.ToLower(filepath.Ext(path))
	base := strings.ToLower(filepath.Base(path))
	if strings.Contains(base, "string") || strings.Contains(base, "disassembly") || strings.Contains(base, "symbol") || strings.Contains(base, "function") || strings.Contains(base, "class") || strings.Contains(base, "type") || strings.Contains(base, "evidence") || strings.Contains(base, "log") {
		return "restricted"
	}
	switch ext {
	case ".java", ".kt", ".smali", ".dart", ".swift", ".m", ".h", ".c", ".cc", ".cpp", ".xml", ".plist", ".json", ".txt":
		return "source"
	default:
		return "binary"
	}
}

// ReadFile denies source and raw-analysis content. Use ReadFileAuthorized only
// after the caller has checked the relevant source-access capability.
func ReadFile(ctx context.Context, root, fileID string, startLine, maxLines int, maxBytes int64) (string, bool, error) {
	return ReadFileAuthorized(ctx, root, fileID, startLine, maxLines, maxBytes, false)
}
func ReadFileAuthorized(ctx context.Context, root, fileID string, startLine, maxLines int, maxBytes int64, sourceAccess bool) (string, bool, error) {
	if ctx == nil || !filepath.IsAbs(root) || startLine < 1 || maxLines < 1 {
		return "", false, errors.New("invalid file read request")
	}
	if maxLines > 200 {
		maxLines = 200
	}
	if maxBytes <= 0 || maxBytes > 256<<10 {
		maxBytes = 256 << 10
	}
	files, err := IndexOutput(ctx, root)
	if err != nil {
		return "", false, err
	}
	var meta model.FileMetadata
	for _, f := range files {
		if f.ID == fileID {
			meta = f
			break
		}
	}
	if meta.ID == "" {
		return "", false, errors.New("file not found")
	}
	if !sourceAccess && (meta.Classification == "source" || meta.Classification == "restricted") {
		return "", false, errors.New("source access is not authorized")
	}
	base, _ := filepath.Abs(root)
	full := filepath.Join(base, filepath.FromSlash(meta.Path))
	rel, err := filepath.Rel(base, full)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", false, errors.New("file not found")
	}
	f, err := os.Open(full)
	if err != nil {
		return "", false, errors.New("file not found")
	}
	defer f.Close()
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 4096), 256<<10)
	var b strings.Builder
	line, read := 0, 0
	truncated := false
	for scanner.Scan() {
		if err := ctx.Err(); err != nil {
			return "", false, err
		}
		line++
		if line < startLine {
			continue
		}
		if read >= maxLines {
			truncated = true
			break
		}
		text := scanner.Text()
		if int64(b.Len()+len(text)+1) > maxBytes {
			truncated = true
			break
		}
		b.WriteString(text)
		b.WriteByte('\n')
		read++
	}
	if scanner.Err() != nil {
		return "", false, errors.New("file could not be read")
	}
	return b.String(), truncated, nil
}

// Search denies source and raw-analysis content unless explicitly authorized.
func Search(ctx context.Context, root string, files []model.FileMetadata, query string, limit int) ([]SearchMatch, error) {
	return SearchAuthorized(ctx, root, files, query, limit, false)
}
func SearchAuthorized(ctx context.Context, root string, files []model.FileMetadata, query string, limit int, sourceAccess bool) ([]SearchMatch, error) {
	if ctx == nil || query == "" || len(query) > 4096 {
		return nil, errors.New("invalid search request")
	}
	if limit < 1 || limit > 1000 {
		limit = 100
	}
	base, err := filepath.Abs(root)
	if err != nil || !filepath.IsAbs(root) {
		return nil, errors.New("invalid output root")
	}
	indexed, err := IndexOutput(ctx, base)
	if err != nil {
		return nil, err
	}
	valid := make(map[string]model.FileMetadata, len(indexed))
	for _, m := range indexed {
		valid[m.ID] = m
	}
	out := make([]SearchMatch, 0)
	var scanned, resultBytes int64
	for _, requested := range files {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		meta, ok := valid[requested.ID]
		if !ok || meta.Path != requested.Path {
			return nil, errors.New("invalid indexed file")
		}
		if meta.Classification != "source" && meta.Classification != "restricted" {
			continue
		}
		if !sourceAccess {
			return nil, errors.New("source access is not authorized")
		}
		clean := filepath.Clean(filepath.FromSlash(meta.Path))
		if filepath.IsAbs(clean) || clean == ".." || strings.HasPrefix(clean, ".."+string(filepath.Separator)) {
			return nil, errors.New("invalid indexed file")
		}
		f, err := os.Open(filepath.Join(base, clean))
		if err != nil {
			return nil, errors.New("indexed file unavailable")
		}
		s := bufio.NewScanner(f)
		s.Buffer(make([]byte, 4096), 256<<10)
		line := 0
		for s.Scan() {
			if err := ctx.Err(); err != nil {
				f.Close()
				return nil, err
			}
			text := s.Text()
			scanned += int64(len(text) + 1)
			if scanned > 64<<20 {
				f.Close()
				return nil, errors.New("search scan limit exceeded")
			}
			line++
			if strings.Contains(text, query) {
				resultBytes += int64(len(text) + len(meta.Path) + 64)
				if resultBytes > 256<<10 {
					f.Close()
					return nil, errors.New("search result limit exceeded")
				}
				out = append(out, SearchMatch{FileID: meta.ID, Path: meta.Path, Line: line, Text: text})
				if len(out) >= limit {
					break
				}
			}
		}
		scanErr := s.Err()
		closeErr := f.Close()
		if scanErr != nil || closeErr != nil {
			return nil, errors.New("indexed file could not be searched")
		}
		if len(out) >= limit {
			break
		}
	}
	return out, nil
}
