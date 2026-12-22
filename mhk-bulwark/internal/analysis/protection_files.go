package analysis

import (
	"archive/zip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"

	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/ingest"
)

// packageFiles gives read access to the members of one APK or app bundle. For
// APK sets the retained split containers are opened directly, because ingest
// materializes only their libraries and resources.
type packageFiles struct {
	container string
	bundle    bool
	names     []string
	open      func(name string) (io.ReadCloser, error)
	close     func() error
}

func (p *packageFiles) location(name string) string {
	if p.container != "" {
		name = p.container + "!/" + name
	}
	return boundedText(safeLocation(name), 512)
}

func (p *packageFiles) read(name string, limit int64) ([]byte, error) {
	r, err := p.open(name)
	if err != nil {
		return nil, err
	}
	defer r.Close()
	b, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > limit {
		return nil, errors.New("package member exceeds the analysis limit")
	}
	return b, nil
}

// openPackages returns the readable packages and the number that could not be
// opened.
func openPackages(ctx context.Context, req Request, root *os.Root) ([]*packageFiles, int, error) {
	if len(req.Inspection.SelectedAPKs) == 0 {
		extracted := make(map[string]string, len(req.Inspection.Files))
		p := &packageFiles{
			bundle: req.Inspection.Kind == "aab",
			open:   func(name string) (io.ReadCloser, error) { return root.Open(filepath.FromSlash(extracted[name])) },
			close:  func() error { return nil },
		}
		for _, f := range req.Inspection.Files {
			name := strings.ReplaceAll(f.Path, "\\", "/")
			extracted[name] = f.ExtractedPath()
			p.names = append(p.names, name)
		}
		sort.Strings(p.names)
		return []*packageFiles{p}, 0, nil
	}
	hashes := map[string]string{}
	for _, m := range req.Inspection.APKMembers {
		hashes[m.Path] = m.SHA256
	}
	var out []*packageFiles
	unreadable := 0
	for _, selected := range req.Inspection.SelectedAPKs {
		p, err := openContainer(ctx, root, selected, hashes[selected])
		if ctx.Err() != nil {
			closePackages(out)
			return nil, 0, ctx.Err()
		}
		if err != nil {
			unreadable++
			continue
		}
		out = append(out, p)
	}
	return out, unreadable, nil
}

func closePackages(packages []*packageFiles) {
	for _, p := range packages {
		_ = p.close()
	}
}

func openContainer(ctx context.Context, root *os.Root, name, wantSHA256 string) (*packageFiles, error) {
	f, err := root.Open(filepath.FromSlash(name))
	if err != nil {
		return nil, err
	}
	p, err := readContainer(ctx, f, name, wantSHA256)
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	return p, nil
}

func readContainer(ctx context.Context, f *os.File, name, wantSHA256 string) (*packageFiles, error) {
	h := sha256.New()
	size, err := io.Copy(h, contextReader{ctx, f})
	if err != nil {
		return nil, err
	}
	if !strings.EqualFold(hex.EncodeToString(h.Sum(nil)), wantSHA256) {
		return nil, errors.New("split container does not match its inspected hash")
	}
	zr, err := zip.NewReader(f, size)
	if err != nil {
		return nil, err
	}
	if len(zr.File) > ingest.MaxFiles {
		return nil, errors.New("split container has too many members")
	}
	members := make(map[string]*zip.File, len(zr.File))
	p := &packageFiles{container: name, close: f.Close}
	for _, m := range zr.File {
		if _, duplicate := members[m.Name]; !duplicate && m.Mode().IsRegular() {
			members[m.Name] = m
			p.names = append(p.names, m.Name)
		}
	}
	sort.Strings(p.names)
	p.open = func(name string) (io.ReadCloser, error) {
		if m := members[name]; m != nil {
			return m.Open()
		}
		return nil, os.ErrNotExist
	}
	return p, nil
}

type contextReader struct {
	ctx context.Context
	r   io.Reader
}

func (r contextReader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.r.Read(p)
}

// primaryDEX lists the DEX files the platform loads: classes.dex, classes2.dex
// and so on without a gap, at the APK root or in the dex directory of each
// module of an app bundle. Other DEX files are data.
func (p *packageFiles) primaryDEX() []string {
	present := make(map[string]bool, len(p.names))
	for _, name := range p.names {
		present[name] = true
	}
	var out []string
	for _, name := range p.names {
		dir, base := path.Split(name)
		module := strings.Count(dir, "/") == 2 && strings.HasSuffix(dir, "/dex/")
		if base != "classes.dex" || p.bundle != module || !p.bundle && dir != "" {
			continue
		}
		for n := 2; present[name]; n++ {
			out = append(out, name)
			name = fmt.Sprintf("%sclasses%d.dex", dir, n)
		}
	}
	return out
}

func boundedText(s string, limit int) string {
	var b strings.Builder
	for _, r := range s {
		if b.Len() >= limit {
			b.WriteString("...")
			break
		}
		if r < 0x20 || r > 0x7e {
			r = '?'
		}
		b.WriteRune(r)
	}
	return b.String()
}
