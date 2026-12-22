// Package webui exposes the embedded dashboard bundle for the HTTP transport.
package webui

import (
	"embed"
	"io/fs"
	"mime"
	"net/http"
	"path"
	"strings"
)

//go:embed dist
var bundle embed.FS

// Assets returns the embedded dashboard filesystem rooted at its distribution directory.
func Assets() fs.FS {
	assets, err := fs.Sub(bundle, "dist")
	if err != nil {
		panic("webui: embedded dashboard distribution is unavailable: " + err.Error())
	}
	return assets
}

// Handler serves embedded dashboard files and falls back to index.html for SPA routes.
func Handler() http.Handler {
	assets := Assets()
	files := http.FileServer(http.FS(assets))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Security-Policy", "default-src 'self'; base-uri 'self'; object-src 'none'; frame-ancestors 'none'; form-action 'self'; script-src 'self' 'unsafe-inline' 'unsafe-eval' 'wasm-unsafe-eval'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; font-src 'self' data:; connect-src 'self' ws: wss:")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}

		assetPath := strings.TrimPrefix(path.Clean("/"+r.URL.Path), "/")
		if assetPath == "" || assetPath == "." {
			assetPath = "index.html"
		}
		if !fs.ValidPath(assetPath) {
			http.NotFound(w, r)
			return
		}
		if _, err := fs.Stat(assets, assetPath); err != nil {
			if path.Ext(assetPath) != "" {
				http.NotFound(w, r)
				return
			}
			assetPath = "index.html"
		}
		if contentType := mime.TypeByExtension(path.Ext(assetPath)); contentType != "" {
			w.Header().Set("Content-Type", contentType)
		}
		r = r.Clone(r.Context())
		if assetPath == "index.html" {
			// Serve the directory root, not /index.html: FileServer redirects
			// that path to "./" for an fs.FS root, creating a redirect loop.
			r.URL.Path = "/"
		} else {
			r.URL.Path = "/" + assetPath
		}
		files.ServeHTTP(w, r)
	})
}
