package access

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	cookieName = "bulwark_session"
	maxBody    = 4096
)

type Config struct {
	ExpectedHost, AgentToken, BootstrapSecret string
	Now                                       func() time.Time
	BootstrapTTL, SessionTTL                  time.Duration
	AllowAgentSource                          bool
}
type Principal struct {
	Role         string
	SourceAccess bool
}
type Guard struct {
	cfg              Config
	origin           string
	mu               sync.Mutex
	bootstrapUsed    bool
	bootstrapExpires time.Time
	sessions         map[[32]byte]session
}
type session struct {
	principal Principal
	expires   time.Time
	csrf      string
}
type contextKey struct{}

func PrincipalFromContext(ctx context.Context) (Principal, bool) {
	p, ok := ctx.Value(contextKey{}).(Principal)
	return p, ok
}

func New(c Config) (*Guard, error) {
	if c.ExpectedHost == "" || c.AgentToken == "" || c.BootstrapSecret == "" {
		return nil, errors.New("access configuration incomplete")
	}
	host, port, err := net.SplitHostPort(c.ExpectedHost)
	portNum, portErr := strconv.Atoi(port)
	if err != nil || portErr != nil || host != "127.0.0.1" || portNum < 1 || portNum > 65535 {
		return nil, errors.New("expected host must be 127.0.0.1:PORT")
	}
	if c.Now == nil {
		c.Now = time.Now
	}
	if c.BootstrapTTL <= 0 {
		c.BootstrapTTL = 2 * time.Minute
	}
	if c.SessionTTL <= 0 {
		c.SessionTTL = 8 * time.Hour
	}
	return &Guard{cfg: c, origin: "http://" + c.ExpectedHost, bootstrapExpires: c.Now().Add(c.BootstrapTTL), sessions: make(map[[32]byte]session)}, nil
}
func (g *Guard) Wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !g.validHost(r) {
			g.fail(w, 400, "invalid_host")
			return
		}
		api := strings.HasPrefix(r.URL.Path, "/api/")
		if api || strings.HasPrefix(r.URL.Path, "/source/") {
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("X-Content-Type-Options", "nosniff")
		}
		w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self' 'wasm-unsafe-eval' blob:; worker-src 'self' blob:; style-src 'self' 'unsafe-inline'; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'")
		if !g.validOrigin(r) {
			g.fail(w, 403, "origin_denied")
			return
		}
		if r.Method == http.MethodOptions {
			g.fail(w, 403, "cors_denied")
			return
		}
		if r.URL.Path == "/api/v1/bootstrap" && r.Method == http.MethodPost {
			if r.Header.Get("Origin") != g.origin {
				g.fail(w, 403, "origin_denied")
				return
			}
			g.bootstrap(w, r)
			return
		}
		if r.URL.Path == "/api/v1/session" && r.Method == http.MethodGet {
			g.sessionResponse(w, r)
			return
		}
		p, authed, agent := g.authenticate(r)
		if (strings.HasPrefix(r.URL.Path, "/api/") || strings.HasPrefix(r.URL.Path, "/source/")) && !authed {
			g.fail(w, 401, "unauthorized")
			return
		}
		if agent && !agentRouteAllowed(r.URL.Path, r.Method, p.principal.SourceAccess) {
			g.fail(w, 403, "forbidden")
			return
		}
		if authed && isMutation(r.Method) && !agent {
			if r.Header.Get("Origin") != g.origin {
				g.fail(w, 403, "origin_denied")
				return
			}
			csrf := r.Header.Get("X-Bulwark-CSRF")
			if csrf == "" || subtle.ConstantTimeCompare([]byte(csrf), []byte(p.csrf)) != 1 {
				g.fail(w, 403, "csrf_denied")
				return
			}
		}
		if authed {
			ctx := context.WithValue(r.Context(), contextKey{}, p.principal)
			r = r.WithContext(ctx)
		}
		next.ServeHTTP(w, r)
	})
}
func (g *Guard) validHost(r *http.Request) bool {
	if r.Host != g.cfg.ExpectedHost {
		return false
	}
	if r.URL.IsAbs() {
		return r.URL.Scheme == "http" && r.URL.Host == g.cfg.ExpectedHost
	}
	return r.URL.Host == ""
}
func (g *Guard) validOrigin(r *http.Request) bool {
	values := r.Header.Values("Origin")
	return len(values) == 0 || (len(values) == 1 && values[0] == g.origin)
}
func (g *Guard) bootstrap(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Secret string `json:"secret"`
	}
	if !decode(w, r, &body) {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.bootstrapUsed || !g.cfg.Now().Before(g.bootstrapExpires) || len(body.Secret) != len(g.cfg.BootstrapSecret) || subtle.ConstantTimeCompare([]byte(body.Secret), []byte(g.cfg.BootstrapSecret)) != 1 {
		g.fail(w, 401, "bootstrap_denied")
		return
	}
	g.bootstrapUsed = true
	csrf, err := randomToken()
	if err != nil {
		g.fail(w, 500, "internal_error")
		return
	}
	tok, err := randomToken()
	if err != nil {
		g.fail(w, 500, "internal_error")
		return
	}
	g.sessions[digest(tok)] = session{Principal{Role: "operator", SourceAccess: true}, g.cfg.Now().Add(g.cfg.SessionTTL), csrf}
	http.SetCookie(w, &http.Cookie{Name: cookieName, Value: tok, Path: "/", HttpOnly: true, Secure: false, SameSite: http.SameSiteStrictMode, Expires: g.cfg.Now().Add(g.cfg.SessionTTL)})
	writeJSON(w, 200, map[string]string{"csrf_token": csrf})
}
func (g *Guard) sessionResponse(w http.ResponseWriter, r *http.Request) {
	p, ok, agent := g.authenticate(r)
	if !ok {
		writeJSON(w, 200, map[string]any{"authenticated": false})
		return
	}
	out := map[string]any{"authenticated": true, "role": p.principal.Role, "source_access": p.principal.SourceAccess}
	if !agent {
		out["csrf_token"] = p.csrf
	}
	writeJSON(w, 200, out)
}
func (g *Guard) authenticate(r *http.Request) (session, bool, bool) {
	cookies := r.Cookies()
	count := 0
	for _, c := range cookies {
		if c.Name == cookieName {
			count++
		}
	}
	bearer := r.Header.Get("Authorization")
	if count > 1 || (count > 0 && bearer != "") {
		return session{}, false, false
	}
	if count == 1 {
		c, _ := r.Cookie(cookieName)
		key := digest(c.Value)
		g.mu.Lock()
		s, ok := g.sessions[key]
		if ok && !g.cfg.Now().Before(s.expires) {
			delete(g.sessions, key)
			ok = false
		}
		g.mu.Unlock()
		if !ok {
			return session{}, false, false
		}
		return s, true, false
	}
	if strings.HasPrefix(bearer, "Bearer ") {
		v := strings.TrimPrefix(bearer, "Bearer ")
		if len(v) == len(g.cfg.AgentToken) && subtle.ConstantTimeCompare([]byte(v), []byte(g.cfg.AgentToken)) == 1 {
			return session{principal: Principal{Role: "agent", SourceAccess: g.cfg.AllowAgentSource}}, true, true
		}
	}
	return session{}, false, false
}
func agentRouteAllowed(path, method string, sourceAccess bool) bool {
	path = strings.TrimSuffix(path, "/")
	if strings.HasPrefix(path, "/api/v1/operator") {
		return false
	}
	if path == "/api/v1/artifacts/import" && method == http.MethodPost {
		return true
	}
	if path == "/api/v1/lab/preflight" && method == http.MethodPost {
		return true
	}
	if path == "/api/v1/jobs" && method == http.MethodPost {
		return true
	}
	parts := strings.Split(path, "/")
	if len(parts) >= 6 && parts[1] == "api" && parts[2] == "v1" && parts[3] == "jobs" && parts[4] != "" {
		if parts[5] == "cancel" {
			return len(parts) == 6 && method == http.MethodPost
		}
		if parts[5] == "artifacts" {
			if !sourceAccess || (method != http.MethodGet && method != http.MethodHead) {
				return false
			}
			for _, segment := range parts[6:] {
				if segment == "" || segment == "." || segment == ".." || strings.Contains(segment, "\\") {
					return false
				}
			}
			return true
		}
	}
	if path == "/api/v1/files/search" || strings.HasPrefix(path, "/api/v1/search/") {
		return sourceAccess && method == http.MethodPost
	}
	if isPathOrChild(path, "/api/v1/source") || isPathOrChild(path, "/source") || isPathOrChild(path, "/api/v1/files") {
		return sourceAccess && (method == http.MethodGet || method == http.MethodHead)
	}
	return method == http.MethodGet || method == http.MethodHead
}
func isPathOrChild(path, prefix string) bool {
	return path == prefix || strings.HasPrefix(path, prefix+"/")
}
func isMutation(m string) bool { return m != "GET" && m != "HEAD" && m != "OPTIONS" }
func decode(w http.ResponseWriter, r *http.Request, v any) bool {
	if r.Body == nil {
		return bad(w)
	}
	defer r.Body.Close()
	b, e := io.ReadAll(io.LimitReader(r.Body, maxBody+1))
	if e != nil || len(b) > maxBody {
		return bad(w)
	}
	d := json.NewDecoder(strings.NewReader(string(b)))
	d.DisallowUnknownFields()
	if d.Decode(v) != nil {
		return bad(w)
	}
	var extra any
	if d.Decode(&extra) != io.EOF {
		return bad(w)
	}
	return true
}
func bad(w http.ResponseWriter) bool                                 { writeError(w, 400, "invalid_request"); return false }
func (g *Guard) fail(w http.ResponseWriter, status int, code string) { writeError(w, status, code) }
func writeError(w http.ResponseWriter, status int, code string) {
	writeJSON(w, status, map[string]any{"error": map[string]string{"code": code, "message": "Request denied"}})
}
func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
func randomToken() (string, error) {
	b := make([]byte, 32)
	if _, e := rand.Read(b); e != nil {
		return "", e
	}
	return hex.EncodeToString(b), nil
}
func digest(s string) [32]byte { return sha256.Sum256([]byte(s)) }

// WriteCredential atomically creates a private credential file without following symlinks.
func WriteCredential(path, value string) error {
	if path == "" || value == "" {
		return errors.New("credential path and value are required")
	}
	dir := filepath.Dir(path)
	st, err := os.Lstat(dir)
	if err != nil || !st.IsDir() || st.Mode()&os.ModeSymlink != 0 {
		return errors.New("credential directory unavailable")
	}
	if st.Mode().Perm()&0077 != 0 {
		return errors.New("credential directory permissions are not private")
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return errors.New("credential file unavailable")
	}
	ok := false
	defer func() {
		_ = f.Close()
		if !ok {
			_ = os.Remove(path)
		}
	}()
	if _, err = f.WriteString(value + "\n"); err != nil {
		return errors.New("credential file unavailable")
	}
	if err = f.Sync(); err != nil {
		return errors.New("credential file unavailable")
	}
	ok = true
	return f.Close()
}
