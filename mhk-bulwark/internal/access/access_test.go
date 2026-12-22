package access

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func setup(t *testing.T) (*Guard, *time.Time) {
	t.Helper()
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	g, err := New(Config{ExpectedHost: "127.0.0.1:8080", AgentToken: "agent-secret", BootstrapSecret: "one-use-secret", Now: func() time.Time { return now }, BootstrapTTL: time.Minute, SessionTTL: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	return g, &now
}
func request(g *Guard, method, path string, body string, headers map[string]string, cookies ...*http.Cookie) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, "http://127.0.0.1:8080"+path, strings.NewReader(body))
	r.Host = "127.0.0.1:8080"
	for k, v := range headers {
		r.Header.Set(k, v)
	}
	for _, c := range cookies {
		r.AddCookie(c)
	}
	w := httptest.NewRecorder()
	g.Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if p, ok := PrincipalFromContext(r.Context()); ok {
			w.Header().Set("X-Test-Role", p.Role)
		}
		w.WriteHeader(204)
	})).ServeHTTP(w, r)
	return w
}
func bootstrap(t *testing.T, g *Guard) (*http.Cookie, string) {
	t.Helper()
	w := request(g, "POST", "/api/v1/bootstrap", `{"secret":"one-use-secret"}`, map[string]string{"Origin": "http://127.0.0.1:8080", "Content-Type": "application/json"})
	if w.Code != 200 {
		t.Fatalf("bootstrap: %d %s", w.Code, w.Body.String())
	}
	var out struct {
		CSRF string `json:"csrf_token"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil || out.CSRF == "" {
		t.Fatalf("csrf response: %v", err)
	}
	return w.Result().Cookies()[0], out.CSRF
}
func TestBootstrapSessionAndOneUse(t *testing.T) {
	g, _ := setup(t)
	cookie, csrf := bootstrap(t, g)
	if cookie.HttpOnly == false || cookie.SameSite != http.SameSiteStrictMode || cookie.Secure {
		t.Fatal("loopback cookie flags incorrect")
	}
	w := request(g, "POST", "/api/v1/bootstrap", `{"secret":"one-use-secret"}`, map[string]string{"Origin": "http://127.0.0.1:8080"})
	if w.Code != 401 {
		t.Fatalf("replay status %d", w.Code)
	}
	w = request(g, "GET", "/api/v1/session", "", nil, cookie)
	if !strings.Contains(w.Body.String(), `"role":"operator"`) || !strings.Contains(w.Body.String(), csrf) {
		t.Fatalf("session %s", w.Body.String())
	}
}
func TestBootstrapExpiryAndStrictJSON(t *testing.T) {
	g, now := setup(t)
	*now = now.Add(2 * time.Minute)
	w := request(g, "POST", "/api/v1/bootstrap", `{"secret":"one-use-secret"}`, map[string]string{"Origin": "http://127.0.0.1:8080"})
	if w.Code != 401 {
		t.Fatalf("expired bootstrap %d", w.Code)
	}
	g, _ = setup(t)
	w = request(g, "POST", "/api/v1/bootstrap", `{"secret":"one-use-secret","path":"/private"}`, map[string]string{"Origin": "http://127.0.0.1:8080"})
	if w.Code != 400 || strings.Contains(w.Body.String(), "private") {
		t.Fatalf("strict error %d %s", w.Code, w.Body.String())
	}
}
func TestCSRFAndOrigin(t *testing.T) {
	g, _ := setup(t)
	c, csrf := bootstrap(t, g)
	headers := map[string]string{"Origin": "http://127.0.0.1:8080"}
	if w := request(g, "POST", "/api/v1/jobs", "{}", headers, c); w.Code != 403 {
		t.Fatalf("missing csrf %d", w.Code)
	}
	headers["X-Bulwark-CSRF"] = csrf
	if w := request(g, "POST", "/api/v1/jobs", "{}", headers, c); w.Code != 204 {
		t.Fatalf("valid csrf %d", w.Code)
	}
	headers["Origin"] = "null"
	if w := request(g, "POST", "/api/v1/jobs", "{}", headers, c); w.Code != 403 {
		t.Fatalf("null origin %d", w.Code)
	}
}
func TestAgentRoleSourceAndAmbiguousAuth(t *testing.T) {
	g, _ := setup(t)
	good := map[string]string{"Authorization": "Bearer agent-secret"}
	for _, path := range []string{"/api/v1/operator/consents", "/api/v1/source/abc", "/api/v1/files/id", "/api/v1/files/search", "/api/v1/jobs/id/artifacts"} {
		if w := request(g, "GET", path, "", good); w.Code != 403 {
			t.Errorf("agent %s status %d", path, w.Code)
		}
	}
	if w := request(g, "POST", "/api/v1/files/search", `{}`, good); w.Code != 403 {
		t.Errorf("agent source search without configuration: %d", w.Code)
	}
	w := request(g, "GET", "/api/v1/jobs/id/report", "", good)
	if w.Code != 204 || w.Header().Get("X-Test-Role") != "agent" {
		t.Fatalf("agent report %d", w.Code)
	}
	if w := request(g, "GET", "/api/v1/jobs/id/artifacts/generated/file.txt", "", good); w.Code != 403 {
		t.Errorf("agent artifact file without source configuration: %d", w.Code)
	}
	c, _ := bootstrap(t, g)
	w = request(g, "GET", "/api/v1/jobs/id/report", "", good, c)
	if w.Code != 401 {
		t.Fatalf("ambiguous auth %d", w.Code)
	}
}
func TestHostOriginAndAbsoluteForm(t *testing.T) {
	g, _ := setup(t)
	for _, tc := range []struct {
		host, origin string
		absolute     bool
	}{{"attacker.test:8080", "", false}, {"127.0.0.1:8080", "null", false}, {"127.0.0.1:8080", "http://localhost:8080", false}, {"127.0.0.1:8080", "", true}} {
		r := httptest.NewRequest("GET", "/api/v1/session", nil)
		r.Host = tc.host
		if tc.origin != "" {
			r.Header.Set("Origin", tc.origin)
		}
		if tc.absolute {
			r.URL = &url.URL{Scheme: "http", Host: "evil.test", Path: "/api/v1/session"}
		}
		w := httptest.NewRecorder()
		g.Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) })).ServeHTTP(w, r)
		if w.Code < 400 {
			t.Errorf("accepted host/origin case: %d", w.Code)
		}
	}
}
func TestCredentialFilePrivateAndNoSymlink(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "credential")
	if err := WriteCredential(path, "secret"); err != nil {
		t.Fatal(err)
	}
	st, err := os.Stat(path)
	if err != nil || st.Mode().Perm() != 0600 {
		t.Fatalf("mode %v %v", st, err)
	}
	if err := WriteCredential(path, "replace"); err == nil {
		t.Fatal("overwrote credential")
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	if err := WriteCredential(link, "secret"); err == nil {
		t.Fatal("followed symlink")
	}
}
func TestAgentJobSubmissionCancellationAndOperatorDenials(t *testing.T) {
	g, _ := setup(t)
	headers := map[string]string{"Authorization": "Bearer agent-secret"}
	for _, route := range []string{"/api/v1/jobs", "/api/v1/jobs/job-1/cancel"} {
		if w := request(g, "POST", route, `{}`, headers); w.Code != 204 || w.Header().Get("X-Test-Role") != "agent" {
			t.Errorf("agent route %s: %d", route, w.Code)
		}
	}
	for _, route := range []string{"/api/v1/operator/consents", "/api/v1/operator/tools/install", "/api/v1/operator/scope"} {
		if w := request(g, "POST", route, `{}`, headers); w.Code != 403 {
			t.Errorf("operator route %s: %d", route, w.Code)
		}
	}
	if w := request(g, "POST", "/api/v1/jobs/job-1/cancel", `{}`, map[string]string{"Authorization": "Bearer agent-secret", "Origin": "http://attacker.test"}); w.Code != 403 {
		t.Fatalf("cross-origin agent cancel: %d", w.Code)
	}
}

func TestAgentSourceAccessConfig(t *testing.T) {
	g, err := New(Config{ExpectedHost: "127.0.0.1:8080", AgentToken: "agent-secret", BootstrapSecret: "one-use-secret", AllowAgentSource: true})
	if err != nil {
		t.Fatal(err)
	}
	headers := map[string]string{"Authorization": "Bearer agent-secret"}
	for _, route := range []struct {
		method string
		path   string
	}{{"GET", "/api/v1/source/file"}, {"GET", "/api/v1/files/file"}, {"POST", "/api/v1/files/search"}} {
		w := request(g, route.method, route.path, `{}`, headers)
		if w.Code != 204 || w.Header().Get("X-Test-Role") != "agent" {
			t.Errorf("configured source route %s: %d", route.path, w.Code)
		}
	}
	if w := request(g, "GET", "/api/v1/jobs/job-1/artifacts", "", headers); w.Code != 204 || w.Header().Get("X-Test-Role") != "agent" {
		t.Fatalf("configured artifact index: %d", w.Code)
	}
	if w := request(g, "POST", "/api/v1/jobs/job-1/artifacts", `{}`, headers); w.Code != 403 {
		t.Fatalf("artifact mutation: %d", w.Code)
	}
	if w := request(g, "GET", "/api/v1/jobs/job-1/artifacts/generated/file.txt", "", headers); w.Code != 204 || w.Header().Get("X-Test-Role") != "agent" {
		t.Fatalf("configured artifact file: %d", w.Code)
	}
	if w := request(g, "GET", "/api/v1/operator/consents", "", headers); w.Code != 403 {
		t.Fatalf("operator route: %d", w.Code)
	}
}
func TestSessionExpiry(t *testing.T) {
	g, now := setup(t)
	cookie, _ := bootstrap(t, g)
	*now = now.Add(time.Hour)
	w := request(g, "GET", "/api/v1/jobs/id/report", "", nil, cookie)
	if w.Code != 401 {
		t.Fatalf("expired session status %d", w.Code)
	}
}
