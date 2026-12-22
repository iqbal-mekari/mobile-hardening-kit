package httpapi_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/access"
	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/httpapi"
	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/lab"
	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/service"
)

const (
	host      = "127.0.0.1:4010"
	origin    = "http://" + host
	agentTok  = "test-agent-token-0123456789abcdef"
	bootstrap = "test-bootstrap-secret-0123456789"
)

type noLab struct{}

func (noLab) Scenarios() []lab.Scenario { return nil }
func (noLab) Preflight(context.Context, lab.Request) (lab.PreflightResult, error) {
	return lab.PreflightResult{}, errors.New("unused")
}
func (noLab) Run(context.Context, lab.Request) (lab.Result, error) {
	return lab.Result{}, errors.New("unused")
}
func (noLab) Recover(context.Context, lab.Hooks) ([]lab.Lease, error) { return nil, nil }

func newHandler(t *testing.T) http.Handler {
	return newHandlerWithManifest(t, "")
}

func newHandlerWithManifest(t *testing.T, manifest string) http.Handler {
	t.Helper()
	svc, err := service.New(service.Config{WorkspaceRoot: filepath.Join(t.TempDir(), "ws"), ToolManifest: manifest, LabBackend: noLab{}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = svc.Close(ctx)
	})
	guard, err := access.New(access.Config{ExpectedHost: host, AgentToken: agentTok, BootstrapSecret: bootstrap})
	if err != nil {
		t.Fatal(err)
	}
	assets := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Security-Policy", "default-src *; script-src 'unsafe-eval'")
		_, _ = w.Write([]byte("<html>dashboard</html>"))
	})
	mcp := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("mcp-ok")) })
	h, err := httpapi.New(svc, guard, httpapi.Options{AgentToken: agentTok, ExpectedHost: host, MCP: mcp, Assets: assets})
	if err != nil {
		t.Fatal(err)
	}
	return h
}

type session struct {
	cookie *http.Cookie
	csrf   string
}

func do(h http.Handler, method, path, body string, mutate func(*http.Request)) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Host = host
	if mutate != nil {
		mutate(req)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func operatorSession(t *testing.T, h http.Handler) session {
	t.Helper()
	rec := do(h, http.MethodPost, "/api/v1/bootstrap", `{"secret":"`+bootstrap+`"}`, func(r *http.Request) {
		r.Header.Set("Origin", origin)
		r.Header.Set("Content-Type", "application/json")
	})
	if rec.Code != 200 {
		t.Fatalf("bootstrap = %d %s", rec.Code, rec.Body.String())
	}
	var out struct {
		CSRF string `json:"csrf_token"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil || out.CSRF == "" || len(rec.Result().Cookies()) != 1 {
		t.Fatalf("bootstrap body = %s", rec.Body.String())
	}
	return session{cookie: rec.Result().Cookies()[0], csrf: out.CSRF}
}

func (s session) apply(r *http.Request) {
	r.AddCookie(s.cookie)
	r.Header.Set("Origin", origin)
	r.Header.Set("X-Bulwark-CSRF", s.csrf)
}

func asAgent(r *http.Request) { r.Header.Set("Authorization", "Bearer "+agentTok) }

func asJSON(next func(*http.Request)) func(*http.Request) {
	return func(r *http.Request) {
		r.Header.Set("Content-Type", "application/json")
		if next != nil {
			next(r)
		}
	}
}

func errCode(t *testing.T, rec *httptest.ResponseRecorder) string {
	t.Helper()
	var body struct {
		Error struct {
			Code    string `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil || body.Error.Code == "" {
		t.Fatalf("not an error document: %d %q", rec.Code, rec.Body.String())
	}
	return body.Error.Code
}

func TestHealthRequiresAuthenticationAndReportsRuntimeIdentity(t *testing.T) {
	h := newHandler(t)
	if rec := do(h, http.MethodGet, "/api/v1/health", "", nil); rec.Code != 401 {
		t.Fatalf("anonymous health = %d, want 401", rec.Code)
	}
	op := operatorSession(t, h)
	rec := do(h, http.MethodGet, "/api/v1/health", "", op.apply)
	var health service.Health
	if rec.Code != 200 || json.Unmarshal(rec.Body.Bytes(), &health) != nil {
		t.Fatalf("health = %d %s", rec.Code, rec.Body.String())
	}
	if health.Schema != service.HealthSchema || len(health.WorkspaceID) != 32 || health.InstanceID == "" || health.PID == 0 {
		t.Fatalf("health lacks runtime identity: %+v", health)
	}
	if strings.Contains(rec.Body.String(), "ws") && strings.Contains(rec.Body.String(), string(filepath.Separator)) {
		t.Fatalf("health leaks a filesystem path: %s", rec.Body.String())
	}
	if rec := do(h, http.MethodGet, "/api/v1/health", "", asAgent); rec.Code != 200 {
		t.Fatalf("agent health = %d", rec.Code)
	}
}

func TestOperatorMutationsNeedCSRFAndExactOrigin(t *testing.T) {
	h := newHandler(t)
	op := operatorSession(t, h)
	body := `{"tool":"jadx"}`
	noCSRF := func(r *http.Request) {
		r.AddCookie(op.cookie)
		r.Header.Set("Origin", origin)
		r.Header.Set("Content-Type", "application/json")
	}
	if rec := do(h, http.MethodPost, "/api/v1/operator/tools/install", body, noCSRF); rec.Code != 403 {
		t.Fatalf("missing CSRF = %d, want 403", rec.Code)
	}
	badOrigin := func(r *http.Request) {
		op.apply(r)
		r.Header.Set("Origin", "http://localhost:4010")
		r.Header.Set("Content-Type", "application/json")
	}
	if rec := do(h, http.MethodPost, "/api/v1/operator/tools/install", body, badOrigin); rec.Code != 403 {
		t.Fatalf("foreign origin = %d, want 403", rec.Code)
	}
	wrongHost := do(h, http.MethodGet, "/api/v1/health", "", func(r *http.Request) { op.apply(r); r.Host = "localhost:4010" })
	if wrongHost.Code != 400 {
		t.Fatalf("wrong host = %d, want 400", wrongHost.Code)
	}
}

func TestAgentRoleNeverReachesOperatorCapabilities(t *testing.T) {
	h := newHandler(t)
	for name, tc := range map[string]struct{ method, path, body string }{
		"consent":   {"POST", "/api/v1/operator/consents", `{}`},
		"install":   {"POST", "/api/v1/operator/tools/install", `{"tool":"jadx"}`},
		"retention": {"POST", "/api/v1/operator/retention/apply", `{"confirm":true}`},
		"recover":   {"POST", "/api/v1/operator/restorations/recover", `{}`},
		"upload":    {"POST", "/api/v1/artifacts", "x"},
	} {
		rec := do(h, tc.method, tc.path, tc.body, asJSON(asAgent))
		if rec.Code != 403 {
			t.Fatalf("%s: agent got %d, want 403", name, rec.Code)
		}
	}
	// Source surfaces stay closed to an agent unless trusted configuration enabled them.
	if rec := do(h, http.MethodGet, "/api/v1/jobs/"+strings.Repeat("a", 32)+"/artifacts", "", asAgent); rec.Code != 403 {
		t.Fatalf("agent generated-file tree = %d, want 403", rec.Code)
	}
	if rec := do(h, http.MethodPost, "/api/v1/files/search", `{"job_id":"x","query":"y"}`, asJSON(asAgent)); rec.Code != 403 {
		t.Fatalf("agent search = %d, want 403", rec.Code)
	}
	// An agent may submit a job, but it can only wait: unknown targets are refused and nothing is approved.
	rec := do(h, http.MethodPost, "/api/v1/jobs", `{"operation":"detect","artifact_id":"missing"}`, asJSON(asAgent))
	if rec.Code != 404 || errCode(t, rec) != "not_found" {
		t.Fatalf("agent job for unknown artifact = %d %s", rec.Code, rec.Body.String())
	}
}

func TestRequestBodiesAreStrictAndBounded(t *testing.T) {
	h := newHandler(t)
	op := operatorSession(t, h)
	post := func(path, body string, ctype string) *httptest.ResponseRecorder {
		return do(h, http.MethodPost, path, body, func(r *http.Request) {
			op.apply(r)
			if ctype != "" {
				r.Header.Set("Content-Type", ctype)
			}
		})
	}
	if rec := post("/api/v1/jobs", `{"operation":"detect","artifact_id":"a","shell":"rm -rf /"}`, "application/json"); rec.Code != 400 {
		t.Fatalf("unknown field = %d, want 400", rec.Code)
	}
	if rec := post("/api/v1/jobs", `{"operation":"detect"} {"x":1}`, "application/json"); rec.Code != 400 {
		t.Fatalf("trailing JSON = %d, want 400", rec.Code)
	}
	if rec := post("/api/v1/jobs", `{"operation":"detect"}`, "text/plain"); rec.Code != 400 {
		t.Fatalf("wrong content type = %d, want 400", rec.Code)
	}
	huge := `{"operation":"detect","artifact_id":"` + strings.Repeat("a", 2<<20) + `"}`
	if rec := post("/api/v1/jobs", huge, "application/json"); rec.Code != 413 {
		t.Fatalf("oversized body = %d, want 413", rec.Code)
	}
	if rec := post("/api/v1/jobs", `{"operation":"format-disk","artifact_id":"a"}`, "application/json"); rec.Code != 400 || errCode(t, rec) != "invalid_request" {
		t.Fatalf("unknown operation = %d %s", rec.Code, rec.Body.String())
	}
	if rec := do(h, http.MethodGet, "/api/v1/jobs?limit=abc", "", op.apply); rec.Code != 400 {
		t.Fatalf("non-numeric limit = %d, want 400", rec.Code)
	}
	if rec := do(h, http.MethodGet, "/api/v1/jobs?limit=9999", "", op.apply); rec.Code != 400 {
		t.Fatalf("oversized limit = %d, want 400", rec.Code)
	}
	if rec := do(h, http.MethodGet, "/api/v1/jobs?state=exploded", "", op.apply); rec.Code != 400 {
		t.Fatalf("unknown state = %d, want 400", rec.Code)
	}
	if rec := do(h, http.MethodGet, "/api/v1/jobs?cursor=forged", "", op.apply); rec.Code != 400 {
		t.Fatalf("forged cursor = %d, want 400", rec.Code)
	}
}

func TestUploadRejectsNonArtifactsWithoutLeakingPathsOrKeepingBytes(t *testing.T) {
	h := newHandler(t)
	op := operatorSession(t, h)
	up := func(ctype, body string) *httptest.ResponseRecorder {
		return do(h, http.MethodPost, "/api/v1/artifacts", body, func(r *http.Request) {
			op.apply(r)
			r.Header.Set("Content-Type", ctype)
			r.Header.Set("X-Bulwark-Filename", "../../etc/passwd.apk")
		})
	}
	if rec := up("application/json", "{}"); rec.Code != 400 {
		t.Fatalf("wrong upload type = %d, want 400", rec.Code)
	}
	rec := up("application/octet-stream", "this is not an app package")
	if rec.Code != 422 || errCode(t, rec) != "artifact_invalid" {
		t.Fatalf("invalid artifact = %d %s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "/") {
		t.Fatalf("error leaks path-like text: %s", rec.Body.String())
	}
	list := do(h, http.MethodGet, "/api/v1/artifacts", "", op.apply)
	var page struct {
		Items []json.RawMessage `json:"items"`
	}
	if list.Code != 200 || json.Unmarshal(list.Body.Bytes(), &page) != nil || page.Items == nil || len(page.Items) != 0 {
		t.Fatalf("failed upload is visible: %d %s", list.Code, list.Body.String())
	}
}

func TestMCPMountIsBearerOnlyAndNeverCookieReachable(t *testing.T) {
	h := newHandler(t)
	op := operatorSession(t, h)
	if rec := do(h, http.MethodPost, "/mcp", "{}", nil); rec.Code != 401 {
		t.Fatalf("anonymous MCP = %d, want 401", rec.Code)
	}
	if rec := do(h, http.MethodPost, "/mcp", "{}", func(r *http.Request) { r.AddCookie(op.cookie) }); rec.Code != 401 {
		t.Fatalf("cookie-authenticated MCP = %d, want 401", rec.Code)
	}
	both := func(r *http.Request) { asAgent(r); r.AddCookie(op.cookie) }
	if rec := do(h, http.MethodPost, "/mcp", "{}", both); rec.Code != 401 {
		t.Fatalf("cookie+bearer MCP = %d, want 401", rec.Code)
	}
	if rec := do(h, http.MethodPost, "/mcp", "{}", func(r *http.Request) { r.Header.Set("Authorization", "Bearer wrong-token-000000000000000000000") }); rec.Code != 401 {
		t.Fatalf("wrong token MCP = %d, want 401", rec.Code)
	}
	if rec := do(h, http.MethodPost, "/mcp/", "{}", asAgent); rec.Code != 200 || rec.Body.String() != "mcp-ok" {
		t.Fatalf("bearer MCP = %d %q", rec.Code, rec.Body.String())
	}
	if rec := do(h, http.MethodPost, "/mcp", "{}", func(r *http.Request) { asAgent(r); r.Header.Set("Origin", "http://evil.example") }); rec.Code != 403 {
		t.Fatalf("foreign-origin MCP = %d, want 403", rec.Code)
	}
}

func TestEmbeddedDashboardIsServedWithGuardedRoutes(t *testing.T) {
	h := newHandler(t)
	rec := do(h, http.MethodGet, "/", "", nil)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "dashboard") {
		t.Fatalf("index = %d %q", rec.Code, rec.Body.String())
	}
	if rec := do(h, http.MethodGet, "/source/anything", "", nil); rec.Code != 401 {
		t.Fatalf("anonymous /source = %d, want 401", rec.Code)
	}
	op := operatorSession(t, h)
	if rec := do(h, http.MethodGet, "/source/anything", "", op.apply); rec.Code != 404 {
		t.Fatalf("/source must not serve arbitrary content: %d", rec.Code)
	}
	unknown := do(h, http.MethodGet, "/api/v1/does-not-exist", "", op.apply)
	if unknown.Code != 404 || errCode(t, unknown) != "not_found" {
		t.Fatalf("unknown api route = %d %s", unknown.Code, unknown.Body.String())
	}
}

func TestEventsForUnknownJobFailBeforeStreaming(t *testing.T) {
	h := newHandler(t)
	op := operatorSession(t, h)
	rec := do(h, http.MethodGet, "/api/v1/jobs/"+strings.Repeat("b", 32)+"/events", "", op.apply)
	if rec.Code != 404 || !strings.HasPrefix(rec.Header().Get("Content-Type"), "application/json") {
		t.Fatalf("events for unknown job = %d %q", rec.Code, rec.Header().Get("Content-Type"))
	}
	bad := do(h, http.MethodGet, "/api/v1/jobs/"+strings.Repeat("b", 32)+"/events", "", func(r *http.Request) { op.apply(r); r.Header.Set("Last-Event-ID", "-1") })
	if bad.Code != 400 {
		t.Fatalf("forged Last-Event-ID = %d, want 400", bad.Code)
	}
}

func TestToolPlanAndInstallFailClosedForExplicitMissingManifest(t *testing.T) {
	manifest := filepath.Join(t.TempDir(), "missing-pins.json")
	h := newHandlerWithManifest(t, manifest)
	op := operatorSession(t, h)
	if rec := do(h, http.MethodGet, "/api/v1/tools/jadx/plan", "", op.apply); rec.Code != 422 || errCode(t, rec) != "tool_manifest_unavailable" {
		t.Fatalf("plan with explicit missing manifest = %d %s", rec.Code, rec.Body.String())
	}
	rec := do(h, http.MethodPost, "/api/v1/operator/tools/install", `{"tool":"jadx"}`, asJSON(op.apply))
	if rec.Code != 422 || errCode(t, rec) != "tool_manifest_unavailable" {
		t.Fatalf("install with explicit missing manifest = %d (must fail before mutation)", rec.Code)
	}
	if rec := do(h, http.MethodGet, "/api/v1/tools/Bad%20Name/plan", "", op.apply); rec.Code != 404 {
		t.Fatalf("path-shaped tool name = %d, want 404", rec.Code)
	}
}
