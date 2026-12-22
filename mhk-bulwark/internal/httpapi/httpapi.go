// Package httpapi adapts the Bulwark service to HTTP. Handlers authenticate
// through access.Guard, translate JSON, and call the service; they implement
// no business rules of their own.
package httpapi

import (
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/access"
	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/model"
	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/service"
	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/webui"
)

const (
	maxJSONBody    = 1 << 20
	ssePollEvery   = 400 * time.Millisecond
	sseHeartbeat   = 15 * time.Second
	uploadMimeType = "application/octet-stream"
)

// Options configure the adapter.
type Options struct {
	// AgentToken is required when MCP is mounted. The mount accepts only this
	// bearer token and rejects cookies, so it can never be reached with the
	// operator's browser session.
	AgentToken string
	// ExpectedHost is the exact 127.0.0.1:PORT authority; required with MCP.
	ExpectedHost string
	// MCP optionally mounts a streamable-HTTP MCP handler at /mcp. It must be
	// built over the service with a restricted agent Actor.
	MCP http.Handler
	// Assets overrides the embedded dashboard handler (tests only).
	Assets http.Handler
}

type handler struct {
	svc *service.Service
}

// New builds the full HTTP surface: guarded /api/v1 routes, the embedded
// dashboard assets, and (optionally) a bearer-only /mcp mount. The caller owns
// the listener, which must be bound to 127.0.0.1.
func New(svc *service.Service, guard *access.Guard, opts Options) (http.Handler, error) {
	if svc == nil || guard == nil {
		return nil, errors.New("service and access guard are required")
	}
	if opts.MCP != nil && (opts.AgentToken == "" || opts.ExpectedHost == "") {
		return nil, errors.New("an agent token and the exact loopback host are required to mount MCP")
	}
	assets := opts.Assets
	if assets == nil {
		assets = webui.Handler()
	}
	h := &handler{svc: svc}
	api := http.NewServeMux()
	h.routes(api)
	api.HandleFunc("/api/", func(w http.ResponseWriter, r *http.Request) {
		writeError(w, &service.Error{Status: http.StatusNotFound, Code: "not_found", Message: "route not found"})
	})
	root := http.NewServeMux()
	root.Handle("/api/", api)
	root.HandleFunc("/source/", func(w http.ResponseWriter, r *http.Request) {
		writeError(w, &service.Error{Status: http.StatusNotFound, Code: "not_found", Message: "route not found"})
	})
	root.Handle("/", keepGuardCSP(assets))
	top := http.NewServeMux()
	if opts.MCP != nil {
		// The access guard only allows a fixed agent route set, so MCP is gated
		// here instead: exact host, no foreign origin, no cookie, bearer only.
		gate := mcpGate(opts.ExpectedHost, opts.AgentToken, opts.MCP)
		top.Handle("/mcp", gate)
		top.Handle("/mcp/", gate)
	}
	top.Handle("/", guard.Wrap(root))
	return top, nil
}

// mcpGate admits only requests for the exact loopback authority carrying the
// exact agent bearer token. Cookies are refused outright so the operator's
// browser session can never be replayed against MCP; there is no anonymous path.
func mcpGate(expectedHost, token string, next http.Handler) http.Handler {
	origin := "http://" + expectedHost
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host != expectedHost || (r.URL.IsAbs() && r.URL.Host != expectedHost) {
			writeError(w, &service.Error{Status: http.StatusBadRequest, Code: "invalid_host", Message: "Request denied"})
			return
		}
		if origins := r.Header.Values("Origin"); len(origins) > 1 || (len(origins) == 1 && origins[0] != origin) || r.Method == http.MethodOptions {
			writeError(w, &service.Error{Status: http.StatusForbidden, Code: "origin_denied", Message: "Request denied"})
			return
		}
		auth := r.Header.Values("Authorization")
		if len(auth) != 1 || r.Header.Get("Cookie") != "" || !strings.HasPrefix(auth[0], "Bearer ") {
			deny(w)
			return
		}
		v := strings.TrimPrefix(auth[0], "Bearer ")
		if len(v) != len(token) || subtle.ConstantTimeCompare([]byte(v), []byte(token)) != 1 {
			deny(w)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		next.ServeHTTP(w, r)
	})
}

func deny(w http.ResponseWriter) {
	w.Header().Set("WWW-Authenticate", `Bearer realm="bulwark-mcp"`)
	writeError(w, &service.Error{Status: http.StatusUnauthorized, Code: "unauthorized", Message: "Request denied"})
}

// cspWriter restores the access guard's Content-Security-Policy over the
// asset handler's own, so the stricter documented policy always applies.
type cspWriter struct {
	http.ResponseWriter
	csp  string
	done bool
}

func (c *cspWriter) apply() {
	if !c.done {
		c.done = true
		if c.csp != "" {
			c.ResponseWriter.Header().Set("Content-Security-Policy", c.csp)
		}
	}
}
func (c *cspWriter) WriteHeader(code int) { c.apply(); c.ResponseWriter.WriteHeader(code) }
func (c *cspWriter) Write(b []byte) (int, error) {
	c.apply()
	return c.ResponseWriter.Write(b)
}

func keepGuardCSP(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		next.ServeHTTP(&cspWriter{ResponseWriter: w, csp: w.Header().Get("Content-Security-Policy")}, r)
	})
}

func (h *handler) routes(m *http.ServeMux) {
	m.HandleFunc("GET /api/v1/health", h.health)
	m.HandleFunc("GET /api/v1/capabilities", h.capabilities)
	m.HandleFunc("POST /api/v1/artifacts", h.upload)
	m.HandleFunc("POST /api/v1/artifacts/import", h.importArtifact)
	m.HandleFunc("GET /api/v1/artifacts", h.artifacts)
	m.HandleFunc("GET /api/v1/artifacts/{id}", h.artifact)
	m.HandleFunc("POST /api/v1/jobs", h.createJob)
	m.HandleFunc("GET /api/v1/jobs", h.jobs)
	m.HandleFunc("GET /api/v1/jobs/{id}", h.job)
	m.HandleFunc("GET /api/v1/jobs/{id}/events", h.events)
	m.HandleFunc("POST /api/v1/jobs/{id}/cancel", h.cancel)
	m.HandleFunc("GET /api/v1/jobs/{id}/report", h.report)
	m.HandleFunc("GET /api/v1/jobs/{id}/baseline", h.baseline)
	m.HandleFunc("GET /api/v1/jobs/{id}/findings", h.findings)
	m.HandleFunc("GET /api/v1/jobs/{id}/artifacts", h.generatedFiles)
	m.HandleFunc("GET /api/v1/files/{id}", h.readFile)
	m.HandleFunc("POST /api/v1/files/search", h.searchFiles)
	m.HandleFunc("GET /api/v1/catalog", h.catalog)
	m.HandleFunc("GET /api/v1/catalog/{id}", h.catalogEntry)
	m.HandleFunc("GET /api/v1/scenarios", h.scenarios)
	m.HandleFunc("POST /api/v1/lab/preflight", h.preflight)
	m.HandleFunc("GET /api/v1/approvals", h.approvals)
	m.HandleFunc("POST /api/v1/operator/consents", h.consent)
	m.HandleFunc("GET /api/v1/tools/{name}/plan", h.toolPlan)
	m.HandleFunc("POST /api/v1/operator/tools/install", h.installTool)
	m.HandleFunc("GET /api/v1/tool-installations/{id}", h.installation)
	m.HandleFunc("POST /api/v1/operator/tool-installations/{id}/cancel", h.cancelInstallation)
	m.HandleFunc("GET /api/v1/operator/cleanup/preview", h.retentionPreview)
	m.HandleFunc("POST /api/v1/operator/cleanup/apply", h.retentionApply)
	m.HandleFunc("GET /api/v1/restorations", h.restorations)
	m.HandleFunc("POST /api/v1/operator/restorations/recover", h.recoverRestorations)
}

// ---- helpers ----

func actorOf(r *http.Request) (service.Actor, error) {
	p, ok := access.PrincipalFromContext(r.Context())
	if !ok {
		return service.Actor{}, &service.Error{Status: http.StatusUnauthorized, Code: "unauthorized", Message: "Request denied"}
	}
	return service.Actor{Role: service.Role(p.Role), SourceAccess: p.SourceAccess}, nil
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

type errorBody struct {
	Error struct {
		Code    string         `json:"code"`
		Message string         `json:"message"`
		Details map[string]any `json:"details,omitempty"`
	} `json:"error"`
}

func writeError(w http.ResponseWriter, err error) {
	e := service.AsError(err)
	var body errorBody
	body.Error.Code, body.Error.Message = e.Code, e.Message
	if len(e.Details) != 0 || e.Candidates != nil {
		body.Error.Details = make(map[string]any, len(e.Details)+1)
		for key, value := range e.Details {
			body.Error.Details[key] = value
		}
		if e.Candidates != nil {
			body.Error.Details["candidates"] = e.Candidates
		}
	}
	writeJSON(w, e.Status, body)
}

// decode reads one strict JSON object: bounded, known fields only, no trailing
// content, and an explicit JSON content type.
func decode(w http.ResponseWriter, r *http.Request, v any) bool {
	mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mt != "application/json" {
		writeError(w, &service.Error{Status: http.StatusBadRequest, Code: "invalid_request", Message: "application/json body is required"})
		return false
	}
	body := http.MaxBytesReader(w, r.Body, maxJSONBody)
	d := json.NewDecoder(body)
	d.DisallowUnknownFields()
	if err = d.Decode(v); err != nil {
		var tooBig *http.MaxBytesError
		if errors.As(err, &tooBig) {
			writeError(w, &service.Error{Status: http.StatusRequestEntityTooLarge, Code: "payload_too_large", Message: "request body is too large"})
		} else {
			writeError(w, &service.Error{Status: http.StatusBadRequest, Code: "invalid_request", Message: "request body is not valid"})
		}
		return false
	}
	var extra any
	if err = d.Decode(&extra); err != io.EOF {
		writeError(w, &service.Error{Status: http.StatusBadRequest, Code: "invalid_request", Message: "request body is not valid"})
		return false
	}
	return true
}

func selectedAPKHeader(value string) ([]string, error) {
	if value == "" {
		return nil, nil
	}
	if len(value) > 64*1024 {
		return nil, &service.Error{Status: http.StatusBadRequest, Code: "invalid_request", Message: "APK selection header is too large"}
	}
	decoded, err := base64.RawURLEncoding.DecodeString(value)
	if err != nil || len(decoded) > 48*1024 {
		return nil, &service.Error{Status: http.StatusBadRequest, Code: "invalid_request", Message: "APK selection header is invalid"}
	}
	var paths []string
	if err = json.Unmarshal(decoded, &paths); err != nil || len(paths) > 128 {
		return nil, &service.Error{Status: http.StatusBadRequest, Code: "invalid_request", Message: "APK selection header is invalid"}
	}
	return paths, nil
}
func pageRequest(r *http.Request) (model.PageRequest, error) {
	q := r.URL.Query()
	req := model.PageRequest{Cursor: q.Get("cursor")}
	if l := q.Get("limit"); l != "" {
		n, err := strconv.Atoi(l)
		if err != nil {
			return req, &service.Error{Status: http.StatusBadRequest, Code: "invalid_request", Message: "limit must be an integer"}
		}
		req.Limit = n
	}
	return req, nil
}

func intQuery(r *http.Request, name string) (int, error) {
	v := r.URL.Query().Get(name)
	if v == "" {
		return 0, nil
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		return 0, &service.Error{Status: http.StatusBadRequest, Code: "invalid_request", Message: name + " must be an integer"}
	}
	return n, nil
}

// ---- handlers ----

func (h *handler) health(w http.ResponseWriter, r *http.Request) {
	out, err := h.svc.Health(r.Context())
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

func (h *handler) capabilities(w http.ResponseWriter, r *http.Request) {
	out, err := h.svc.Capabilities(r.Context())
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

func (h *handler) upload(w http.ResponseWriter, r *http.Request) {
	actor, err := actorOf(r)
	if err != nil {
		writeError(w, err)
		return
	}
	if mt, _, perr := mime.ParseMediaType(r.Header.Get("Content-Type")); perr != nil || mt != uploadMimeType {
		writeError(w, &service.Error{Status: http.StatusBadRequest, Code: "invalid_request", Message: "application/octet-stream body is required"})
		return
	}
	headerValues := r.Header.Values("X-Bulwark-Selected-APKs")
	if len(headerValues) > 1 {
		writeError(w, &service.Error{Status: http.StatusBadRequest, Code: "invalid_request", Message: "APK selection header is invalid"})
		return
	}
	var selectionHeader string
	if len(headerValues) == 1 {
		selectionHeader = headerValues[0]
	}
	selected, err := selectedAPKHeader(selectionHeader)
	if err != nil {
		writeError(w, err)
		return
	}
	art, err := h.svc.Upload(r.Context(), actor, r.Body, r.Header.Get("X-Bulwark-Filename"), selected)
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, art)
}

func (h *handler) importArtifact(w http.ResponseWriter, r *http.Request) {
	actor, err := actorOf(r)
	if err != nil {
		writeError(w, err)
		return
	}
	var req service.ImportRequest
	if !decode(w, r, &req) {
		return
	}
	art, err := h.svc.Import(r.Context(), actor, req)
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, art)
}

func (h *handler) artifacts(w http.ResponseWriter, r *http.Request) {
	req, err := pageRequest(r)
	if err != nil {
		writeError(w, err)
		return
	}
	page, err := h.svc.Artifacts(req)
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, page)
}

func (h *handler) artifact(w http.ResponseWriter, r *http.Request) {
	a, err := h.svc.Artifact(r.PathValue("id"))
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, a)
}

func (h *handler) createJob(w http.ResponseWriter, r *http.Request) {
	actor, err := actorOf(r)
	if err != nil {
		writeError(w, err)
		return
	}
	var req model.JobRequest
	if !decode(w, r, &req) {
		return
	}
	job, err := h.svc.CreateJob(r.Context(), actor, req)
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusAccepted, job)
}

var jobStates = map[string]model.JobState{
	"queued": model.Queued, "waiting_for_consent": model.WaitingForConsent, "running": model.Running, "succeeded": model.Succeeded,
	"failed": model.Failed, "cancelling": model.Cancelling, "restoring": model.Restoring, "cancelled": model.Cancelled, "interrupted": model.Interrupted,
}

func (h *handler) jobs(w http.ResponseWriter, r *http.Request) {
	req, err := pageRequest(r)
	if err != nil {
		writeError(w, err)
		return
	}
	var state model.JobState
	if v := r.URL.Query().Get("state"); v != "" {
		s, ok := jobStates[v]
		if !ok {
			writeError(w, &service.Error{Status: http.StatusBadRequest, Code: "invalid_request", Message: "unknown job state"})
			return
		}
		state = s
	}
	page, err := h.svc.Jobs(req, state)
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, page)
}

func (h *handler) job(w http.ResponseWriter, r *http.Request) {
	j, err := h.svc.Job(r.PathValue("id"))
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, j)
}

func (h *handler) cancel(w http.ResponseWriter, r *http.Request) {
	actor, err := actorOf(r)
	if err != nil {
		writeError(w, err)
		return
	}
	j, err := h.svc.Cancel(actor, r.PathValue("id"))
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusAccepted, j)
}

// events streams job events as SSE. Event IDs are the persisted sequence, so
// Last-Event-ID resumes without gaps. The stream ends once the job is terminal
// and drained, or when the client or service goes away.
func (h *handler) events(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var last uint64
	if v := r.Header.Get("Last-Event-ID"); v != "" {
		n, err := strconv.ParseUint(v, 10, 64)
		if err != nil {
			writeError(w, &service.Error{Status: http.StatusBadRequest, Code: "invalid_request", Message: "invalid Last-Event-ID"})
			return
		}
		last = n
	}
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeError(w, &service.Error{Status: http.StatusInternalServerError, Code: "internal_error", Message: "streaming is unsupported"})
		return
	}
	events, err := h.svc.Events(id, last)
	if err != nil {
		writeError(w, err)
		return
	}
	w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)
	send := func(batch []model.JobEvent) bool {
		for _, e := range batch {
			b, merr := json.Marshal(e)
			if merr != nil {
				return false
			}
			if _, werr := io.WriteString(w, "id: "+strconv.FormatUint(e.Sequence, 10)+"\nevent: job\ndata: "+string(b)+"\n\n"); werr != nil {
				return false
			}
			last = e.Sequence
		}
		flusher.Flush()
		return true
	}
	if !send(events) {
		return
	}
	beat := time.NewTicker(sseHeartbeat)
	defer beat.Stop()
	poll := time.NewTicker(ssePollEvery)
	defer poll.Stop()
	for {
		job, jerr := h.svc.Job(id)
		if jerr != nil {
			return
		}
		if service.IsTerminal(job.State) {
			if tail, terr := h.svc.Events(id, last); terr == nil {
				_ = send(tail)
			}
			return
		}
		if health, herr := h.svc.Health(r.Context()); herr != nil || health.Status != "ok" {
			return
		}
		select {
		case <-r.Context().Done():
			return
		case <-beat.C:
			if _, werr := io.WriteString(w, ": keep-alive\n\n"); werr != nil {
				return
			}
			flusher.Flush()
		case <-poll.C:
			batch, berr := h.svc.Events(id, last)
			if berr != nil || !send(batch) {
				return
			}
		}
	}
}

func (h *handler) report(w http.ResponseWriter, r *http.Request) {
	format := r.URL.Query().Get("format")
	if format == "" || format == service.FormatJSON {
		rep, err := h.svc.Report(r.PathValue("id"))
		if err != nil {
			writeError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, rep)
		return
	}
	out, err := h.svc.ExportReport(r.PathValue("id"), format)
	if err != nil {
		writeError(w, err)
		return
	}
	w.Header().Set("Content-Type", out.ContentType)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Disposition", `attachment; filename="`+out.Filename+`"`)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(out.Data)
}

func (h *handler) baseline(w http.ResponseWriter, r *http.Request) {
	out, err := h.svc.Baseline(r.Context(), r.PathValue("id"))
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

func (h *handler) findings(w http.ResponseWriter, r *http.Request) {
	req, err := pageRequest(r)
	if err != nil {
		writeError(w, err)
		return
	}
	page, err := h.svc.Findings(r.PathValue("id"), req)
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, page)
}

func (h *handler) generatedFiles(w http.ResponseWriter, r *http.Request) {
	actor, err := actorOf(r)
	if err != nil {
		writeError(w, err)
		return
	}
	req, err := pageRequest(r)
	if err != nil {
		writeError(w, err)
		return
	}
	page, err := h.svc.GeneratedFiles(actor, r.PathValue("id"), req)
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, page)
}

func (h *handler) readFile(w http.ResponseWriter, r *http.Request) {
	actor, err := actorOf(r)
	if err != nil {
		writeError(w, err)
		return
	}
	start, err := intQuery(r, "start_line")
	if err != nil {
		writeError(w, err)
		return
	}
	max, err := intQuery(r, "max_lines")
	if err != nil {
		writeError(w, err)
		return
	}
	out, err := h.svc.ReadFile(r.Context(), actor, r.URL.Query().Get("job_id"), r.PathValue("id"), start, max)
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

func (h *handler) searchFiles(w http.ResponseWriter, r *http.Request) {
	actor, err := actorOf(r)
	if err != nil {
		writeError(w, err)
		return
	}
	var req service.SearchRequest
	if !decode(w, r, &req) {
		return
	}
	page, err := h.svc.SearchFiles(r.Context(), actor, req)
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, page)
}

func (h *handler) catalog(w http.ResponseWriter, r *http.Request) {
	c, err := h.svc.Catalog()
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"schema": c.Schema, "version": c.Version, "entries": c.Entries})
}

func (h *handler) catalogEntry(w http.ResponseWriter, r *http.Request) {
	e, err := h.svc.CatalogEntry(r.PathValue("id"))
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, e)
}

func (h *handler) scenarios(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"items": h.svc.Scenarios()})
}

func (h *handler) preflight(w http.ResponseWriter, r *http.Request) {
	actor, err := actorOf(r)
	if err != nil {
		writeError(w, err)
		return
	}
	var req service.PreflightRequest
	if !decode(w, r, &req) {
		return
	}
	out, err := h.svc.Preflight(r.Context(), actor, req)
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

func (h *handler) approvals(w http.ResponseWriter, r *http.Request) {
	req, err := pageRequest(r)
	if err != nil {
		writeError(w, err)
		return
	}
	page, err := h.svc.PendingApprovals(req)
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, page)
}

func (h *handler) consent(w http.ResponseWriter, r *http.Request) {
	actor, err := actorOf(r)
	if err != nil {
		writeError(w, err)
		return
	}
	var req service.ConsentRequest
	if !decode(w, r, &req) {
		return
	}
	res, err := h.svc.Consent(r.Context(), actor, req)
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, res.Consent)
}

func (h *handler) toolPlan(w http.ResponseWriter, r *http.Request) {
	plan, err := h.svc.ToolPlan(r.PathValue("name"))
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, plan)
}

func (h *handler) installTool(w http.ResponseWriter, r *http.Request) {
	actor, err := actorOf(r)
	if err != nil {
		writeError(w, err)
		return
	}
	var req struct {
		Tool string `json:"tool"`
	}
	if !decode(w, r, &req) {
		return
	}
	out, err := h.svc.InstallTool(r.Context(), actor, req.Tool)
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusAccepted, out)
}

func (h *handler) installation(w http.ResponseWriter, r *http.Request) {
	out, err := h.svc.Installation(r.PathValue("id"))
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

func (h *handler) cancelInstallation(w http.ResponseWriter, r *http.Request) {
	actor, err := actorOf(r)
	if err != nil {
		writeError(w, err)
		return
	}
	out, err := h.svc.CancelInstallation(actor, r.PathValue("id"))
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusAccepted, out)
}

func (h *handler) retentionPreview(w http.ResponseWriter, r *http.Request) {
	actor, err := actorOf(r)
	if err != nil {
		writeError(w, err)
		return
	}
	out, err := h.svc.CleanupPreview(actor)
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

func (h *handler) retentionApply(w http.ResponseWriter, r *http.Request) {
	actor, err := actorOf(r)
	if err != nil {
		writeError(w, err)
		return
	}
	var req struct {
		PlanID string `json:"plan_id"`
	}
	if !decode(w, r, &req) {
		return
	}
	out, err := h.svc.CleanupApply(r.Context(), actor, req.PlanID)
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

func (h *handler) restorations(w http.ResponseWriter, r *http.Request) {
	actor, err := actorOf(r)
	if err != nil {
		writeError(w, err)
		return
	}
	out, err := h.svc.Restorations(actor)
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": out})
}

func (h *handler) recoverRestorations(w http.ResponseWriter, r *http.Request) {
	actor, err := actorOf(r)
	if err != nil {
		writeError(w, err)
		return
	}
	out, err := h.svc.RecoverRestorations(r.Context(), actor)
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": out})
}
