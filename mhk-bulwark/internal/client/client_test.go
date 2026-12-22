package client

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/model"
)

func jobJSON(id string, state model.JobState) model.Job {
	return model.Job{Schema: model.JobSchema, ID: id, State: state, Request: model.JobRequest{Operation: model.Detect, ArtifactID: "art1"}}
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func newTestClient(t *testing.T, h http.Handler) *Client {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	c, err := New(srv.URL, strings.Repeat("a", 64))
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestParseLoopbackURLIsExact(t *testing.T) {
	good := []string{"http://127.0.0.1:8080", "http://127.0.0.1:1/"}
	bad := []string{
		"http://localhost:8080", "http://0.0.0.0:8080", "http://[::1]:8080", "https://127.0.0.1:8080",
		"http://user@127.0.0.1:8080", "http://127.0.0.1:8080/api", "http://127.0.0.1:8080/?x=1",
		"http://127.0.0.1:8080/#bootstrap=x", "http://127.0.0.1", "http://127.0.0.1:0", "http://127.0.0.1:99999",
		"http://127.0.0.1:080", "http://127.0.0.1.evil.test:80", "",
	}
	for _, g := range good {
		if _, err := ParseLoopbackURL(g); err != nil {
			t.Errorf("%q rejected: %v", g, err)
		}
	}
	for _, b := range bad {
		if _, err := ParseLoopbackURL(b); err == nil {
			t.Errorf("%q accepted", b)
		}
	}
}

func TestRedactRemovesSecretsButKeepsDiagnostics(t *testing.T) {
	hex := strings.Repeat("ab", 32)
	in := "Authorization: Bearer " + hex + " cookie bulwark_session=" + hex + " see http://127.0.0.1:9/#bootstrap=" + hex +
		" file /Users/someone/work/app.apk and C:\\Users\\x\\a.apk failed with exit 4"
	out := Redact(in)
	for _, leak := range []string{hex, "/Users/someone", "C:\\Users", "#bootstrap=ab"} {
		if strings.Contains(out, leak) {
			t.Errorf("leaked %q in %q", leak, out)
		}
	}
	if !strings.Contains(out, "failed with exit 4") {
		t.Errorf("diagnostic text lost: %q", out)
	}
}

func TestExitCodeClassification(t *testing.T) {
	cases := []struct {
		err  error
		want int
	}{
		{nil, ExitOK},
		{&APIError{Status: 401, Code: "unauthorized"}, ExitRefused},
		{&APIError{Status: 403, Code: "forbidden"}, ExitRefused},
		{&APIError{Status: 409, Code: "consent_scope_mismatch"}, ExitRefused},
		{&APIError{Status: 404, Code: "artifact_not_found"}, ExitArtifact},
		{&APIError{Status: 413, Code: "too_large"}, ExitArtifact},
		{&APIError{Status: 422, Code: "invalid_request"}, ExitUsage},
		{&APIError{Status: 404, Code: "job_not_found"}, ExitUsage},
		{&APIError{Status: 500, Code: "tool_failed"}, ExitToolchain},
		{&APIError{Status: 500, Code: "internal_error"}, ExitInternal},
		{Refusal("no human"), ExitRefused},
		{Usage("bad"), ExitUsage},
		{fmt.Errorf("wrapped: %w", ErrUnreachable), ExitInternal},
		{fmt.Errorf("wrapped: %w", ErrInvalidResponse), ExitInternal},
		{&ExitError{Code: 77, Err: errors.New("x")}, ExitInternal}, // outside the closed set
	}
	for _, c := range cases {
		if got := ExitCode(c.err); got != c.want {
			t.Errorf("%v: got %d want %d", c.err, got, c.want)
		}
	}
}

func TestJobExitNeverReportsIncompleteWorkAsSuccess(t *testing.T) {
	f := false
	bad := 77
	one := 1
	mk := func(s model.JobState, r *model.JobResult, e *model.JobError) model.Job {
		j := jobJSON("j1", s)
		j.Result, j.Error = r, e
		return j
	}
	cases := []struct {
		name string
		job  model.Job
		want int
	}{
		{"waiting is a refusal", mk(model.WaitingForConsent, nil, nil), ExitRefused},
		{"running is not complete", mk(model.Running, nil, nil), ExitInternal},
		{"restoring is not complete", mk(model.Restoring, nil, nil), ExitInternal},
		{"clean", mk(model.Succeeded, &model.JobResult{Outcome: model.NotDetected}, nil), ExitOK},
		{"policy failed", mk(model.Succeeded, &model.JobResult{Outcome: model.Observed, PolicyPassed: &f}, nil), ExitPolicyFailed},
		{"server exit code wins", mk(model.Succeeded, &model.JobResult{Outcome: model.Observed, ExitCode: &one}, nil), 1},
		{"invalid server exit code", mk(model.Succeeded, &model.JobResult{ExitCode: &bad}, nil), ExitInternal},
		{"analyzer error is never clean", mk(model.Succeeded, &model.JobResult{Outcome: model.Error}, nil), ExitToolchain},
		{"unavailable is never clean", mk(model.Succeeded, &model.JobResult{Outcome: model.Unavailable}, nil), ExitToolchain},
		{"succeeded without result", mk(model.Succeeded, nil, nil), ExitToolchain},
		{"failed tool", mk(model.Failed, nil, &model.JobError{Code: "tool_missing"}), ExitToolchain},
		{"failed artifact", mk(model.Failed, nil, &model.JobError{Code: "artifact_corrupt"}), ExitArtifact},
		{"failed internal", mk(model.Failed, nil, &model.JobError{Code: "internal_error"}), ExitInternal},
		{"failed unclassified", mk(model.Failed, nil, &model.JobError{Code: "whatever"}), ExitToolchain},
		{"cancelled", mk(model.Cancelled, nil, nil), ExitToolchain},
		{"interrupted", mk(model.Interrupted, nil, nil), ExitInternal},
	}
	for _, c := range cases {
		if got := JobExit(c.job); got != c.want {
			t.Errorf("%s: got %d want %d", c.name, got, c.want)
		}
	}
}

func TestUnknownJobStateIsInvalidNotCompleted(t *testing.T) {
	c := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, map[string]any{"schema": model.JobSchema, "job_id": "j1", "state": "done"})
	}))
	_, err := c.Job(context.Background(), "j1")
	if !errors.Is(err, ErrInvalidResponse) {
		t.Fatalf("got %v", err)
	}
}

func TestWaitJobStopsOnWaitingForConsentWithSameID(t *testing.T) {
	var calls atomic.Int32
	c := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := calls.Add(1)
		state := model.Running
		if n >= 2 {
			state = model.WaitingForConsent
		}
		writeJSON(w, 200, jobJSON("j1", state))
	}))
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	job, err := c.WaitJob(ctx, "j1", 100*time.Millisecond)
	if err != nil || job.ID != "j1" || job.State != model.WaitingForConsent {
		t.Fatalf("job=%+v err=%v", job, err)
	}
	if got := calls.Load(); got != 2 {
		t.Fatalf("polled %d times; must return immediately on waiting_for_consent", got)
	}
}

func TestWaitJobKeepsPollingThroughRestoringUntilTerminal(t *testing.T) {
	var calls atomic.Int32
	states := []model.JobState{model.Running, model.Cancelling, model.Restoring, model.Cancelled}
	c := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		i := int(calls.Add(1)) - 1
		if i >= len(states) {
			i = len(states) - 1
		}
		writeJSON(w, 200, jobJSON("j1", states[i]))
	}))
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	job, err := c.WaitJob(ctx, "j1", 100*time.Millisecond)
	if err != nil || job.State != model.Cancelled || calls.Load() != 4 {
		t.Fatalf("state=%s calls=%d err=%v", job.State, calls.Load(), err)
	}
}

func TestWrongJobIdentityIsInvalid(t *testing.T) {
	c := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, jobJSON("other", model.Queued))
	}))
	if _, err := c.Job(context.Background(), "j1"); !errors.Is(err, ErrInvalidResponse) {
		t.Fatalf("got %v", err)
	}
}

func TestRequestShapeBearerOriginAndNoRedirectFollowing(t *testing.T) {
	var gets, posts []http.Header
	var target atomic.Int32
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { target.Add(1) }))
	defer other.Close()
	c := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/api/v1/redirect":
			http.Redirect(w, r, other.URL, http.StatusFound)
		case r.Method == http.MethodGet:
			gets = append(gets, r.Header.Clone())
			writeJSON(w, 200, jobJSON("j1", model.Queued))
		default:
			posts = append(posts, r.Header.Clone())
			writeJSON(w, 202, jobJSON("j1", model.Queued))
		}
	}))
	ctx := context.Background()
	if _, err := c.Job(ctx, "j1"); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Cancel(ctx, "j1"); err != nil {
		t.Fatal(err)
	}
	if gets[0].Get("Authorization") != "Bearer "+strings.Repeat("a", 64) || gets[0].Get("Origin") != "" {
		t.Errorf("GET headers: %v", gets[0])
	}
	if posts[0].Get("Origin") != c.BaseURL() || posts[0].Get("Authorization") == "" {
		t.Errorf("POST headers: %v", posts[0])
	}
	// A redirect must be an invalid response; credentials never follow it.
	err := c.do(ctx, http.MethodGet, apiPrefix+"/redirect", nil, nil, nil)
	if !errors.Is(err, ErrInvalidResponse) || target.Load() != 0 {
		t.Fatalf("redirect err=%v followed=%d", err, target.Load())
	}
}

func TestIdentifiersCannotInjectPaths(t *testing.T) {
	var hits atomic.Int32
	c := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.Add(1) }))
	for _, id := range []string{"../x", "a/b", "a b", "", "-x", "a?b=c", strings.Repeat("a", 129)} {
		_, err := c.Job(context.Background(), id)
		if ExitCode(err) != ExitUsage {
			t.Errorf("%q: %v", id, err)
		}
	}
	if hits.Load() != 0 {
		t.Fatal("invalid identifiers reached the network")
	}
}

func TestAPIErrorDecodedAndRedacted(t *testing.T) {
	c := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 403, map[string]any{"error": map[string]any{"code": "forbidden", "message": "denied for /Users/me/x token=abc123"}})
	}))
	_, err := c.Job(context.Background(), "j1")
	var ae *APIError
	if !errors.As(err, &ae) || ae.Status != 403 || ae.Code != "forbidden" {
		t.Fatalf("err=%v", err)
	}
	if strings.Contains(err.Error(), "/Users/me") || strings.Contains(err.Error(), "abc123") || ExitCode(err) != ExitRefused {
		t.Fatalf("unredacted or misclassified: %v", err)
	}
}
func TestAPKSelectionCandidatesAboveLegacyLimitRemainComplete(t *testing.T) {
	candidates := make([]map[string]any, 150)
	for i := range candidates {
		candidates[i] = map[string]any{
			"path":     fmt.Sprintf("splits/config-%04d.apk", i),
			"sha256":   strings.Repeat("a", 64),
			"split_id": fmt.Sprintf("config-%04d", i),
			"module":   fmt.Sprintf("module-%04d", i),
			"abis":     []string{"arm64-v8a"},
			"base":     false,
		}
	}
	payload, err := json.Marshal(map[string]any{
		"error": map[string]any{"code": "apk_selection_required", "message": "select APK members", "details": map[string]any{"candidates": candidates}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(payload) <= 16<<10 || len(payload) >= 64<<10 {
		t.Fatalf("candidate fixture size %d does not exercise 16-64 KiB boundary", len(payload))
	}
	c := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusUnprocessableEntity)
		_, _ = w.Write(payload)
	}))
	_, err = c.Job(context.Background(), "j1")
	if err == nil || !strings.Contains(err.Error(), "config-0149.apk") || strings.Contains(err.Error(), "exceeds display limit") {
		t.Fatalf("candidate choices were lost or truncated: %v", err)
	}
}

func TestOversizedAPIErrorBodyFailsExplicitly(t *testing.T) {
	c := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusUnprocessableEntity)
		_, _ = io.WriteString(w, strings.Repeat("x", (128<<10)+1))
	}))
	_, err := c.Job(context.Background(), "j1")
	if err == nil || !errors.Is(err, ErrInvalidResponse) || !strings.Contains(err.Error(), "error response exceeds 128 KiB") {
		t.Fatalf("oversized API error was not rejected explicitly: %v", err)
	}
}

func TestOperatorBootstrapUsesCookieAndCSRFNeverBearer(t *testing.T) {
	var consent http.Header
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/bootstrap":
			var b struct{ Secret string }
			_ = json.NewDecoder(r.Body).Decode(&b)
			if b.Secret != "s3" || r.Header.Get("Origin") == "" {
				writeJSON(w, 401, map[string]any{"error": map[string]any{"code": "bootstrap_denied", "message": "no"}})
				return
			}
			http.SetCookie(w, &http.Cookie{Name: "bulwark_session", Value: "sess", Path: "/", HttpOnly: true})
			writeJSON(w, 200, map[string]string{"csrf_token": "csrf1"})
		case "/api/v1/operator/consents":
			consent = r.Header.Clone()
			if _, err := r.Cookie("bulwark_session"); err != nil {
				writeJSON(w, 401, map[string]any{"error": map[string]any{"code": "unauthorized", "message": "no"}})
				return
			}
			writeJSON(w, 200, model.Consent{ID: "c1"})
		}
	}))
	defer srv.Close()
	op, err := NewOperator(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err := op.Bootstrap(ctx, "wrong"); ExitCode(err) != ExitRefused {
		t.Fatalf("wrong secret: %v", err)
	}
	if err := op.Bootstrap(ctx, "s3"); err != nil {
		t.Fatal(err)
	}
	_, err = op.CreateConsent(ctx, ConsentRequest{AppID: "com.example", ArtifactSHA256: strings.Repeat("a", 64), Actions: []string{"detect"}, ExpiresAt: time.Now().Add(time.Minute), UsesRemaining: 1})
	if err != nil {
		t.Fatal(err)
	}
	if consent.Get("X-Bulwark-CSRF") != "csrf1" || consent.Get("Authorization") != "" || consent.Get("Origin") != op.BaseURL() {
		t.Fatalf("operator headers: %v", consent)
	}
	// An agent client must refuse to bootstrap (cookie+bearer is rejected by the service).
	ag, _ := New(srv.URL, strings.Repeat("a", 64))
	if err := ag.Bootstrap(ctx, "s3"); ExitCode(err) != ExitUsage {
		t.Fatalf("agent bootstrap: %v", err)
	}
}

func sse(w http.ResponseWriter, evs ...model.JobEvent) {
	w.Header().Set("Content-Type", "text/event-stream")
	for _, e := range evs {
		b, _ := json.Marshal(e)
		fmt.Fprintf(w, "id: %d\nevent: job\ndata: %s\n\n", e.Sequence, b)
	}
}

func TestEventsSkipsReplayEnforcesMonotonicAndBounds(t *testing.T) {
	ev := func(n uint64) model.JobEvent { return model.JobEvent{Sequence: n, JobID: "j1", Type: "progress"} }
	var lastID string
	mode := "ok"
	c := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		lastID = r.Header.Get("Last-Event-ID")
		switch mode {
		case "ok":
			sse(w, ev(1), ev(2), ev(3), ev(4))
		case "regress":
			sse(w, ev(3), ev(5), ev(4))
		case "foreign":
			e := ev(3)
			e.JobID = "other"
			sse(w, e)
		}
	}))
	ctx := context.Background()
	got, err := c.Events(ctx, "j1", 2, 1, time.Second)
	if err != nil || len(got) != 1 || got[0].Sequence != 3 || lastID != "2" {
		t.Fatalf("got=%v err=%v lastID=%q", got, err, lastID)
	}
	mode = "regress"
	if _, err := c.Events(ctx, "j1", 2, 10, time.Second); !errors.Is(err, ErrInvalidResponse) {
		t.Fatalf("non-monotonic accepted: %v", err)
	}
	mode = "foreign"
	if _, err := c.Events(ctx, "j1", 2, 10, time.Second); !errors.Is(err, ErrInvalidResponse) {
		t.Fatalf("foreign job event accepted: %v", err)
	}
}

func TestUnreachableServiceIsClassified(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	url := srv.URL
	srv.Close()
	c, _ := New(url, strings.Repeat("a", 64))
	if _, err := c.Health(context.Background()); !errors.Is(err, ErrUnreachable) {
		t.Fatalf("got %v", err)
	}
}

func TestSubmitJobValidatesLocallyBeforeNetwork(t *testing.T) {
	var hits atomic.Int32
	c := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.Add(1) }))
	_, err := c.SubmitJob(context.Background(), model.JobRequest{Operation: model.Diff, ArtifactID: "a"})
	if ExitCode(err) != ExitUsage || hits.Load() != 0 {
		t.Fatalf("err=%v hits=%d", err, hits.Load())
	}
}
