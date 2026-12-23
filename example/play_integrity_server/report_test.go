package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const testPackage = "com.test.app"

// fakeClock is safe for concurrent use because handlers read it in parallel.
type fakeClock struct{ millis atomic.Int64 }

func (c *fakeClock) now() time.Time          { return time.UnixMilli(c.millis.Load()) }
func (c *fakeClock) advance(d time.Duration) { c.millis.Add(d.Milliseconds()) }

// reportFixture runs the real routes with an injected token decoder.
type reportFixture struct {
	t       *testing.T
	clock   *fakeClock
	mux     *http.ServeMux
	decodes atomic.Int64
	token   *payload
	err     error
}

func newReportFixture(t *testing.T) *reportFixture {
	f := &reportFixture{t: t, clock: &fakeClock{}}
	f.clock.millis.Store(time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC).UnixMilli())
	f.mux = newMux(handler{packageName: testPackage, now: f.clock.now, decode: func(context.Context, string) (*decoded, error) {
		f.decodes.Add(1)
		return &decoded{TokenPayloadExternal: f.token}, f.err
	}})
	return f
}

func (f *reportFixture) post(path string, body []byte) *httptest.ResponseRecorder {
	rr := httptest.NewRecorder()
	f.mux.ServeHTTP(rr, httptest.NewRequest(http.MethodPost, path, bytes.NewReader(body)))
	return rr
}

func (f *reportFixture) challenge() string {
	f.t.Helper()
	rr := f.post("/challenge", nil)
	var got challengeResponse
	if err := json.Unmarshal(rr.Body.Bytes(), &got); err != nil || rr.Code != 200 || got.ExpiresInSeconds != 120 {
		f.t.Fatalf("challenge status=%d body=%s", rr.Code, rr.Body)
	}
	return got.Challenge
}

// bind makes the decoder return a clean token for this exact payload.
func (f *reportFixture) bind(raw string) {
	hash := sha256.Sum256([]byte(raw))
	f.token = goodPayload(testPackage, f.clock.now(), base64.RawURLEncoding.EncodeToString(hash[:]))
	f.token.EnvironmentDetails = json.RawMessage(cleanEnvironment)
}

func (f *reportFixture) report(raw string) *httptest.ResponseRecorder {
	body, _ := json.Marshal(reportRequest{Payload: raw, IntegrityToken: "opaque-token"})
	return f.post("/report", body)
}

const cleanEnvironment = `{"appAccessRiskVerdict":{"appsDetected":["KNOWN_INSTALLED"]},"playProtectVerdict":"NO_ISSUES"}`

func reportMap(challenge string) map[string]any {
	checks := []any{}
	for _, id := range reportCheckIDs {
		outcome, reason := "not_detected", "none_found"
		if strings.HasPrefix(id, "ios.") {
			outcome, reason = "unsupported", "platform"
		}
		checks = append(checks, map[string]any{"id": id, "outcome": outcome, "reason": reason, "evidence": map[string]any{}})
	}
	return map[string]any{"schema": reportSchema, "observedAt": "2026-12-23T12:00:00.000Z", "signals": []any{}, "checks": checks, "challenge": challenge}
}

func encode(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

func expectError(t *testing.T, rr *httptest.ResponseRecorder, status int, code string) {
	t.Helper()
	var got response
	_ = json.Unmarshal(rr.Body.Bytes(), &got)
	if rr.Code != status || got.Error == nil || got.Error.Code != code {
		t.Fatalf("status=%d body=%s want %d %s", rr.Code, rr.Body, status, code)
	}
}

func TestChallengeIsRandomAndMatchesContract(t *testing.T) {
	f := newReportFixture(t)
	a, b := f.challenge(), f.challenge()
	if a == b || !challengePattern.MatchString(a) || !challengePattern.MatchString(b) {
		t.Fatalf("challenges %q and %q", a, b)
	}
	rr := httptest.NewRecorder()
	f.mux.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/challenge", nil))
	expectError(t, rr, 405, "method_not_allowed")
}

func TestChallengeStoreIsBoundedAndRecovers(t *testing.T) {
	clock := &fakeClock{}
	store := newChallengeStore(clock.now, 2)
	first, ok, _ := store.issue()
	if _, second, _ := store.issue(); !ok || !second {
		t.Fatal("store refused a challenge below capacity")
	}
	rr := httptest.NewRecorder()
	store.ServeHTTP(rr, httptest.NewRequest(http.MethodPost, "/challenge", nil))
	expectError(t, rr, 503, "challenge_capacity")
	if !store.consume(first) {
		t.Fatal("a full store dropped an issued challenge")
	}
	if _, ok, _ := store.issue(); !ok {
		t.Fatal("consuming did not free capacity")
	}
	clock.advance(challengeTTL)
	if _, ok, _ := store.issue(); !ok || store.order.Len() != 1 || len(store.byValue) != 1 {
		t.Fatal("expired challenges were not removed")
	}
}

func TestReportValidFlowThenReuse(t *testing.T) {
	f := newReportFixture(t)
	raw := encode(reportMap(f.challenge()))
	f.bind(raw)
	rr := f.report(raw)
	var got reportResponse
	if err := json.Unmarshal(rr.Body.Bytes(), &got); err != nil || rr.Code != 200 {
		t.Fatalf("status=%d body=%s", rr.Code, rr.Body)
	}
	if got.Verification != "verified" || got.Action != actionAllow || len(got.Reasons) != 0 || got.PlayDialog != nil {
		t.Fatalf("clean report gave %+v", got)
	}
	expectError(t, f.report(raw), 401, "challenge_invalid")
	if f.decodes.Load() != 1 {
		t.Fatalf("a replay reached the token decoder: %d calls", f.decodes.Load())
	}
}

func TestReportConcurrentReuseHasOneWinner(t *testing.T) {
	f := newReportFixture(t)
	raw := encode(reportMap(f.challenge()))
	f.bind(raw)
	const callers = 32
	codes := make([]int, callers)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := range codes {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			codes[i] = f.report(raw).Code
		}()
	}
	close(start)
	wg.Wait()
	verified := 0
	for _, code := range codes {
		if code == 200 {
			verified++
		} else if code != 401 {
			t.Fatalf("unexpected status %d", code)
		}
	}
	if verified != 1 || f.decodes.Load() != 1 {
		t.Fatalf("verified=%d decodes=%d", verified, f.decodes.Load())
	}
}

func TestReportRejectsExpiredAndUnknownChallenges(t *testing.T) {
	f := newReportFixture(t)
	raw := encode(reportMap(f.challenge()))
	f.clock.advance(challengeTTL)
	f.bind(raw)
	expectError(t, f.report(raw), 401, "challenge_invalid")
	unknown := encode(reportMap(strings.Repeat("A", 43)))
	f.bind(unknown)
	expectError(t, f.report(unknown), 401, "challenge_invalid")
	if f.decodes.Load() != 0 {
		t.Fatal("an invalid challenge reached the token decoder")
	}
}

func TestReportRejectsUnboundTokens(t *testing.T) {
	cases := map[string]func(*reportFixture){
		"stale token": func(f *reportFixture) {
			f.token.RequestDetails.TimestampMillis = formatMillis(f.clock.now().Add(-maxAge - time.Second))
		},
		"wrong package":     func(f *reportFixture) { f.token.RequestDetails.RequestPackageName = "wrong.package" },
		"wrong app package": func(f *reportFixture) { f.token.AppIntegrity.PackageName = "wrong.package" },
		"no hash":           func(f *reportFixture) { f.token.RequestDetails.RequestHash = "" },
		"no token payload":  func(f *reportFixture) { f.token = nil },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			f := newReportFixture(t)
			raw := encode(reportMap(f.challenge()))
			f.bind(raw)
			mutate(f)
			expectError(t, f.report(raw), 401, "verification_invalid")
			f.bind(raw)
			expectError(t, f.report(raw), 401, "challenge_invalid")
		})
	}
}

func TestReportRejectsChangedPayload(t *testing.T) {
	for name, change := range map[string]func(string) string{
		"other finding": func(s string) string { return strings.Replace(s, `"not_detected"`, `"observed"`, 1) },
		"whitespace":    func(s string) string { return s + " " },
	} {
		t.Run(name, func(t *testing.T) {
			f := newReportFixture(t)
			raw := encode(reportMap(f.challenge()))
			f.bind(raw)
			expectError(t, f.report(change(raw)), 401, "verification_invalid")
		})
	}
}

func TestReportDecoderFailureSpendsTheChallenge(t *testing.T) {
	f := newReportFixture(t)
	raw := encode(reportMap(f.challenge()))
	f.err = errors.New("upstream")
	expectError(t, f.report(raw), 502, "verification_unavailable")
	f.err = nil
	f.bind(raw)
	expectError(t, f.report(raw), 401, "challenge_invalid")
}

func TestReportRejectsMalformedPayloadsWithoutSpendingTheChallenge(t *testing.T) {
	f := newReportFixture(t)
	challenge := f.challenge()
	edit := func(change func(map[string]any)) string {
		m := reportMap(challenge)
		change(m)
		return encode(m)
	}
	check := func(m map[string]any, i int) map[string]any { return m["checks"].([]any)[i].(map[string]any) }
	signal := func(name string) map[string]any {
		return map[string]any{"type": name, "observedAt": "2026-12-23T12:00:00Z", "metadata": map[string]any{}}
	}
	nested := func(levels int) any {
		var v any = map[string]any{}
		for range levels {
			v = map[string]any{"x": v}
		}
		return v
	}
	valid := encode(reportMap(challenge))
	cases := map[string]string{
		"empty":             "",
		"not JSON":          "{",
		"trailing data":     valid + "{}",
		"not an object":     "[]",
		"duplicate key":     strings.Replace(valid, `"schema":`, `"schema":"x","schema":`, 1),
		"key case":          strings.Replace(valid, `"schema"`, `"Schema"`, 1),
		"oversized":         valid + strings.Repeat(" ", maxPayloadBytes),
		"extra key":         edit(func(m map[string]any) { m["payload"] = "x" }),
		"schema":            edit(func(m map[string]any) { m["schema"] = "mhk/integrity-report@2" }),
		"local time":        edit(func(m map[string]any) { m["observedAt"] = "2026-12-23T12:00:00+07:00" }),
		"no challenge":      edit(func(m map[string]any) { delete(m, "challenge") }),
		"bad challenge":     edit(func(m map[string]any) { m["challenge"] = "short" }),
		"null challenge":    edit(func(m map[string]any) { m["challenge"] = nil }),
		"unknown signal":    edit(func(m map[string]any) { m["signals"] = []any{signal("nope")} }),
		"duplicate signal":  edit(func(m map[string]any) { m["signals"] = []any{signal("root"), signal("root")} }),
		"missing check":     edit(func(m map[string]any) { m["checks"] = m["checks"].([]any)[1:] }),
		"wrong check order": edit(func(m map[string]any) { check(m, 0)["id"], check(m, 1)["id"] = check(m, 1)["id"], check(m, 0)["id"] }),
		"unknown outcome":   edit(func(m map[string]any) { check(m, 0)["outcome"] = "pass" }),
		"blank reason":      edit(func(m map[string]any) { check(m, 0)["reason"] = " " }),
		"evidence type":     edit(func(m map[string]any) { check(m, 0)["evidence"] = []any{} }),
		"null evidence":     edit(func(m map[string]any) { check(m, 0)["evidence"] = map[string]any{"x": nil} }),
		"deep evidence":     edit(func(m map[string]any) { check(m, 0)["evidence"] = nested(9) }),
		"long list":         edit(func(m map[string]any) { check(m, 0)["evidence"] = map[string]any{"x": make([]int, 257)} }),
		"long string":       edit(func(m map[string]any) { check(m, 0)["evidence"] = map[string]any{"x": strings.Repeat("x", 4097)} }),
	}
	for name, raw := range cases {
		t.Run(name, func(t *testing.T) { expectError(t, f.report(raw), 400, "invalid_payload") })
	}
	if f.decodes.Load() != 0 {
		t.Fatal("a malformed payload reached the token decoder")
	}
	deepest := edit(func(m map[string]any) { check(m, 0)["evidence"] = nested(8) })
	f.bind(deepest)
	if rr := f.report(deepest); rr.Code != 200 {
		t.Fatalf("payload at the depth limit: status=%d body=%s", rr.Code, rr.Body)
	}
}

func TestReportRejectsMalformedRequests(t *testing.T) {
	f := newReportFixture(t)
	for name, body := range map[string]string{
		"unknown field": `{"payload":"{}","integrityToken":"t","extra":1}`,
		"two objects":   `{"payload":"{}","integrityToken":"t"}{}`,
		"no token":      `{"payload":"{}"}`,
		"too large":     `{"payload":"` + strings.Repeat("x", maxReportBody) + `"}`,
	} {
		t.Run(name, func(t *testing.T) { expectError(t, f.post("/report", []byte(body)), 400, "invalid_request") })
	}
	rr := httptest.NewRecorder()
	f.mux.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/report", nil))
	expectError(t, rr, 405, "method_not_allowed")
}
