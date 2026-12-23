package main

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"
)

const (
	reportSchema    = "mhk/integrity-report@1"
	maxPayloadBytes = 262144
	// The payload is a JSON string inside the request, so its quotes are escaped.
	maxReportBody = 3 * maxPayloadBytes
	// Evidence may nest 8 levels, and it starts 3 levels below the payload root.
	maxPayloadDepth = 11
	maxListItems    = 256
	maxObjectKeys   = 64
	maxKeyBytes     = 128
	maxStringBytes  = 4096
)

// reportCheckIDs is the exact wire order of a report's checks.
var reportCheckIDs = []string{
	"android.signer.matches_expected",
	"android.install_source.matches_expected",
	"android.native_libraries.match_expected",
	"ios.bundled_images.match_expected",
	"android.debuggable",
	"android.app.virtual_host",
	"android.app.secondary_profile",
	"ios.signing_identity.matches_expected",
	"android.accessibility.control_risk",
	"android.signer.apk_consistent",
}

var checkOutcomes = map[string]bool{"observed": true, "not_detected": true, "unsupported": true, "not_configured": true, "unavailable": true, "error": true}

type reportRequest struct {
	Payload        string `json:"payload"`
	IntegrityToken string `json:"integrityToken"`
}

// kitReport is what the policy needs from a validated payload.
type kitReport struct {
	challenge string
	signals   map[string]bool
	outcomes  map[string]string // by check ID
}

type reportService struct {
	handler
	challenges *challengeStore
}

func newMux(h handler) *http.ServeMux {
	challenges := newChallengeStore(h.now, maxChallenges)
	mux := http.NewServeMux()
	mux.Handle("/", h)
	mux.Handle("/challenge", challenges)
	mux.Handle("/report", reportService{handler: h, challenges: challenges})
	return mux
}

func (s reportService) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodPost {
		writeError(w, 405, "method_not_allowed", "Use POST /report")
		return
	}
	var in reportRequest
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxReportBody))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil {
		writeError(w, 400, "invalid_request", "Request JSON is invalid or too large")
		return
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		writeError(w, 400, "invalid_request", "Request must contain one JSON object")
		return
	}
	if strings.TrimSpace(in.IntegrityToken) == "" || len(in.IntegrityToken) > 32768 {
		writeError(w, 400, "invalid_request", "integrityToken is required and must be bounded")
		return
	}
	report, err := parseReportPayload(in.Payload)
	if err != nil {
		writeError(w, 400, "invalid_payload", err.Error())
		return
	}
	// Consume the challenge before the call to Google, not after it. The atomic
	// removal decides a race at once, and one challenge costs at most one decode.
	// The trade-off: any later failure also spends it, so a retry needs a new
	// challenge and a new report. A payload that does not parse spends nothing.
	if !s.challenges.consume(report.challenge) {
		writeError(w, 401, "challenge_invalid", "The challenge is unknown, expired or already used; request a new one")
		return
	}
	token, ok := s.decodeToken(w, r, in.IntegrityToken)
	if !ok {
		return
	}
	hash := sha256.Sum256([]byte(in.Payload))
	play, err := s.verifyBinding(token, base64.RawURLEncoding.EncodeToString(hash[:]))
	if err != nil {
		writeError(w, 401, "verification_invalid", err.Error())
		return
	}
	writeJSON(w, 200, evaluateReport(report, play))
}

func parseReportPayload(raw string) (kitReport, error) {
	var out kitReport
	if len(raw) == 0 || len(raw) > maxPayloadBytes {
		return out, errors.New("payload is required and must be bounded")
	}
	value, err := parseStrictJSON(raw)
	if err != nil {
		return out, err
	}
	root, ok := value.(map[string]any)
	if !ok || !hasExactKeys(root, "schema", "observedAt", "signals", "checks", "challenge") {
		return out, errors.New("payload must contain exactly schema, observedAt, signals, checks and challenge")
	}
	if root["schema"] != reportSchema {
		return out, errors.New("payload schema is not supported")
	}
	if !isUTCTimestamp(root["observedAt"]) {
		return out, errors.New("payload observedAt must be a UTC timestamp")
	}
	out.challenge, _ = root["challenge"].(string)
	if !challengePattern.MatchString(out.challenge) {
		return out, errors.New("payload challenge is malformed")
	}
	signals, ok := root["signals"].([]any)
	if !ok {
		return out, errors.New("payload signals must be a list")
	}
	out.signals = map[string]bool{}
	for _, item := range signals {
		signal, ok := item.(map[string]any)
		if !ok || !hasExactKeys(signal, "type", "observedAt", "metadata") {
			return out, errors.New("payload contains a malformed signal")
		}
		name, _ := signal["type"].(string)
		if _, isObject := signal["metadata"].(map[string]any); !isObject || !knownSignals[name] || out.signals[name] || !isUTCTimestamp(signal["observedAt"]) {
			return out, errors.New("payload contains an unknown, duplicate or malformed signal")
		}
		out.signals[name] = true
	}
	checks, ok := root["checks"].([]any)
	if !ok || len(checks) != len(reportCheckIDs) {
		return out, errors.New("payload must contain every check exactly once")
	}
	out.outcomes = make(map[string]string, len(checks))
	for i, item := range checks {
		check, ok := item.(map[string]any)
		if !ok || !hasExactKeys(check, "id", "outcome", "reason", "evidence") {
			return out, errors.New("payload contains a malformed check")
		}
		if check["id"] != reportCheckIDs[i] {
			return out, errors.New("payload checks are not in the expected order")
		}
		outcome, _ := check["outcome"].(string)
		reason, _ := check["reason"].(string)
		if _, isObject := check["evidence"].(map[string]any); !isObject || !checkOutcomes[outcome] || strings.TrimSpace(reason) == "" {
			return out, errors.New("payload contains a check with an invalid outcome, reason or evidence")
		}
		out.outcomes[reportCheckIDs[i]] = outcome
	}
	return out, nil
}

func hasExactKeys(object map[string]any, keys ...string) bool {
	if len(object) != len(keys) {
		return false
	}
	for _, key := range keys {
		if _, ok := object[key]; !ok {
			return false
		}
	}
	return true
}

func isUTCTimestamp(value any) bool {
	text, ok := value.(string)
	if !ok || !strings.HasSuffix(text, "Z") {
		return false
	}
	_, err := time.Parse(time.RFC3339Nano, text)
	return err == nil
}

// parseStrictJSON rejects duplicate keys, nulls and oversized structures.
// encoding/json alone keeps the last duplicate and ignores key case, so another
// parser could read a different report from the same signed bytes.
func parseStrictJSON(raw string) (any, error) {
	if !json.Valid([]byte(raw)) {
		return nil, errors.New("payload is not valid JSON")
	}
	dec := json.NewDecoder(strings.NewReader(raw))
	dec.UseNumber()
	return strictValue(dec, 0)
}

func strictValue(dec *json.Decoder, depth int) (any, error) {
	token, err := dec.Token()
	if err != nil {
		return nil, errors.New("payload is not valid JSON")
	}
	if depth > maxPayloadDepth {
		return nil, errors.New("payload is nested too deeply")
	}
	switch v := token.(type) {
	case nil:
		return nil, errors.New("payload must not contain null")
	case string:
		if len(v) > maxStringBytes {
			return nil, errors.New("payload contains an oversized string")
		}
		return v, nil
	case json.Delim:
		if v == '[' {
			items := []any{}
			for dec.More() {
				if len(items) == maxListItems {
					return nil, errors.New("payload contains an oversized list")
				}
				item, err := strictValue(dec, depth+1)
				if err != nil {
					return nil, err
				}
				items = append(items, item)
			}
			_, err := dec.Token()
			return items, err
		}
		object := map[string]any{}
		for dec.More() {
			token, err := dec.Token()
			if err != nil {
				return nil, errors.New("payload is not valid JSON")
			}
			key, _ := token.(string)
			if _, duplicate := object[key]; duplicate || len(key) > maxKeyBytes || len(object) == maxObjectKeys {
				return nil, errors.New("payload contains a duplicate or oversized key, or too many keys")
			}
			item, err := strictValue(dec, depth+1)
			if err != nil {
				return nil, err
			}
			object[key] = item
		}
		_, err := dec.Token()
		return object, err
	default: // bool or json.Number
		return v, nil
	}
}
