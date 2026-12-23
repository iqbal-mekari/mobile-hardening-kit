package model

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"math"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"time"
)

const (
	maxRuntimePayloadBytes = 262144
	maxExactInteger        = 1<<53 - 1
)

var challengePattern = regexp.MustCompile(`^[A-Za-z0-9_-]{16,128}$`)

// RuntimeBinding holds the optional fields that tie a kit report to a server
// challenge and an attestation token. The hash shows that the payload is intact
// and matches the report beside it, not that the findings are true.
type RuntimeBinding struct {
	Challenge     *string `json:"challenge,omitempty"`
	Payload       *string `json:"payload,omitempty"`
	PayloadSHA256 *string `json:"payloadSha256,omitempty"`
}

// runtimePayload is the only content a payload may have.
type runtimePayload struct {
	Schema     string          `json:"schema"`
	ObservedAt time.Time       `json:"observedAt"`
	Signals    []RuntimeSignal `json:"signals"`
	Checks     []RuntimeCheck  `json:"checks"`
	Challenge  *string         `json:"challenge"`
}

// validate checks the binding against the report it accompanies. The report
// itself must already be valid. A zero ObservedAt skips the timestamp comparison:
// lab evidence rows carry their collection time instead of the report time.
func (b RuntimeBinding) validate(r RuntimeReport) error {
	if b.Challenge != nil && !challengePattern.MatchString(*b.Challenge) {
		return errors.New("invalid runtime report challenge")
	}
	if b.Payload == nil && b.PayloadSHA256 == nil {
		return nil
	}
	if b.Payload == nil || b.PayloadSHA256 == nil {
		return errors.New("runtime report payload and hash must appear together")
	}
	if len(*b.Payload) > maxRuntimePayloadBytes {
		return errors.New("oversized runtime report payload")
	}
	sum := sha256.Sum256([]byte(*b.Payload))
	if base64.RawURLEncoding.EncodeToString(sum[:]) != *b.PayloadSHA256 {
		return errors.New("runtime report payload hash does not match")
	}
	p, err := parseRuntimePayload(*b.Payload)
	if err != nil {
		return err
	}
	for i, c := range p.Checks {
		if i >= len(runtimeCheckOrder) || c.ID != runtimeCheckOrder[i] {
			return errors.New("runtime report payload checks are not in the canonical order")
		}
	}
	same := RuntimeReport{Schema: p.Schema, ObservedAt: p.ObservedAt, Signals: p.Signals, Checks: p.Checks}
	if err := same.Validate(); err != nil {
		return err
	}
	if !r.ObservedAt.IsZero() && !sameInstant(r.ObservedAt, p.ObservedAt) {
		return errors.New("runtime report payload time differs from the report")
	}
	if !reflect.DeepEqual(b.Challenge, p.Challenge) || !sameSignals(r.Signals, p.Signals) || !sameChecks(r.Checks, p.Checks) {
		return errors.New("runtime report payload content differs from the report")
	}
	return nil
}

func parseRuntimePayload(raw string) (runtimePayload, error) {
	var p runtimePayload
	tokens := json.NewDecoder(strings.NewReader(raw))
	tokens.UseNumber()
	if !json.Valid([]byte(raw)) || rejectAmbiguity(tokens) != nil {
		return p, errors.New("runtime report payload is not unambiguous JSON")
	}
	if !hasExactFieldNames(raw) {
		return p, errors.New("runtime report payload has an unexpected shape")
	}
	d := json.NewDecoder(strings.NewReader(raw))
	d.DisallowUnknownFields()
	if err := d.Decode(&p); err != nil {
		return p, errors.New("runtime report payload has an unexpected shape")
	}
	return p, nil
}

// hasExactFieldNames rejects names that encoding/json would still match to a
// struct field, because it ignores case and folds some non-ASCII letters.
func hasExactFieldNames(raw string) bool {
	var p struct {
		Signals []map[string]json.RawMessage `json:"signals"`
		Checks  []map[string]json.RawMessage `json:"checks"`
	}
	var root map[string]json.RawMessage
	if json.Unmarshal([]byte(raw), &root) != nil || !onlyKeys(root, "schema", "observedAt", "signals", "checks", "challenge") {
		return false
	}
	if json.Unmarshal([]byte(raw), &p) != nil {
		return false
	}
	for _, signal := range p.Signals {
		if !onlyKeys(signal, "type", "observedAt", "metadata") {
			return false
		}
	}
	for _, check := range p.Checks {
		if !onlyKeys(check, "id", "outcome", "reason", "evidence") {
			return false
		}
	}
	return true
}

func onlyKeys(m map[string]json.RawMessage, allowed ...string) bool {
	for key := range m {
		if !slices.Contains(allowed, key) {
			return false
		}
	}
	return true
}

// rejectAmbiguity rejects duplicate keys, of which encoding/json silently keeps
// the last, and integers that a float64 cannot hold exactly.
func rejectAmbiguity(d *json.Decoder) error {
	type level struct {
		keys  map[string]bool // nil for a list
		isKey bool
	}
	stack := []level{}
	for {
		token, err := d.Token()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		if delim, ok := token.(json.Delim); ok && (delim == '}' || delim == ']') {
			stack = stack[:len(stack)-1]
			continue
		}
		if len(stack) > 0 && stack[len(stack)-1].keys != nil {
			top := &stack[len(stack)-1]
			top.isKey = !top.isKey
			if top.isKey {
				key := token.(string)
				if top.keys[key] {
					return errors.New("duplicate key")
				}
				top.keys[key] = true
				continue
			}
		}
		if number, ok := token.(json.Number); ok {
			if n, err := number.Float64(); err != nil || math.Abs(n) > maxExactInteger {
				return errors.New("number out of range")
			}
		}
		switch token {
		case json.Delim('{'):
			stack = append(stack, level{keys: map[string]bool{}})
		case json.Delim('['):
			stack = append(stack, level{})
		}
	}
}

// sameInstant ignores precision below a microsecond, which Dart cannot carry.
func sameInstant(a, b time.Time) bool {
	return a.Truncate(time.Microsecond).Equal(b.Truncate(time.Microsecond))
}

func sameSignals(a, b []RuntimeSignal) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i].Type != b[i].Type || !sameInstant(a[i].ObservedAt, b[i].ObservedAt) || !sameJSON(a[i].Metadata, b[i].Metadata) {
			return false
		}
	}
	return true
}

func sameChecks(a, b []RuntimeCheck) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i].ID != b[i].ID || a[i].Outcome != b[i].Outcome || a[i].Reason != b[i].Reason || !sameJSON(a[i].Evidence, b[i].Evidence) {
			return false
		}
	}
	return true
}

// sameJSON compares by JSON value, so 1 and 1.0 are equal and an absent map
// equals an empty one.
func sameJSON(a, b map[string]any) bool {
	if len(a) == 0 && len(b) == 0 {
		return true
	}
	normalize := func(m map[string]any) (out any, err error) {
		raw, err := json.Marshal(m)
		if err == nil {
			err = json.Unmarshal(raw, &out)
		}
		return out, err
	}
	x, errX := normalize(a)
	y, errY := normalize(b)
	return errX == nil && errY == nil && reflect.DeepEqual(x, y)
}
