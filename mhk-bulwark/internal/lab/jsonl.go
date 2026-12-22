package lab

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"
	"time"

	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/model"
)

const (
	CommandSchema                 = "bulwark/lab-command@1"
	ControlSchema                 = "bulwark/lab-control@1"
	EvidenceSchema                = "bulwark/lab-evidence@1"
	DefaultMaxEvidenceBytes int64 = 2 << 20
	DefaultMaxLines               = 4096
	MaxEvidenceLineBytes          = 256 << 10
	MaxCommandBytes               = 192 << 10
)

var noncePattern = regexp.MustCompile(`^[0-9a-f]{32}$`)
var hashPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)
var teamIdentifierPattern = regexp.MustCompile(`^[A-Z0-9]{10}$`)

// ValidTeamIdentifier reports whether s has the form of an Apple team identifier.
func ValidTeamIdentifier(s string) bool { return teamIdentifierPattern.MatchString(s) }

type Command struct {
	Schema                       string         `json:"schema"`
	SessionID                    string         `json:"session_id"`
	ArtifactSHA256               string         `json:"artifact_sha256"`
	Command                      string         `json:"command"`
	Baseline                     map[string]any `json:"baseline,omitempty"`
	ExpectedSignatureSHA256      string         `json:"expected_signature_sha256,omitempty"`
	TrustedAccessibilityPackages []string       `json:"trusted_accessibility_packages,omitempty"`
}
type Control struct {
	Schema         string        `json:"schema"`
	SessionID      string        `json:"session_id"`
	Sequence       uint64        `json:"sequence"`
	ArtifactSHA256 string        `json:"artifact_sha256"`
	ObservedAt     time.Time     `json:"observed_at"`
	Phase          string        `json:"phase"`
	Error          *ControlError `json:"error,omitempty"`
}
type ControlError struct {
	Kind    string `json:"kind"`
	Message string `json:"message"`
}
type Evidence struct{ model.LabEvidence }

// Rows is the complete, validated content of one session file in file order.
type Rows struct {
	Evidence []Evidence
	Controls []Control
}

// ParseOptions bounds a session-file parse. Zero values select defaults / disable the time window.
type ParseOptions struct {
	MaxBytes  int64
	MaxLines  int
	NotBefore time.Time // rows observed earlier than this are stale
	NotAfter  time.Time // rows observed later than this are from the future
}

// ValidateCommand enforces the bounded command bridge contract without accepting unknown fields.
func ValidateCommand(raw []byte, activeSession string) (Command, error) {
	var c Command
	if len(raw) == 0 || len(raw) > MaxCommandBytes {
		return c, errors.New("lab command size out of bounds")
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if err := d.Decode(&c); err != nil {
		return c, errors.New("invalid lab command")
	}
	if err := requireEOF(d); err != nil {
		return c, errors.New("invalid lab command")
	}
	if c.Schema != CommandSchema || !noncePattern.MatchString(c.SessionID) || !hashPattern.MatchString(c.ArtifactSHA256) {
		return c, errors.New("invalid lab command binding")
	}
	if activeSession != "" && c.SessionID != activeSession {
		return c, errors.New("lab session replacement refused")
	}
	if !oneOf(c.Command, "snapshot", "report", "startMonitoring", "stopMonitoring", "finish") {
		return c, errors.New("unsupported lab command")
	}
	if c.ExpectedSignatureSHA256 != "" && !hashPattern.MatchString(c.ExpectedSignatureSHA256) {
		return c, errors.New("invalid expected signature")
	}
	if len(c.TrustedAccessibilityPackages) > 64 {
		return c, errors.New("too many accessibility packages")
	}
	for _, p := range c.TrustedAccessibilityPackages {
		if len(p) == 0 || len(p) > 256 || strings.ContainsAny(p, "\r\n\x00") {
			return c, errors.New("invalid accessibility package")
		}
	}
	return c, nil
}

// ValidateJSONL validates every record against one host-bound session and strict global sequence.
// It returns only evidence rows; use ParseRows when control rows are needed.
func ValidateJSONL(r io.Reader, sessionID, artifactSHA256 string, maxBytes int64, maxLines int) ([]Evidence, error) {
	rows, err := ParseRows(r, sessionID, artifactSHA256, ParseOptions{MaxBytes: maxBytes, MaxLines: maxLines})
	if err != nil {
		return nil, err
	}
	return rows.Evidence, nil
}

// ParseRows validates bounded session JSONL: exact session nonce and artifact binding, one strictly
// monotonic sequence across evidence and control rows, UTC timestamps inside the optional window,
// source/action semantics and check bounds (via the shared model), and no host_binding set by the app.
func ParseRows(r io.Reader, sessionID, artifactSHA256 string, opts ParseOptions) (Rows, error) {
	var out Rows
	if !noncePattern.MatchString(sessionID) || !hashPattern.MatchString(artifactSHA256) {
		return out, errors.New("invalid expected lab binding")
	}
	maxBytes, maxLines := opts.MaxBytes, opts.MaxLines
	if maxBytes <= 0 {
		maxBytes = DefaultMaxEvidenceBytes
	}
	if maxLines <= 0 {
		maxLines = DefaultMaxLines
	}
	lr := &io.LimitedReader{R: r, N: maxBytes + 1}
	s := bufio.NewScanner(lr)
	s.Buffer(make([]byte, 4096), MaxEvidenceLineBytes)
	var seq uint64
	var total int64
	lineNo := 0
	inWindow := func(t time.Time) bool {
		return (opts.NotBefore.IsZero() || !t.Before(opts.NotBefore)) && (opts.NotAfter.IsZero() || !t.After(opts.NotAfter))
	}
	for s.Scan() {
		line := s.Bytes()
		lineNo++
		total += int64(len(line) + 1)
		if total > maxBytes {
			return Rows{}, errors.New("lab evidence exceeds size limit")
		}
		if lineNo > maxLines {
			return Rows{}, errors.New("lab evidence exceeds line limit")
		}
		var header struct {
			Schema string `json:"schema"`
		}
		if err := json.Unmarshal(line, &header); err != nil {
			return Rows{}, fmt.Errorf("invalid lab row %d", lineNo)
		}
		switch header.Schema {
		case EvidenceSchema:
			var e model.LabEvidence
			d := json.NewDecoder(bytes.NewReader(line))
			d.DisallowUnknownFields()
			if err := d.Decode(&e); err != nil || requireEOF(d) != nil {
				return Rows{}, fmt.Errorf("invalid lab evidence row %d", lineNo)
			}
			if e.SessionID != sessionID || e.ArtifactSHA256 != artifactSHA256 || e.Sequence != seq+1 || e.HostBinding != nil {
				return Rows{}, errors.New("lab evidence binding or sequence mismatch")
			}
			if err := e.Validate(); err != nil {
				return Rows{}, fmt.Errorf("invalid lab evidence row %d", lineNo)
			}
			if !inWindow(e.ObservedAt) {
				return Rows{}, fmt.Errorf("lab evidence row %d outside the session time window", lineNo)
			}
			seq = e.Sequence
			out.Evidence = append(out.Evidence, Evidence{e})
		case ControlSchema:
			var c Control
			d := json.NewDecoder(bytes.NewReader(line))
			d.DisallowUnknownFields()
			if err := d.Decode(&c); err != nil || requireEOF(d) != nil {
				return Rows{}, fmt.Errorf("invalid lab control row %d", lineNo)
			}
			if c.SessionID != sessionID || c.ArtifactSHA256 != artifactSHA256 || c.Sequence != seq+1 || !validUTC(c.ObservedAt) ||
				!oneOf(c.Phase, "accepted", "monitoring_started", "monitoring_stopped", "finished", "error") {
				return Rows{}, errors.New("lab control binding or sequence mismatch")
			}
			if !inWindow(c.ObservedAt) {
				return Rows{}, fmt.Errorf("lab control row %d outside the session time window", lineNo)
			}
			if c.Error != nil && (c.Phase != "error" || len(c.Error.Kind) == 0 || len(c.Error.Kind) > 64 || len(c.Error.Message) > 512 ||
				strings.ContainsAny(c.Error.Kind+c.Error.Message, "\r\n\x00")) {
				return Rows{}, errors.New("invalid lab control error")
			}
			seq = c.Sequence
			out.Controls = append(out.Controls, c)
		default:
			return Rows{}, errors.New("unknown lab row schema")
		}
	}
	if err := s.Err(); err != nil {
		return Rows{}, errors.New("invalid or oversized lab evidence line")
	}
	if lr.N == 0 {
		return Rows{}, errors.New("lab evidence exceeds size limit")
	}
	return out, nil
}

// trimPartialLine drops an unterminated trailing line: the app may be mid-append while the host reads.
func trimPartialLine(raw []byte) []byte {
	i := bytes.LastIndexByte(raw, '\n')
	if i < 0 {
		return nil
	}
	return raw[:i+1]
}

// HasControl reports whether a control row with the phase exists.
func (r Rows) HasControl(phase string) bool {
	for _, c := range r.Controls {
		if c.Phase == phase {
			return true
		}
	}
	return false
}

// ControlError returns the first explicit app-reported failure, if any.
func (r Rows) ControlError() *ControlError {
	for _, c := range r.Controls {
		if c.Phase == "error" {
			if c.Error != nil {
				e := *c.Error
				return &e
			}
			return &ControlError{Kind: "unspecified", Message: "lab reported an error"}
		}
	}
	return nil
}

// Find returns the first evidence row with the action.
func (r Rows) Find(action string) (Evidence, bool) {
	for _, e := range r.Evidence {
		if e.Action == action {
			return e, true
		}
	}
	return Evidence{}, false
}

// HasSignal reports whether any evidence row carries a signal of the type.
func (r Rows) HasSignal(signalType string) bool {
	for _, e := range r.Evidence {
		for _, s := range e.Signals {
			if s.Type == signalType {
				return true
			}
		}
	}
	return false
}

func requireEOF(d *json.Decoder) error {
	var v any
	if err := d.Decode(&v); err != io.EOF {
		return errors.New("trailing JSON data")
	}
	return nil
}
func oneOf(s string, values ...string) bool {
	for _, v := range values {
		if s == v {
			return true
		}
	}
	return false
}
func validUTC(t time.Time) bool { return !t.IsZero() && t.Location() == time.UTC }
