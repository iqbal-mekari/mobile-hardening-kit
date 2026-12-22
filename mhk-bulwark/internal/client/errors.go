// Package client is the typed loopback HTTP client used by the Bulwark CLI and
// MCP gateway. It carries no business logic: every operation is a request to
// the single application service owning the workspace.
package client

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
)

// Process exit codes shared by the CLI. They are a closed set.
const (
	ExitOK           = 0  // completed / policy pass
	ExitPolicyFailed = 1  // completed, policy failed
	ExitUsage        = 2  // usage or configuration error
	ExitArtifact     = 3  // artifact problem
	ExitToolchain    = 4  // toolchain, analyzer or incomplete-analysis failure
	ExitRefused      = 5  // authorization refusal or pending human approval
	ExitInternal     = 10 // internal / transport failure
)

// ValidExit reports whether code belongs to the closed exit-code set.
func ValidExit(code int) bool {
	switch code {
	case ExitOK, ExitPolicyFailed, ExitUsage, ExitArtifact, ExitToolchain, ExitRefused, ExitInternal:
		return true
	}
	return false
}

// APIError is a structured service error: {"error":{"code","message","details"}}.
type APIError struct {
	Status  int
	Code    string
	Message string
	Details map[string]any
}

func (e *APIError) Error() string {
	message := fmt.Sprintf("bulwark API %d %s: %s", e.Status, e.Code, Redact(e.Message))
	if e.Code == "apk_selection_required" {
		if candidates, ok := e.Details["candidates"]; ok {
			if data, err := json.Marshal(candidates); err == nil && len(data) <= 64<<10 {
				message += "; candidates: " + string(data)
			} else {
				message += "; candidate metadata exceeds display limit"
			}
		}
	}
	return message
}

// ExitError carries an explicit exit code chosen by the CLI itself (usage
// errors, structured refusals) while keeping a redacted message.
type ExitError struct {
	Code int
	Err  error
}

func (e *ExitError) Error() string { return Redact(e.Err.Error()) }
func (e *ExitError) Unwrap() error { return e.Err }

// Refusal builds an exit-5 error. Unavailable human approval is a refusal,
// never a silent success.
func Refusal(format string, args ...any) error {
	return &ExitError{Code: ExitRefused, Err: fmt.Errorf(format, args...)}
}

// Usage builds an exit-2 error.
func Usage(format string, args ...any) error {
	return &ExitError{Code: ExitUsage, Err: fmt.Errorf(format, args...)}
}

// ErrUnreachable means the TCP connection to the loopback service failed.
var ErrUnreachable = errors.New("bulwark service unreachable")

// ErrInvalidResponse means the service answered with something outside the
// contract (unknown state, malformed JSON, redirect). It is never treated as
// success or completion.
var ErrInvalidResponse = errors.New("bulwark service returned an invalid response")

// ExitCode classifies any error into the closed exit-code set.
func ExitCode(err error) int {
	if err == nil {
		return ExitOK
	}
	var ee *ExitError
	if errors.As(err, &ee) {
		if ValidExit(ee.Code) {
			return ee.Code
		}
		return ExitInternal
	}
	var ae *APIError
	if errors.As(err, &ae) {
		return StatusExit(ae.Status, ae.Code)
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		return ExitInternal
	}
	return ExitInternal
}

// StatusExit maps a service error to an exit code. Code families win over the
// HTTP status so that e.g. a 404 for a missing artifact is an artifact error.
func StatusExit(status int, code string) int {
	c := strings.ToLower(code)
	switch {
	case status == http.StatusUnauthorized || status == http.StatusForbidden:
		return ExitRefused
	case strings.HasPrefix(c, "consent") || strings.Contains(c, "approval") || strings.HasPrefix(c, "waiting"):
		return ExitRefused
	case strings.HasPrefix(c, "artifact") || strings.HasPrefix(c, "unsupported_artifact") || status == http.StatusRequestEntityTooLarge:
		return ExitArtifact
	case strings.HasPrefix(c, "tool") || strings.HasPrefix(c, "analy") || strings.HasPrefix(c, "engine") || strings.HasPrefix(c, "lab") || strings.HasPrefix(c, "preflight"):
		return ExitToolchain
	case status == http.StatusBadRequest || status == http.StatusUnprocessableEntity || status == http.StatusNotFound || status == http.StatusConflict:
		return ExitUsage
	default:
		return ExitInternal
	}
}
