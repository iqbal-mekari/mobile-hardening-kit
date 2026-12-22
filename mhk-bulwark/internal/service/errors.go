package service

import (
	"context"
	"errors"
	"net/http"
	"os"

	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/ingest"
	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/jobs"
	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/store"
)

// Error is the only error shape that crosses the service boundary. Messages are
// stable, finite and never contain raw source, secrets or host paths.
type Error struct {
	Status     int                `json:"-"`
	Code       string             `json:"code"`
	Message    string             `json:"message"`
	Details    map[string]string  `json:"details,omitempty"`
	Candidates []ingest.APKMember `json:"-"`
	cause      error
}

func (e *Error) Error() string { return e.Message }
func (e *Error) Unwrap() error { return e.cause }

func newError(status int, code, message string) *Error {
	return &Error{Status: status, Code: code, Message: message}
}
func invalid(message string) *Error {
	return newError(http.StatusBadRequest, "invalid_request", message)
}
func forbidden(message string) *Error {
	return newError(http.StatusForbidden, "forbidden", message)
}
func notFound(message string) *Error { return newError(http.StatusNotFound, "not_found", message) }
func conflict(code, message string) *Error {
	return newError(http.StatusConflict, code, message)
}
func tooLarge(message string) *Error {
	return newError(http.StatusRequestEntityTooLarge, "payload_too_large", message)
}
func unprocessable(code, message string) *Error {
	return newError(http.StatusUnprocessableEntity, code, message)
}
func selectionRequired(candidates []ingest.APKMember) *Error {
	return &Error{Status: http.StatusUnprocessableEntity, Code: "apk_selection_required", Message: "APK member selection is required", Candidates: candidates}
}
func internal(cause error) *Error {
	e := newError(http.StatusInternalServerError, "internal_error", "internal error")
	e.cause = cause
	return e
}

var errTooLarge = errors.New("input exceeds size limit")

// AsError normalizes any error to a public service error.
func AsError(err error) *Error {
	if err == nil {
		return nil
	}
	var se *Error
	if errors.As(err, &se) {
		return se
	}
	switch {
	case errors.Is(err, errTooLarge):
		return tooLarge("input exceeds size limit")
	case errors.Is(err, store.ErrNotFound), errors.Is(err, os.ErrNotExist):
		return notFound("item not found")
	case errors.Is(err, jobs.ErrQueueFull):
		return conflict("queue_full", "job queue is full")
	case errors.Is(err, context.Canceled):
		return newError(http.StatusInternalServerError, "cancelled", "operation cancelled")
	case errors.Is(err, context.DeadlineExceeded):
		return newError(http.StatusInternalServerError, "timeout", "operation timed out")
	}
	return internal(err)
}

// Process exit classification: 2 usage/config, 3 artifact, 4 analyzer or
// toolchain, 5 authorization, 10 internal.
const (
	ExitUsage         = 2
	ExitArtifact      = 3
	ExitToolchain     = 4
	ExitAuthorization = 5
	ExitInternal      = 10
)

// execError carries a public-safe message and a process exit class out of an
// executor. Its Error() text is persisted on the job, so it must stay safe.
type execError struct {
	exit  int
	msg   string
	cause error
}

func (e *execError) Error() string { return e.msg }
func (e *execError) Unwrap() error { return e.cause }

func execFail(exit int, msg string, cause error) *execError {
	return &execError{exit: exit, msg: msg, cause: cause}
}

// ExitCodeFor maps any error to a stable policy exit code.
func ExitCodeFor(err error) int {
	if err == nil {
		return 0
	}
	var ee *execError
	if errors.As(err, &ee) {
		return ee.exit
	}
	var se *Error
	if errors.As(err, &se) {
		switch se.Status {
		case http.StatusBadRequest, http.StatusConflict:
			return ExitUsage
		case http.StatusForbidden, http.StatusUnauthorized:
			return ExitAuthorization
		case http.StatusNotFound, http.StatusRequestEntityTooLarge:
			return ExitArtifact
		case http.StatusUnprocessableEntity:
			return ExitToolchain
		}
	}
	return ExitInternal
}
