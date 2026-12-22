package client

import (
	"bytes"
	"io"
	"regexp"
	"sync"
)

var redactors = []struct {
	re   *regexp.Regexp
	repl string
}{
	{regexp.MustCompile(`(?i)bearer\s+[A-Za-z0-9._~+/=-]+`), "Bearer [redacted]"},
	// URL fragments carry the one-use bootstrap secret.
	{regexp.MustCompile(`(https?://[^\s"'#]*)#[^\s"']*`), "${1}#[redacted]"},
	{regexp.MustCompile(`(?i)(bulwark_session|x-bulwark-csrf|csrf_token|csrf|secret|token|authorization|password|passwd|api[_-]?key|cookie)(["']?\s*[:=]\s*["']?)[^\s"',;}&]+`), "${1}${2}[redacted]"},
	{regexp.MustCompile(`\b[0-9a-fA-F]{40,}\b`), "[redacted-hex]"},
	{regexp.MustCompile(`(?:/Users|/home|/var/folders|/private/var|/private/tmp|/tmp|/Volumes|/root)/[^\s"':;,)]*`), "[path]"},
	{regexp.MustCompile(`\b[A-Za-z]:\\[^\s"':;,)]*`), "[path]"},
}

// Redact removes credentials, one-use secrets, long hex tokens and absolute
// host paths from text destined for logs or error surfaces.
func Redact(s string) string {
	for _, r := range redactors {
		s = r.re.ReplaceAllString(s, r.repl)
	}
	return s
}

// RedactWriter redacts every write (one log record per write) before it is
// forwarded. Use it as the only sink for diagnostic logging.
type RedactWriter struct {
	mu sync.Mutex
	W  io.Writer
}

func (w *RedactWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	out := []byte(Redact(string(p)))
	if len(out) == 0 || !bytes.HasSuffix(out, []byte("\n")) {
		// keep record framing for line-oriented sinks
		if len(p) > 0 && p[len(p)-1] == '\n' {
			out = append(out, '\n')
		}
	}
	if _, err := w.W.Write(out); err != nil {
		return 0, err
	}
	return len(p), nil
}
