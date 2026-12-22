package lab

import (
	"strings"
	"testing"
	"time"
)

// FuzzValidateCommand must never panic and must only ever accept commands bound to a nonce and hash.
func FuzzValidateCommand(f *testing.F) {
	f.Add(`{"schema":"bulwark/lab-command@1","session_id":"0123456789abcdef0123456789abcdef","artifact_sha256":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef","command":"report"}`)
	f.Add(`{"schema":"bulwark/lab-command@1"}`)
	f.Add(``)
	f.Fuzz(func(t *testing.T, raw string) {
		c, err := ValidateCommand([]byte(raw), "")
		if err == nil && (!noncePattern.MatchString(c.SessionID) || !hashPattern.MatchString(c.ArtifactSHA256)) {
			t.Fatalf("accepted an unbound command %q", raw)
		}
	})
}

// FuzzParseRowsWindow exercises the control-row, time-window and partial-line paths together.
func FuzzParseRowsWindow(f *testing.F) {
	f.Add(snapshotRow + "\n")
	f.Add(snapshotRow + "\n{\"schema\":\"bulwark/lab-control@1\"")
	f.Add(`{"schema":"bulwark/lab-control@1","session_id":"` + testSession + `","sequence":1,"artifact_sha256":"` + testHash + `","observed_at":"2026-01-02T03:04:05Z","phase":"error","error":{"kind":"k","message":"m"}}` + "\n")
	f.Fuzz(func(t *testing.T, raw string) {
		opts := ParseOptions{NotBefore: time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC), NotAfter: time.Date(2100, 1, 1, 0, 0, 0, 0, time.UTC)}
		rows, err := ParseRows(strings.NewReader(string(trimPartialLine([]byte(raw)))), testSession, testHash, opts)
		if err != nil {
			return
		}
		for _, e := range rows.Evidence {
			if e.HostBinding != nil || e.SessionID != testSession {
				t.Fatal("accepted an unbound evidence row")
			}
		}
	})
}
