package lab

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
)

const testSession = "0123456789abcdef0123456789abcdef"
const testHash = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
const snapshotRow = `{"schema":"bulwark/lab-evidence@1","session_id":"0123456789abcdef0123456789abcdef","sequence":1,"artifact_sha256":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef","action":"snapshot","source":"actual_kit_snapshot","signals":[],"checks":[],"observed_at":"2026-01-02T03:04:05Z","restoration":"not_required"}`

func TestValidateJSONLActualEmptySnapshotAndControlSequence(t *testing.T) {
	rows, err := ValidateJSONL(strings.NewReader(snapshotRow+"\n"), testSession, testHash, 0, 0)
	if err != nil || len(rows) != 1 {
		t.Fatalf("rows=%d err=%v", len(rows), err)
	}
}
func TestValidateJSONLRejectsBindingSequenceAndTimeoutPartial(t *testing.T) {
	for _, raw := range []string{
		strings.Replace(snapshotRow, `"sequence":1`, `"sequence":2`, 1) + "\n",
		strings.Replace(snapshotRow, testSession, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", 1) + "\n",
		strings.Replace(snapshotRow, testHash, "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", 1) + "\n",
		snapshotRow + "\n{",
	} {
		if _, err := ValidateJSONL(strings.NewReader(raw), testSession, testHash, 0, 0); err == nil {
			t.Fatalf("accepted invalid evidence %q", raw)
		}
	}
}
func TestValidateJSONLRejectsTimeoutBounds(t *testing.T) {
	if _, err := ValidateJSONL(strings.NewReader(snapshotRow), testSession, testHash, 32, 0); err == nil {
		t.Fatal("accepted oversized evidence")
	}
}
func TestValidateCommandRequiresSessionAndExactSchema(t *testing.T) {
	raw := []byte(`{"schema":"bulwark/lab-command@1","session_id":"0123456789abcdef0123456789abcdef","artifact_sha256":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef","command":"report"}`)
	if _, err := ValidateCommand(raw, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := ValidateCommand(raw, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"); err == nil {
		t.Fatal("accepted replacement session")
	}
	if _, err := ValidateCommand(append(raw[:len(raw)-1], []byte(`,"extra":true}`)...), ""); err == nil {
		t.Fatal("accepted unknown command field")
	}
}
func TestLifecycleRequiresLeaseAndVerifiedRestore(t *testing.T) {
	l := NewLifecycle(Lease{JobID: "job", SessionID: testSession})
	for _, p := range []Phase{PhasePreflight, PhasePrepared, PhaseBaseline} {
		if err := l.Transition(p); err != nil {
			t.Fatal(err)
		}
	}
	called := false
	if err := l.BeginAction(); err != nil {
		t.Fatal(err)
	}
	if err := l.BeginAction(); err == nil {
		t.Fatal("allowed second action")
	}
	if err := l.RequireMutationLease(func(Lease) error { return nil }, func() error { called = true; return nil }); err != nil {
		t.Fatal(err)
	}
	if !called {
		t.Fatal("mutation not called")
	}
	if err := l.Transition(PhaseObserving); err != nil {
		t.Fatal(err)
	}
	if err := l.Transition(PhaseRestoring); err != nil {
		t.Fatal(err)
	}
	if err := l.Restored(false); err != nil {
		t.Fatal(err)
	}
	if l.Phase() != PhasePending || !l.Lease().Pending {
		t.Fatal("unverified restoration must remain pending")
	}
	if err := l.Transition(PhaseRestoring); err != nil {
		t.Fatal(err)
	}
	if err := l.Restored(true); err != nil {
		t.Fatal(err)
	}
	if l.Phase() != PhaseComplete || l.Lease().Pending {
		t.Fatal("verified restoration did not complete")
	}
}
func TestLifecycleDoesNotMutateWithoutDurableLease(t *testing.T) {
	l := NewLifecycle(Lease{})
	_ = l.Transition(PhasePreflight)
	_ = l.Transition(PhasePrepared)
	_ = l.Transition(PhaseBaseline)
	mutated := false
	if err := l.BeginAction(); err != nil {
		t.Fatal(err)
	}
	if err := l.RequireMutationLease(func(Lease) error { return context.DeadlineExceeded }, func() error { mutated = true; return nil }); err == nil {
		t.Fatal("expected lease failure")
	}
	if mutated {
		t.Fatal("mutated before durable lease")
	}
}
func FuzzValidateJSONL(f *testing.F) {
	f.Add(snapshotRow + "\n")
	f.Add(`{"schema":"bulwark/lab-evidence@1"}`)
	f.Add("")
	f.Fuzz(func(t *testing.T, raw string) {
		_, _ = ValidateJSONL(strings.NewReader(raw), testSession, testHash, DefaultMaxEvidenceBytes, DefaultMaxLines)
	})
}

func TestParseRowsValidatesReportPayload(t *testing.T) {
	const at = "2026-01-02T03:04:05Z"
	payload := `{"schema":"mhk/integrity-report@1","observedAt":"` + at + `","signals":[],"checks":` + reportRows + `,"challenge":"0123456789abcdef"}`
	row := func(payload, hash string) string {
		quoted, err := json.Marshal(payload)
		if err != nil {
			t.Fatal(err)
		}
		return `{"schema":"bulwark/lab-evidence@1","session_id":"` + testSession + `","sequence":1,"artifact_sha256":"` + testHash + `","action":"report","source":"actual_kit_report","signals":[],"checks":` + reportRows +
			`,"observed_at":"2026-01-02T03:04:06Z","restoration":"not_required","challenge":"0123456789abcdef","payload":` + string(quoted) + `,"payloadSha256":"` + hash + `"}` + "\n"
	}
	hash := func(s string) string {
		sum := sha256.Sum256([]byte(s))
		return base64.RawURLEncoding.EncodeToString(sum[:])
	}
	if _, err := ParseRows(strings.NewReader(row(payload, hash(payload))), testSession, testHash, ParseOptions{}); err != nil {
		t.Fatalf("bound report rejected: %v", err)
	}
	if _, err := ParseRows(strings.NewReader(row(payload, hash("other"))), testSession, testHash, ParseOptions{}); err == nil {
		t.Fatal("wrong payload hash accepted")
	}
	changed := strings.Replace(payload, "signer_matches_apk", "other_reason", 1)
	if _, err := ParseRows(strings.NewReader(row(changed, hash(changed))), testSession, testHash, ParseOptions{}); err == nil {
		t.Fatal("payload that differs from the row accepted")
	}
}
