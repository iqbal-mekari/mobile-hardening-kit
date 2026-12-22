package lab

import (
	"context"
	"errors"
	"fmt"
	"strings"
)

const (
	// instrumentScript is the single fixed benign script. Its output only proves the client ran; it is
	// never evidence that the kit detected anything.
	instrumentScript = `console.log("mhk-lab-benign");`
	instrumentMarker = "mhk-lab-benign"
)

// startMonitoring asks the lab to start foreground-bounded monitoring and waits for the explicit
// monitoring_started control row; a missing acknowledgement is a failure, never a clean result.
func (r *run) startMonitoring(ctx context.Context) error {
	if err := r.send(ctx, "startMonitoring", true); err != nil {
		return err
	}
	_, ok, err := r.waitFor(ctx, r.s.cfg.ObservationWindow, func(rw Rows) bool { return rw.HasControl("monitoring_started") })
	if err != nil {
		return err
	}
	if !ok {
		return fmt.Errorf("monitoring start: %w", errNoObservation)
	}
	return nil
}

// runClient holds one debugger/instrumentation client attached to the owned process while the actual
// kit event stream is observed, then ends only that job-owned client session.
func (r *run) runClient(ctx context.Context, token, exe string, args []string, first, closing, marker, signalType string) error {
	return r.runClientWithAck(ctx, token, exe, args, first, closing, signalType, func(output []byte) bool {
		return strings.Contains(string(output), marker)
	})
}

func (r *run) runClientWithAck(ctx context.Context, token, exe string, args []string, first, closing, signalType string, acknowledged func([]byte) bool) error {
	res, _, cerr := r.gatedClient(ctx, token, exe, args, first, closing, func(rw Rows) bool { return rw.HasSignal(signalType) })
	_ = r.send(ctx, "stopMonitoring", true) // best effort; finish also stops monitoring during restoration
	if cerr != nil {
		return cerr
	}
	if res.ExitCode != 0 {
		return errors.New("client exited unsuccessfully")
	}
	if !acknowledged(res.Stdout) {
		return errors.New("client did not acknowledge the expected target state")
	}
	r.actionOK = true
	return nil
}

// finishCapture observes the capture window and always stops monitoring.
func (r *run) finishCapture(ctx context.Context, captureErr error) error {
	if captureErr != nil {
		_ = r.send(ctx, "stopMonitoring", true)
		return captureErr
	}
	_, _, werr := r.waitFor(ctx, r.s.cfg.ObservationWindow, func(rw Rows) bool {
		return rw.HasSignal("screenshotTaken") || rw.HasSignal("screenCaptureActive")
	})
	_ = r.send(ctx, "stopMonitoring", true)
	if werr != nil {
		return werr
	}
	r.actionOK = true
	return nil
}
