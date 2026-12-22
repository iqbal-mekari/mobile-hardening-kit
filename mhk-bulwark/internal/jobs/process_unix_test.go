//go:build unix

package jobs

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
	"testing/iotest"
	"time"
)

func processSpec(t *testing.T, args ...string) ProcessSpec {
	t.Helper()
	d := t.TempDir()
	return ProcessSpec{Executable: "/bin/sh", Args: args, Dir: d, Home: filepath.Join(d, "home"), TempDir: filepath.Join(d, "tmp"), MaxOutputBytes: 1024, TermGrace: 100 * time.Millisecond}
}
func TestRunProcessBoundsOutput(t *testing.T) {
	s := processSpec(t, "-c", "printf 123456789")
	s.MaxOutputBytes = 5
	r, e := RunProcess(context.Background(), s)
	if !errors.Is(e, ErrOutputLimit) {
		t.Fatalf("error=%v", e)
	}
	if len(r.Stdout) > 5 {
		t.Fatalf("captured %d bytes", len(r.Stdout))
	}
}
func TestRunProcessTimeoutReaps(t *testing.T) {
	s := processSpec(t, "-c", "sleep 20")
	s.Timeout = 100 * time.Millisecond
	start := time.Now()
	_, e := RunProcess(context.Background(), s)
	if !errors.Is(e, context.DeadlineExceeded) {
		t.Fatalf("error=%v", e)
	}
	if time.Since(start) > 3*time.Second {
		t.Fatal("timeout did not terminate promptly")
	}
}
func TestRunProcessMinimalEnvironment(t *testing.T) {
	s := processSpec(t, "-c", "printf '%s|%s|%s' \"$HOME\" \"$TMPDIR\" \"${AWS_SECRET_ACCESS_KEY-unset}\"")
	s.Env = map[string]string{"AWS_SECRET_ACCESS_KEY": "must-not-leak"}
	r, e := RunProcess(context.Background(), s)
	if e != nil {
		t.Fatal(e)
	}
	if string(r.Stdout) != (s.Home + "|" + s.TempDir + "|must-not-leak") {
		t.Fatalf("unexpected output: %q", r.Stdout)
	}
}
func TestRunProcessRejectsRelativeExecutable(t *testing.T) {
	s := processSpec(t)
	s.Executable = "sh"
	if _, e := RunProcess(context.Background(), s); e == nil {
		t.Fatal("expected absolute path validation")
	}
}
func TestRunProcessCompletesNormally(t *testing.T) {
	s := processSpec(t, "-c", "printf done")
	r, err := RunProcess(context.Background(), s)
	if err != nil {
		t.Fatal(err)
	}
	if r.ExitCode != 0 || string(r.Stdout) != "done" {
		t.Fatalf("result=%+v stdout=%q", r, r.Stdout)
	}
}
func TestRunProcessNoShellInterpolation(t *testing.T) {
	s := processSpec(t, "-c", "printf '%s' \"$1\"", "sh", "$(touch "+filepath.Join(t.TempDir(), "owned")+")")
	if _, e := RunProcess(context.Background(), s); e != nil {
		t.Fatal(e)
	}
	if _, e := os.Stat(filepath.Join(filepath.Dir(s.Home), "owned")); !os.IsNotExist(e) {
		t.Fatal("argument was interpreted as shell syntax")
	}
}

func TestRunProcessDeadlineClosesOpenStdin(t *testing.T) {
	s := processSpec(t)
	s.Executable = "/bin/cat"
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()

	const input = "interactive input\n"
	r, err := runProcessWithOpenStdin(t, ctx, s, input)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("error=%v, want context deadline", err)
	}
	if string(r.Stdout) != input {
		t.Fatalf("cat did not consume stdin: stdout=%q", r.Stdout)
	}
}

func TestRunProcessNormalExitClosesOpenStdin(t *testing.T) {
	s := processSpec(t, "-c", "printf done")
	r, err := runProcessWithOpenStdin(t, context.Background(), s, "")
	if err != nil {
		t.Fatal(err)
	}
	if r.ExitCode != 0 || string(r.Stdout) != "done" {
		t.Fatalf("result=%+v stdout=%q", r, r.Stdout)
	}
}

func TestRunProcessOutputLimitClosesOpenStdin(t *testing.T) {
	s := processSpec(t, "-c", "printf 123456789; exec cat")
	s.MaxOutputBytes = 5
	r, err := runProcessWithOpenStdin(t, context.Background(), s, "")
	if !errors.Is(err, ErrOutputLimit) {
		t.Fatalf("error=%v, want output limit", err)
	}
	if string(r.Stdout) != "12345" {
		t.Fatalf("stdout=%q", r.Stdout)
	}
}

func TestRunProcessStartFailureClosesOpenStdin(t *testing.T) {
	s := processSpec(t)
	s.Executable = filepath.Join(s.Dir, "missing-executable")
	if _, err := runProcessWithOpenStdin(t, context.Background(), s, ""); err == nil {
		t.Fatal("expected start failure")
	}
}

func TestRunProcessValidationFailureClosesOpenStdin(t *testing.T) {
	s := processSpec(t)
	s.Executable = "relative"
	if _, err := runProcessWithOpenStdin(t, context.Background(), s, ""); err == nil {
		t.Fatal("expected executable validation failure")
	}
}

func TestRunProcessPreservesStdinReadError(t *testing.T) {
	for _, inputErr := range []error{io.ErrClosedPipe, errors.New("stdin failed")} {
		t.Run(inputErr.Error(), func(t *testing.T) {
			s := processSpec(t)
			s.Executable = "/bin/cat"
			s.Stdin = io.NopCloser(iotest.ErrReader(inputErr))
			s.Timeout = time.Second
			if _, err := RunProcess(context.Background(), s); !errors.Is(err, inputErr) {
				t.Fatalf("error=%v, want stdin error %v", err, inputErr)
			}
		})
	}
}

type processInputCloseCounter struct {
	io.ReadCloser
	closes int
}

func (input *processInputCloseCounter) Close() error {
	input.closes++
	return input.ReadCloser.Close()
}

func runProcessWithOpenStdin(t *testing.T, ctx context.Context, s ProcessSpec, text string) (ProcessResult, error) {
	t.Helper()
	reader, writer := io.Pipe()
	t.Cleanup(func() {
		_ = reader.Close()
		_ = writer.Close()
	})
	input := &processInputCloseCounter{ReadCloser: reader}
	s.Stdin = input

	var written chan error
	if text != "" {
		written = make(chan error, 1)
		go func() {
			_, err := io.WriteString(writer, text)
			written <- err
			// Keep the writer open: only RunProcess may unblock the next Read.
		}()
	}
	type outcome struct {
		result ProcessResult
		err    error
	}
	done := make(chan outcome, 1)
	go func() {
		result, err := RunProcess(ctx, s)
		done <- outcome{result: result, err: err}
	}()

	timer := time.NewTimer(3 * time.Second)
	defer timer.Stop()
	var completed outcome
	select {
	case completed = <-done:
	case <-timer.C:
		t.Fatal("RunProcess blocked on open stdin")
	}
	if input.closes != 1 {
		t.Fatalf("stdin closed %d times, want exactly once", input.closes)
	}
	if _, err := writer.Write([]byte("still open")); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("stdin writer error=%v, want closed pipe", err)
	}
	if written != nil {
		select {
		case err := <-written:
			if err != nil {
				t.Fatalf("writing stdin: %v", err)
			}
		case <-timer.C:
			t.Fatal("stdin write did not finish")
		}
	}
	return completed.result, completed.err
}
