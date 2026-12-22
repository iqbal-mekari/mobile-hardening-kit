//go:build unix

package jobs

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

// ProcessSpec describes one isolated host-tool invocation. Executable must be an
// absolute path; Dir, Home, and TempDir must be job-owned directories.
type ProcessSpec struct {
	Executable string
	Args       []string
	Dir        string
	Home       string
	TempDir    string
	Env        map[string]string
	// RunProcess owns Stdin and closes it on every return path. Close must
	// unblock a pending Read so cancellation and process exit can finish.
	Stdin          io.ReadCloser
	Timeout        time.Duration
	TermGrace      time.Duration
	MaxOutputBytes int64
}

// ProcessResult contains complete, bounded output and the child's exit status.
type ProcessResult struct {
	Stdout   []byte
	Stderr   []byte
	ExitCode int
	Duration time.Duration
}

var ErrOutputLimit = errors.New("process output limit exceeded")

type processStdinReader struct {
	io.ReadCloser
	closing atomic.Bool
}

func (input *processStdinReader) Read(p []byte) (int, error) {
	n, err := input.ReadCloser.Read(p)
	if errors.Is(err, io.ErrClosedPipe) && input.closing.Load() {
		// Closing an owned pipe is EOF, not a failure of the child's stdin copy.
		err = io.EOF
	}
	return n, err
}

func (input *processStdinReader) Close() error {
	input.closing.Store(true)
	return input.ReadCloser.Close()
}

// RunProcess executes an argv vector without a shell, in a separate process
// group, with an allowlisted environment and bounded output. Cancellation and
// timeout terminate the entire process group (TERM, then KILL), wait for the
// direct child, and drain both pipes before returning.
func RunProcess(ctx context.Context, spec ProcessSpec) (ProcessResult, error) {
	return runProcess(ctx, spec, (*exec.Cmd).Start)
}

func runProcess(ctx context.Context, spec ProcessSpec, start func(*exec.Cmd) error) (ProcessResult, error) {
	stdin := spec.Stdin
	if stdin != nil {
		// Preserve os/exec's direct file-descriptor path for file input.
		if _, ok := stdin.(*os.File); !ok {
			stdin = &processStdinReader{ReadCloser: stdin}
		}
	}
	closeStdin := func() {
		if stdin != nil {
			_ = stdin.Close()
			stdin = nil
		}
	}
	defer closeStdin()
	var result ProcessResult
	if ctx == nil {
		return result, errors.New("nil context")
	}
	if !filepath.IsAbs(spec.Executable) {
		return result, errors.New("executable path must be absolute")
	}
	for name, path := range map[string]string{"working directory": spec.Dir, "home": spec.Home, "temporary directory": spec.TempDir} {
		if !filepath.IsAbs(path) {
			return result, fmt.Errorf("%s must be absolute", name)
		}
	}
	if spec.MaxOutputBytes <= 0 {
		spec.MaxOutputBytes = 16 << 20
	}
	if spec.Timeout < 0 {
		return result, errors.New("Timeout cannot be negative")
	}
	if spec.TermGrace < 0 {
		return result, errors.New("TermGrace cannot be negative")
	}
	env := map[string]string{"PATH": "/usr/bin:/bin", "HOME": spec.Home, "TMPDIR": spec.TempDir, "LANG": "C", "LC_ALL": "C"}
	for k, v := range spec.Env {
		if strings.ContainsAny(k, "=\x00") || strings.ContainsRune(v, '\x00') {
			return result, fmt.Errorf("invalid environment entry %q", k)
		}
		if k == "HOME" || k == "TMPDIR" || k == "PATH" {
			return result, fmt.Errorf("environment cannot override %s", k)
		}
		env[k] = v
	}
	keys := make([]string, 0, len(env))
	for k := range env {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	envList := make([]string, 0, len(keys))
	for _, k := range keys {
		envList = append(envList, k+"="+env[k])
	}
	runCtx := ctx
	cancel := func() {}
	if spec.Timeout > 0 {
		runCtx, cancel = context.WithTimeout(ctx, spec.Timeout)
	}
	defer cancel()
	cmd := exec.Command(spec.Executable, spec.Args...)
	cmd.Dir = spec.Dir
	cmd.Env = envList
	cmd.Stdin = stdin
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	stdout, stdoutWriter, err := os.Pipe()
	if err != nil {
		return result, err
	}
	defer stdout.Close()
	stderr, stderrWriter, err := os.Pipe()
	if err != nil {
		_ = stdoutWriter.Close()
		return result, err
	}
	defer stderr.Close()
	cmd.Stdout = stdoutWriter
	cmd.Stderr = stderrWriter
	started := time.Now()
	// os/exec closes its StdoutPipe readers as part of Wait. Here we own the
	// readers so they can drain through EOF even when Wait observes exit first.
	err = start(cmd)
	// Only the child should retain write ends, whether starting succeeds or fails.
	_ = stdoutWriter.Close()
	_ = stderrWriter.Close()
	if err != nil {
		return result, fmt.Errorf("start process: %w", err)
	}
	var mu sync.Mutex
	var outErr error
	outputLimit := make(chan struct{})
	var limitOnce sync.Once
	readPipe := func(r io.Reader, dst *[]byte) {
		buf := make([]byte, 32*1024)
		for {
			n, e := r.Read(buf)
			if n > 0 {
				mu.Lock()
				remaining := spec.MaxOutputBytes - int64(len(result.Stdout)) - int64(len(result.Stderr))
				if int64(n) > remaining {
					if remaining > 0 {
						*dst = append(*dst, buf[:remaining]...)
					}
					outErr = ErrOutputLimit
					mu.Unlock()
					limitOnce.Do(func() { close(outputLimit) })
					_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGTERM)
					return
				}
				*dst = append(*dst, buf[:n]...)
				mu.Unlock()
			}
			if e != nil {
				return
			}
		}
	}
	var readers sync.WaitGroup
	readers.Add(2)
	readerDone := make(chan struct{}, 2)
	go func() {
		defer readers.Done()
		defer func() { readerDone <- struct{}{} }()
		readPipe(stdout, &result.Stdout)
	}()
	go func() {
		defer readers.Done()
		defer func() { readerDone <- struct{}{} }()
		readPipe(stderr, &result.Stderr)
	}()
	waitCh := make(chan error, 1)
	go func() { waitCh <- cmd.Wait() }()
	var waitErr error
	readersFinished := 0
	for {
		select {
		case waitErr = <-waitCh:
			closeStdin()
			goto finished
		case <-outputLimit:
			closeStdin()
			waitErr = terminateProcessGroup(cmd.Process.Pid, waitCh, spec.TermGrace)
			goto finished
		case <-runCtx.Done():
			closeStdin()
			waitErr = terminateProcessGroup(cmd.Process.Pid, waitCh, spec.TermGrace)
			goto finished
		case <-readerDone:
			readersFinished++
			if readersFinished == 2 {
				// cmd.Wait also waits for its stdin copier, which may still
				// be blocked in Read after the child has exited.
				closeStdin()
			}
		}
	}
finished:
	// A child may have inherited pipes after the leader exits; close the whole
	// group and wait for readers to finish rather than returning partial success.
	_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	readers.Wait()
	result.Duration = time.Since(started)
	mu.Lock()
	outputErr := outErr
	mu.Unlock()
	if outputErr != nil {
		return result, outputErr
	}
	if runCtx.Err() != nil {
		return result, runCtx.Err()
	}
	if waitErr != nil {
		var ee *exec.ExitError
		if errors.As(waitErr, &ee) {
			result.ExitCode = ee.ExitCode()
		} else {
			return result, waitErr
		}
	} else {
		result.ExitCode = 0
	}
	return result, nil
}

func terminateProcessGroup(pid int, waitCh <-chan error, grace time.Duration) error {
	_ = syscall.Kill(-pid, syscall.SIGTERM)
	timer := time.NewTimer(grace)
	defer timer.Stop()
	select {
	case err := <-waitCh:
		return err
	case <-timer.C:
		_ = syscall.Kill(-pid, syscall.SIGKILL)
		return <-waitCh
	}
}
