package main

import (
	"errors"
	"os/exec"
	"regexp"
	"runtime"
	"strings"
)

var bareExecutable = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)

// browserArgv decides the fixed argv used to open a URL. The operator's
// BROWSER variable names an executable only: an absolute path, or a bare name
// resolved with lookPath. No arguments, no %s templates; the URL is the single
// fixed argument and nothing ever passes through a shell.
func browserArgv(getenv func(string) string, goos string, lookPath func(string) (string, error), url string) ([]string, error) {
	if v := getenv("BROWSER"); v != "" {
		if strings.ContainsAny(v, "\x00\r\n") {
			return nil, errors.New("BROWSER is malformed")
		}
		switch {
		case strings.HasPrefix(v, "/"):
			return []string{v, url}, nil
		case bareExecutable.MatchString(v):
			p, err := lookPath(v)
			if err != nil {
				return nil, errors.New("BROWSER executable not found")
			}
			return []string{p, url}, nil
		default:
			return nil, errors.New("BROWSER must be an absolute path or a single executable name")
		}
	}
	switch goos {
	case "darwin":
		return []string{"/usr/bin/open", url}, nil
	case "linux":
		p, err := lookPath("xdg-open")
		if err != nil {
			return nil, errors.New("no browser launcher found; set BROWSER")
		}
		return []string{p, url}, nil
	default:
		return nil, errors.New("no browser launcher for this platform; set BROWSER")
	}
}

func openBrowser(getenv func(string) string, url string) error {
	argv, err := browserArgv(getenv, runtime.GOOS, exec.LookPath, url)
	if err != nil {
		return err
	}
	cmd := exec.Command(argv[0], argv[1:]...)
	if err := cmd.Start(); err != nil {
		return errors.New("browser could not be started")
	}
	go func() { _ = cmd.Wait() }()
	return nil
}
