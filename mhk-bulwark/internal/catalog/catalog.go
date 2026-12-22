package catalog

import (
	"bytes"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
)

var signalTypes = map[string]bool{"root": true, "jailbreak": true, "instrumentation": true, "debuggerAttach": true, "signatureMismatch": true, "emulator": true, "accessibilityUnrecognized": true, "devModeEnabled": true, "screenCaptureActive": true, "screenshotTaken": true, "externalDisplay": true}

//go:embed embedded.json
var embeddedFS embed.FS

type Catalog struct {
	Schema  string  `json:"schema"`
	Version string  `json:"version"`
	Entries []Entry `json:"entries"`
}
type Entry struct {
	ID             string   `json:"id"`
	Name           string   `json:"name"`
	Platforms      []string `json:"platforms"`
	Modes          []string `json:"modes"`
	SignalType     string   `json:"signalType,omitempty"`
	Techniques     []string `json:"techniques,omitempty"`
	Implementation string   `json:"implementation"`
	Prerequisites  []string `json:"prerequisites"`
	Limitations    []string `json:"limitations"`
	Verification   string   `json:"verification"`
	References     []string `json:"references,omitempty"`
}

func Parse(r io.Reader) (Catalog, error) {
	var c Catalog
	d := json.NewDecoder(r)
	d.DisallowUnknownFields()
	if err := d.Decode(&c); err != nil {
		return c, err
	}
	var extra any
	if err := d.Decode(&extra); err != io.EOF {
		if err == nil {
			return c, errors.New("multiple JSON values")
		}
		return c, err
	}
	if err := Validate(c); err != nil {
		return c, err
	}
	return c, nil
}
func Validate(c Catalog) error {
	if c.Schema != "bulwark/catalog@1" || strings.TrimSpace(c.Version) == "" {
		return errors.New("invalid catalog schema or version")
	}
	knownID := map[string]bool{}
	for _, e := range c.Entries {
		if strings.TrimSpace(e.ID) == "" || knownID[e.ID] {
			return fmt.Errorf("empty or duplicate entry id %q", e.ID)
		}
		knownID[e.ID] = true
	}
	for _, e := range c.Entries {
		if strings.TrimSpace(e.Name) == "" || strings.TrimSpace(e.Implementation) == "" {
			return fmt.Errorf("%s missing name or implementation", e.ID)
		}
		if len(e.Platforms) == 0 || len(e.Modes) == 0 || len(e.Prerequisites) == 0 || len(e.Limitations) == 0 {
			return fmt.Errorf("%s missing platforms, modes, prerequisites, or limitations", e.ID)
		}
		for _, p := range e.Platforms {
			if p != "android" && p != "ios" {
				return fmt.Errorf("%s unknown platform %q", e.ID, p)
			}
		}
		for _, m := range e.Modes {
			if m != "runtime" && m != "static" && m != "simulate" {
				return fmt.Errorf("%s unknown mode %q", e.ID, m)
			}
		}
		if e.SignalType != "" && !signalTypes[e.SignalType] {
			return fmt.Errorf("%s unknown signal type %q", e.ID, e.SignalType)
		}
		if e.Verification != "verified" && e.Verification != "partial" && e.Verification != "not_exercised" {
			return fmt.Errorf("%s invalid verification", e.ID)
		}
		for _, ref := range e.References {
			if !knownID[ref] {
				return fmt.Errorf("%s has broken reference %q", e.ID, ref)
			}
		}
	}
	return nil
}
func Load() (Catalog, error) {
	b, e := embeddedFS.ReadFile("embedded.json")
	if e != nil {
		return Catalog{}, e
	}
	return Parse(bytes.NewReader(b))
}
func Canonical(r io.Reader) ([]byte, error) {
	c, e := Parse(r)
	if e != nil {
		return nil, e
	}
	return json.MarshalIndent(c, "", "  ")
}
func CheckFile(path string, expected []byte) error {
	b, e := os.ReadFile(path)
	if e != nil {
		return e
	}
	if !bytes.Equal(b, expected) {
		return errors.New("embedded catalog differs from canonical catalog")
	}
	return nil
}
