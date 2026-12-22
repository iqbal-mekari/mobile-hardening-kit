package reporting

import (
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"path/filepath"
	"sort"
	"strings"

	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/model"
)

const SARIFSchema = "https://json.schemastore.org/sarif-2.1.0.json"

type SARIF struct {
	Version string     `json:"version"`
	Schema  string     `json:"$schema"`
	Runs    []SARIFRun `json:"runs"`
}
type SARIFRun struct {
	Tool    SARIFTool     `json:"tool"`
	Results []SARIFResult `json:"results"`
}
type SARIFTool struct {
	Driver SARIFDriver `json:"driver"`
}
type SARIFDriver struct {
	Name           string `json:"name"`
	InformationURI string `json:"informationUri,omitempty"`
}
type SARIFResult struct {
	RuleID       string            `json:"ruleId"`
	Level        string            `json:"level"`
	Message      SARIFMessage      `json:"message"`
	Fingerprints map[string]string `json:"fingerprints,omitempty"`
	Properties   map[string]string `json:"properties,omitempty"`
}
type SARIFMessage struct {
	Text string `json:"text"`
}

func JSON(r model.Report) ([]byte, error) {
	r = safeReport(r)
	if err := r.Validate(); err != nil {
		return nil, err
	}
	return json.MarshalIndent(r, "", "  ")
}
func ToSARIF(r model.Report) ([]byte, error) {
	r = safeReport(r)
	if err := r.Validate(); err != nil {
		return nil, err
	}
	results := make([]SARIFResult, 0, len(r.Findings)+len(r.Protections))
	for _, f := range r.Findings {
		lvl := string(f.Severity)
		if f.Severity == model.Critical || f.Severity == model.High {
			lvl = "error"
		} else if f.Severity == model.Medium || f.Severity == model.Low {
			lvl = "warning"
		} else {
			lvl = "note"
		}
		results = append(results, SARIFResult{RuleID: f.CheckID, Level: lvl, Message: SARIFMessage{Text: f.Title + ": " + f.Description}, Fingerprints: map[string]string{"bulwark/v1": f.Fingerprint}})
	}
	for _, p := range r.Protections {
		results = append(results, SARIFResult{
			RuleID: p.ID, Level: "note",
			Message:    SARIFMessage{Text: "Protection inventory, not a problem. " + p.Name + ": " + string(p.State) + ". " + p.Reason + ". " + p.Limitation},
			Properties: map[string]string{"category": "protection", "state": string(p.State), "layer": p.Layer},
		})
	}
	return json.MarshalIndent(SARIF{Version: "2.1.0", Schema: SARIFSchema, Runs: []SARIFRun{{Tool: SARIFTool{Driver: SARIFDriver{Name: "mhk-bulwark"}}, Results: results}}}, "", "  ")
}
func Markdown(r model.Report) ([]byte, error) {
	r = safeReport(r)
	if err := r.Validate(); err != nil {
		return nil, err
	}
	var b strings.Builder
	fmt.Fprintf(&b, "# Bulwark report\n\n- Artifact: `%s`\n- Platform: %s\n- Outcome: %s\n\n## Findings\n", codeText(r.Artifact.SHA256), plainText(string(r.Artifact.Platform)), plainText(string(r.Outcome)))
	if len(r.Findings) == 0 {
		b.WriteString("\nNo findings reported.\n")
	}
	for _, f := range r.Findings {
		fmt.Fprintf(&b, "\n### %s — %s\n\n%s\n\nSeverity: %s; confidence: %s\n", plainText(f.Title), plainText(string(f.Severity)), plainText(f.Description), plainText(string(f.Severity)), plainText(string(f.Confidence)))
		for _, e := range f.Evidence {
			fmt.Fprintf(&b, "\n- Evidence (%s): %s", plainText(e.Kind), plainText(e.Detail))
			if e.Location != "" {
				fmt.Fprintf(&b, " at `%s`", codeText(e.Location))
			}
			b.WriteByte('\n')
		}
	}
	if len(r.Protections) > 0 {
		b.WriteString("\n## Protections\n\nStatic evidence of protections in the artifact. \"unknown\" does not mean absent, and no entry was verified at runtime.\n")
	}
	for _, p := range r.Protections {
		fmt.Fprintf(&b, "\n### %s: %s\n\n%s\n", plainText(p.Name), plainText(string(p.State)), plainText(p.Reason))
		for _, e := range p.Evidence {
			fmt.Fprintf(&b, "\n- Evidence (%s): %s", plainText(e.Kind), plainText(e.Detail))
			if e.Location != "" {
				fmt.Fprintf(&b, " at `%s`", codeText(e.Location))
			}
		}
		fmt.Fprintf(&b, "\n- Limitation: %s\n", plainText(p.Limitation))
	}
	if len(r.Limitations) > 0 {
		b.WriteString("\n## Limitations\n")
		for _, l := range r.Limitations {
			fmt.Fprintf(&b, "\n- %s", plainText(l))
		}
	}
	return []byte(b.String()), nil
}

// plainText makes artifact-controlled text inert in Markdown. Entities cannot
// open a link, an image, a code span or emphasis, and no automatic link forms.
func plainText(s string) string {
	return markdownText.Replace(html.EscapeString(s))
}

var markdownText = strings.NewReplacer(
	"[", "&#91;", "]", "&#93;", "`", "&#96;", "*", "&#42;", "\\", "&#92;", "://", "&#58;//", "\r", " ", "\n", " ",
)

// codeText prepares text for a code span, where entities are not decoded. A
// backtick would close the span.
func codeText(s string) string {
	return strings.NewReplacer("`", "'", "\r", " ", "\n", " ").Replace(html.EscapeString(s))
}
func safeReport(r model.Report) model.Report {
	for i := range r.Checks {
		r.Checks[i].ID = redactText(r.Checks[i].ID)
		r.Checks[i].Reason = redactText(r.Checks[i].Reason)
		for j := range r.Checks[i].Evidence {
			r.Checks[i].Evidence[j].Source = redactText(r.Checks[i].Evidence[j].Source)
			r.Checks[i].Evidence[j].Detail = redactText(r.Checks[i].Evidence[j].Detail)
			r.Checks[i].Evidence[j].Location = redactText(r.Checks[i].Evidence[j].Location)
		}
	}
	for i := range r.Findings {
		f := &r.Findings[i]
		f.ID = redactText(f.ID)
		f.CheckID = redactText(f.CheckID)
		f.Title = redactText(f.Title)
		f.Description = redactText(f.Description)
		f.Fingerprint = redactText(f.Fingerprint)
		for j := range f.Evidence {
			f.Evidence[j].Source = redactText(f.Evidence[j].Source)
			f.Evidence[j].Detail = redactText(f.Evidence[j].Detail)
			f.Evidence[j].Location = redactText(f.Evidence[j].Location)
		}
	}
	r.Protections = append([]model.Protection(nil), r.Protections...)
	for i := range r.Protections {
		p := &r.Protections[i]
		p.Name = redactText(p.Name)
		p.Reason = redactText(p.Reason)
		p.Limitation = redactText(p.Limitation)
		p.Evidence = append([]model.Evidence{}, p.Evidence...)
		for j := range p.Evidence {
			p.Evidence[j].Source = redactText(p.Evidence[j].Source)
			p.Evidence[j].Detail = redactText(p.Evidence[j].Detail)
			p.Evidence[j].Location = redactText(p.Evidence[j].Location)
		}
	}
	for i := range r.Limitations {
		r.Limitations[i] = redactText(r.Limitations[i])
	}
	return r
}
func redactText(s string) string {
	for _, prefix := range []string{"api_key=", "apikey=", "token=", "password=", "secret="} {
		searchFrom := 0
		for searchFrom < len(s) {
			rel := indexASCIIFold(s[searchFrom:], prefix)
			if rel < 0 {
				break
			}
			at := searchFrom + rel
			end := at + len(prefix)
			for end < len(s) && s[end] != ' ' && s[end] != '\n' && s[end] != '\r' && s[end] != '&' && s[end] != ',' && s[end] != ';' {
				end++
			}
			replacement := prefix + "[REDACTED]"
			s = s[:at] + replacement + s[end:]
			searchFrom = at + len(replacement)
		}
	}
	for start := 0; start+20 <= len(s); start++ {
		if !hasASCIIFoldPrefix(s[start:], "AKIA") {
			continue
		}
		end := start + 20
		valid := true
		for i := start; i < end; i++ {
			c := s[i]
			if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9') {
				valid = false
				break
			}
		}
		if valid {
			s = s[:start] + "[REDACTED]" + s[end:]
			start += len("[REDACTED]") - 1
		}
	}
	for {
		start := indexASCIIFold(s, "-----BEGIN ")
		if start < 0 {
			break
		}
		marker := indexASCIIFold(s[start:], "PRIVATE KEY-----")
		if marker < 0 {
			break
		}
		endStart := indexASCIIFold(s[start+marker+len("PRIVATE KEY-----"):], "-----END ")
		if endStart < 0 {
			break
		}
		endStart += start + marker + len("PRIVATE KEY-----")
		endMarker := strings.Index(s[endStart+len("-----END "):], "-----")
		if endMarker < 0 {
			break
		}
		end := endStart + len("-----END ") + endMarker + 5
		s = s[:start] + "[REDACTED PRIVATE KEY]" + s[end:]
	}
	return s
}

func indexASCIIFold(s, pattern string) int {
	for i := 0; i+len(pattern) <= len(s); i++ {
		if hasASCIIFoldPrefix(s[i:], pattern) {
			return i
		}
	}
	return -1
}

func hasASCIIFoldPrefix(s, pattern string) bool {
	if len(s) < len(pattern) {
		return false
	}
	for i := range pattern {
		a, b := s[i], pattern[i]
		if a >= 'A' && a <= 'Z' {
			a += 'a' - 'A'
		}
		if b >= 'A' && b <= 'Z' {
			b += 'a' - 'A'
		}
		if a != b {
			return false
		}
	}
	return true
}

// SafeFilename strips directories and restricts export names to inert ASCII.
func SafeFilename(name string) string {
	base := filepath.Base(strings.ReplaceAll(name, "\\", "/"))
	var b strings.Builder
	for _, r := range base {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '.' || r == '-' || r == '_' {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
		if b.Len() >= 96 {
			break
		}
	}
	result := strings.Trim(b.String(), ".")
	if result == "" || result == ".." {
		return "report"
	}
	return result
}

type Policy struct {
	RequiredChecks []string
	FailSeverities []model.Severity
}
type Classification struct {
	ExitCode   int    `json:"exit_code"`
	Passed     bool   `json:"passed"`
	Incomplete bool   `json:"incomplete"`
	Reason     string `json:"reason"`
}

// ClassifyExit implements 0 pass, 1 policy fail, 2 usage/config, 3 artifact, 4 analyzer/toolchain, 5 authorization, 10 internal.
func ClassifyExit(r model.Report, p Policy, failureCode int) Classification {
	if failureCode != 0 {
		switch failureCode {
		case 2, 3, 4, 5, 10:
			return Classification{ExitCode: failureCode, Reason: "operation failed"}
		default:
			return Classification{ExitCode: 10, Reason: "internal failure"}
		}
	}
	supported := map[string]model.Outcome{}
	for _, c := range r.Checks {
		supported[c.ID] = c.Outcome
	}
	incomplete := false
	for _, id := range p.RequiredChecks {
		o, ok := supported[id]
		if !ok || o == model.Unsupported || o == model.Unavailable || o == model.Error || o == model.NotConfigured {
			incomplete = true
		}
	}
	if incomplete {
		return Classification{ExitCode: 1, Incomplete: true, Reason: "required coverage is incomplete"}
	}
	fails := map[model.Severity]bool{}
	for _, s := range p.FailSeverities {
		fails[s] = true
	}
	for _, f := range r.Findings {
		if fails[f.Severity] {
			return Classification{ExitCode: 1, Reason: "policy finding"}
		}
	}
	return Classification{ExitCode: 0, Passed: true, Reason: "policy passed"}
}

type DiffClass string

const (
	New             DiffClass = "new"
	Existing        DiffClass = "existing"
	Resolved        DiffClass = "resolved"
	UnsupportedDiff DiffClass = "unsupported"
)

type DiffItem struct {
	Class       DiffClass      `json:"classification"`
	Fingerprint string         `json:"fingerprint"`
	Finding     *model.Finding `json:"finding,omitempty"`
}
type DiffResult struct {
	Schema            string     `json:"schema"`
	Items             []DiffItem `json:"items"`
	ProvenanceChanged bool       `json:"provenance_changed"`
}

func Diff(current, baseline model.Report, currentProv, baselineProv string) (DiffResult, error) {
	if current.Schema != model.ReportSchema || baseline.Schema != model.ReportSchema {
		return DiffResult{}, errors.New("unsupported report schema")
	}
	a, b := map[string]model.Finding{}, map[string]model.Finding{}
	for _, f := range current.Findings {
		if f.Fingerprint != "" {
			a[f.Fingerprint] = f
		}
	}
	for _, f := range baseline.Findings {
		if f.Fingerprint != "" {
			b[f.Fingerprint] = f
		}
	}
	keys := map[string]bool{}
	for k := range a {
		keys[k] = true
	}
	for k := range b {
		keys[k] = true
	}
	ordered := make([]string, 0, len(keys))
	for k := range keys {
		ordered = append(ordered, k)
	}
	sort.Strings(ordered)
	out := DiffResult{Schema: "bulwark/diff@1", ProvenanceChanged: currentProv != baselineProv, Items: []DiffItem{}}
	for _, k := range ordered {
		x, xok := a[k]
		_, yok := b[k]
		if xok && yok {
			x = safeReport(model.Report{Findings: []model.Finding{x}}).Findings[0]
			out.Items = append(out.Items, DiffItem{Class: Existing, Fingerprint: redactText(k), Finding: &x})
		} else if xok {
			x = safeReport(model.Report{Findings: []model.Finding{x}}).Findings[0]
			out.Items = append(out.Items, DiffItem{Class: New, Fingerprint: redactText(k), Finding: &x})
		} else if yok {
			out.Items = append(out.Items, DiffItem{Class: Resolved, Fingerprint: redactText(k)})
		}
	}
	for _, c := range current.Checks {
		if c.Outcome == model.Unsupported || c.Outcome == model.Unavailable || c.Outcome == model.Error {
			out.Items = append(out.Items, DiffItem{Class: UnsupportedDiff, Fingerprint: redactText(c.ID)})
		}
	}
	return out, nil
}
