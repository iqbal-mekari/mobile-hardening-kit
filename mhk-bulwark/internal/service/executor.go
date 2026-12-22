package service

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/analysis"
	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/engines"
	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/jobs"
	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/lab"
	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/model"
	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/reporting"
	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/store"
	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/toolchain"
	"howett.net/plist"
)

func (s *Service) outputDir(jobID string) string { return filepath.Join(s.root, "outputs", jobID) }

func (s *Service) progress(exec *jobs.Execution, phase, message string) {
	_ = exec.Progress(model.Progress{Phase: phase, Message: message})
}

// execute is the single shared executor for detect, decompile, diff and
// simulate. Nothing runs before the durable authorization receipt verifies.
func (s *Service) execute(ctx context.Context, exec *jobs.Execution) error {
	job, err := exec.Job()
	if err != nil {
		return execFail(ExitInternal, "job state is unavailable", err)
	}
	release := s.beginJob(job)
	defer release()
	if err = s.verifyAuthorization(job); err != nil {
		return s.failJob(ctx, exec, err)
	}
	switch job.Request.Operation {
	case model.Detect:
		err = s.runDetect(ctx, exec, job)
	case model.Decompile:
		err = s.runDecompile(ctx, exec, job)
	case model.Diff:
		err = s.runDiff(ctx, exec, job)
	case model.Simulate:
		err = s.runSimulate(ctx, exec, job)
	default:
		err = execFail(ExitUsage, "unsupported operation", nil)
	}
	if err != nil {
		return s.failJob(ctx, exec, err)
	}
	return nil
}

// failJob records a structured failure. Errors are never converted to a clean
// result: the job fails with a public-safe message and an exit class.
func (s *Service) failJob(ctx context.Context, exec *jobs.Execution, err error) error {
	var cleanupErr *model.OutputCleanupError
	if ctx.Err() != nil && !errors.As(err, &cleanupErr) {
		return ctx.Err()
	}
	var ee *execError
	code := ExitCodeFor(err)
	msg := "internal error"
	var se *Error
	switch {
	case errors.As(err, &cleanupErr):
		msg = cleanupErr.Error()
	case errors.As(err, &ee):
		msg = ee.msg
	case errors.As(err, &se):
		msg = se.Message
	}
	if job, jobErr := exec.Job(); jobErr == nil && job.Result != nil && job.Result.ReportID != "" {
		return execFail(code, msg, err)
	}
	_ = exec.SetResult(model.JobResult{Outcome: model.Error, Summary: msg, ExitCode: &code, CoverageStatus: "unavailable"})
	return execFail(code, msg, err)
}

func (s *Service) beginJob(job model.Job) func() {
	ids := []string{job.Request.ArtifactID}
	if job.Request.CompareArtifactID != "" {
		ids = append(ids, job.Request.CompareArtifactID)
	}
	s.mu.Lock()
	for _, id := range ids {
		s.activeArt[id]++
	}
	s.mu.Unlock()
	s.ws.Pin(job.ID)
	return func() {
		s.ws.Unpin(job.ID)
		now := s.now()
		s.mu.Lock()
		for _, id := range ids {
			if s.activeArt[id] > 0 {
				s.activeArt[id]--
			}
		}
		s.mu.Unlock()
		for _, id := range ids {
			if validID(id) {
				_ = os.Chtimes(filepath.Join(s.inspectionDir(id), "inspection.json"), now, now)
			}
		}
	}
}

// ---- static analysis ----

func (s *Service) analyze(ctx context.Context, art model.Artifact, rec *inspectionRecord, engineChecks []model.Check, strs []analysis.StringEvidence) (analysis.Result, error) {
	req := analysis.Request{
		Artifact: art, Inspection: rec.Inspection, Root: s.treePath(art.Identity.ID), Strings: strs,
		EngineChecks: engineChecks, SecretKey: s.workspaceKey(), ExpectedSignerSHA256: s.cfg.ExpectedSigners[art.Identity.AppID],
		Entitlements: s.collectEntitlements(ctx, art, rec), Now: s.now(),
	}
	res, err := analysis.Analyze(ctx, req)
	if err != nil {
		if ctx.Err() != nil {
			return analysis.Result{}, ctx.Err()
		}
		return analysis.Result{}, execFail(ExitArtifact, "static analysis of the retained extraction failed", err)
	}
	return res, nil
}

type iosBundleDir struct{ path, bundleID string }

// iosBundles lists .app/.appex bundles with identity from their Info.plist in
// the retained extraction.
func (s *Service) iosBundles(rec *inspectionRecord, tree string) []iosBundleDir {
	var out []iosBundleDir
	for _, f := range rec.Inspection.Files {
		p := strings.ReplaceAll(f.Path, "\\", "/")
		if !strings.EqualFold(filepath.Base(p), "Info.plist") || f.Size > 16<<20 {
			continue
		}
		dir := filepath.ToSlash(filepath.Dir(p))
		lower := strings.ToLower(dir)
		if !strings.HasSuffix(lower, ".app") && !strings.HasSuffix(lower, ".appex") {
			continue
		}
		b, err := os.ReadFile(filepath.Join(tree, filepath.FromSlash(p)))
		if err != nil {
			continue
		}
		var info map[string]any
		if _, err = plist.Unmarshal(b, &info); err != nil {
			continue
		}
		id, _ := info["CFBundleIdentifier"].(string)
		if id == "" {
			continue
		}
		out = append(out, iosBundleDir{path: dir, bundleID: id})
		if len(out) >= 32 {
			break
		}
	}
	return out
}

// collectEntitlements gathers signature-verified entitlements through the
// configured codesign. Missing evidence stays unavailable; nothing is guessed.
func (s *Service) collectEntitlements(ctx context.Context, art model.Artifact, rec *inspectionRecord) []analysis.EntitlementsEvidence {
	codesign := s.cfg.ToolPaths["codesign"]
	if art.Identity.Platform != model.IOS || rec.Inspection.IOS == nil || runtime.GOOS != "darwin" || codesign == "" {
		return nil
	}
	tree := s.treePath(art.Identity.ID)
	var out []analysis.EntitlementsEvidence
	for _, b := range s.iosBundles(rec, tree) {
		if ctx.Err() != nil {
			return out
		}
		target := filepath.Join(tree, filepath.FromSlash(b.path))
		verify, err := s.runHost(ctx, codesign, []string{"--verify", "--strict", target}, nil, "")
		if err != nil || verify.ExitCode != 0 {
			continue
		}
		res, err := s.runHost(ctx, codesign, []string{"-d", "--entitlements", ":-", target}, nil, "")
		if err != nil || res.ExitCode != 0 {
			continue
		}
		values := map[string]any{}
		if trimmed := strings.TrimSpace(string(res.Stdout)); trimmed != "" {
			if _, err = plist.Unmarshal([]byte(trimmed), &values); err != nil {
				continue
			}
		}
		out = append(out, analysis.EntitlementsEvidence{BundleID: b.bundleID, BundlePath: b.path, Values: values, Source: "codesign", SignatureVerified: true})
	}
	return out
}

func (s *Service) runDetect(ctx context.Context, exec *jobs.Execution, job model.Job) error {
	art, rec, err := s.loadInspected(ctx, job.Request.ArtifactID)
	if err != nil {
		return err
	}
	s.progress(exec, "analyze", "analyzing the retained extraction")
	res, err := s.analyze(ctx, art, rec, nil, nil)
	if err != nil {
		return err
	}
	report := finalizeStatic(job, art, res.Report, model.Detect, nil)
	return s.completeJob(exec, job, report, policyFor(job.Request.Options.Profile, report), "detection")
}

// ---- decompile ----

func (s *Service) newEngine() (*engines.Engine, error) {
	tools := map[string]string{}
	for k, v := range s.cfg.Engine.Tools {
		tools[k] = v
	}
	add := func(name, p string) {
		if p == "" {
			return
		}
		if st, err := os.Stat(p); err == nil && st.Mode().IsRegular() {
			tools[name] = p
		}
	}
	if prefix := s.cfg.ToolPrefix; prefix != "" {
		add("jadx", filepath.Join(prefix, "jadx", "bin", "jadx"))
		add("apktool", filepath.Join(prefix, "apktool", "apktool.jar"))
		add("r2flutter", filepath.Join(prefix, "r2flutter", "bin", "r2flutter"))
		add("aotopsy", filepath.Join(prefix, "aotopsy", "aotopsy"))
	}
	for _, name := range []string{"jadx", "apktool", "r2flutter", "aotopsy"} {
		add(name, s.cfg.ToolPaths[name])
	}
	add("java", s.cfg.JavaPath)
	add("otool", s.cfg.ToolPaths["otool"])
	add("nm", s.cfg.ToolPaths["nm"])
	cfg := s.cfg.Engine
	cfg.Tools = tools
	pins, err := s.loadPins()
	if err != nil {
		return nil, err
	}
	merged := map[string]toolchain.Pin{}
	for k, v := range cfg.Pins {
		merged[k] = v
	}
	for k, v := range pins {
		merged[k] = v
	}
	cfg.Pins = merged
	return engines.New(cfg)
}

func (s *Service) runDecompile(ctx context.Context, exec *jobs.Execution, job model.Job) error {
	art, rec, err := s.loadInspected(ctx, job.Request.ArtifactID)
	if err != nil {
		return err
	}
	eng, err := s.newEngine()
	if err != nil {
		return execFail(ExitToolchain, "analysis toolchain is unavailable", err)
	}
	blob, err := s.ws.ArtifactPath(art.Identity.ID)
	if err != nil {
		return notFound("artifact not found")
	}
	out := s.outputDir(job.ID)
	opts := job.Request.Options
	s.progress(exec, "decompile", "running the analysis backend")
	result, err := eng.Run(ctx, engines.Request{JobID: job.ID, Artifact: art, Inspection: rec.Inspection, InputPath: blob, ExtractedDir: s.treePath(art.Identity.ID), OutputDir: out, ABI: opts.ABI, Backend: opts.Backend, Profile: opts.Profile, SourceAccess: s.cfg.SourceAccess})
	if err != nil {
		var cleanupErr *model.OutputCleanupError
		if errors.As(err, &cleanupErr) {
			return err
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
	}
	if err == nil || len(result.Files) > 0 {
		if saveErr := s.ws.SaveFiles(job.ID, result.Files); saveErr != nil {
			return internal(saveErr)
		}
	}
	var unsupported *model.UnsupportedInputError
	if err != nil && !errors.As(err, &unsupported) {
		report := failedDecompileReport(job, art, result, err, s.now())
		if saveErr := s.completeJobWithFailure(exec, job, report, reporting.Policy{RequiredChecks: []string{"decompile.output"}}, "decompile", ExitToolchain); saveErr != nil {
			return saveErr
		}
		return execFail(ExitToolchain, "analysis backend failed: "+sanitizeDetail(err.Error()), err)
	}
	strs := make([]analysis.StringEvidence, 0, len(result.Strings))
	for _, v := range result.Strings {
		strs = append(strs, analysis.StringEvidence{Value: v.Value, Path: v.Path, Offset: v.Offset, Precision: v.Precision, Backend: v.Backend})
	}
	s.progress(exec, "analyze", "analyzing the retained extraction and backend output")
	res, err := s.analyze(ctx, art, rec, result.Checks, strs)
	if err != nil {
		return err
	}
	if unsupported != nil {
		report := unsupportedDecompileReport(job, art, res.Report, result, unsupported)
		return s.completeJob(exec, job, report, reporting.Policy{RequiredChecks: []string{"decompile.output"}}, "decompile")
	}
	counts := map[string]int{}
	for _, f := range result.Files {
		counts[f.Classification]++
	}
	evidence := []model.Evidence{}
	classes := make([]string, 0, len(counts))
	for c := range counts {
		classes = append(classes, c)
	}
	sort.Strings(classes)
	for _, c := range classes {
		evidence = append(evidence, model.Evidence{Kind: "generated_files", Detail: c + ": " + strconv.Itoa(counts[c])})
	}
	for _, p := range result.Provenance {
		if len(evidence) < 64 {
			evidence = append(evidence, model.Evidence{Kind: cleanText(p.Kind, 120), Source: cleanText(p.Source, 200), Detail: sanitizeDetail(p.Detail)})
		}
	}
	extra := []model.Check{{ID: "decompile.output", Outcome: model.Observed, Reason: "backend output was indexed; contents are source-gated", Evidence: evidence}}
	limits := make([]string, 0, len(result.Limitations))
	for _, l := range result.Limitations {
		limits = append(limits, sanitizeDetail(l))
	}
	report := finalizeStatic(job, art, res.Report, model.Decompile, extra)
	report.Limitations = boundedLimitations(append(report.Limitations, limits...))
	return s.completeJob(exec, job, report, policyFor(job.Request.Options.Profile, report), "decompile")
}

func unsupportedDecompileReport(job model.Job, art model.Artifact, base model.Report, result engines.Result, refusal *model.UnsupportedInputError) model.Report {
	reason := sanitizeDetail(refusal.Reason)
	if reason == "" {
		reason = "backend capability does not support this input"
	}
	evidence := []model.Evidence{{Kind: "unsupported_capability", Source: cleanText(refusal.Capability, 120), Detail: reason}}
	if len(result.Files) > 0 {
		evidence = append(evidence, model.Evidence{Kind: "partial_output", Detail: strconv.Itoa(len(result.Files)) + " safe indexed file(s) retained"})
	}
	for _, provenance := range result.Provenance {
		if len(evidence) >= 64 {
			break
		}
		evidence = append(evidence, model.Evidence{Kind: cleanText(provenance.Kind, 120), Source: cleanText(provenance.Source, 200), Detail: sanitizeDetail(provenance.Detail)})
	}
	check := model.Check{ID: "decompile.output", Outcome: model.Unsupported, Reason: reason, Evidence: evidence}
	report := finalizeStatic(job, art, base, model.Decompile, []model.Check{check})
	if len(report.Findings) == 0 && report.Outcome != model.Error {
		report.Outcome = model.Unsupported
	}
	limitations := []string{"backend capability refusal; requested analysis is incomplete"}
	for _, limitation := range result.Limitations {
		limitations = append(limitations, sanitizeDetail(limitation))
	}
	report.Limitations = boundedLimitations(append(report.Limitations, limitations...))
	return report
}

// ---- diff ----

func provenanceKey(inv analysis.Inventory) string {
	p := inv.Provenance
	return p.Analyzer + "|" + p.Catalog + "|" + strings.Join(p.BackendVersions, ",")
}

func (s *Service) runDiff(ctx context.Context, exec *jobs.Execution, job model.Job) error {
	cur, curRec, err := s.loadInspected(ctx, job.Request.ArtifactID)
	if err != nil {
		return err
	}
	base, baseRec, err := s.loadInspected(ctx, job.Request.CompareArtifactID)
	if err != nil {
		return err
	}
	s.progress(exec, "analyze", "analyzing the current artifact")
	curRes, err := s.analyze(ctx, cur, curRec, nil, nil)
	if err != nil {
		return err
	}
	s.progress(exec, "analyze", "analyzing the comparison artifact")
	baseRes, err := s.analyze(ctx, base, baseRec, nil, nil)
	if err != nil {
		return err
	}
	invDiff, err := analysis.DiffInventory(curRes.Inventory, baseRes.Inventory)
	if err != nil {
		return execFail(ExitArtifact, "artifacts cannot be compared", err)
	}
	findingDiff, err := reporting.Diff(curRes.Report, baseRes.Report, provenanceKey(curRes.Inventory), provenanceKey(baseRes.Inventory))
	if err != nil {
		return execFail(ExitInternal, "finding comparison failed", err)
	}
	changed := 0
	unsupported := 0
	evidence := []model.Evidence{}
	for _, c := range invDiff.Changes {
		if c.Classification == "unsupported" {
			unsupported++
		} else {
			changed++
		}
		if len(evidence) < 64 {
			detail := c.Classification + " " + c.Kind + " " + c.Key
			if c.Before != "" || c.After != "" {
				detail += ": " + c.Before + " -> " + c.After
			}
			evidence = append(evidence, model.Evidence{Kind: "inventory_change", Detail: sanitizeDetail(detail)})
		}
	}
	inventoryOutcome := model.NotDetected
	inventoryReason := "no inventory differences were found in complete coverage"
	switch {
	case changed > 0:
		inventoryOutcome, inventoryReason = model.Observed, strconv.Itoa(changed)+" inventory difference(s) were found"
	case unsupported > 0:
		inventoryOutcome, inventoryReason = model.Unsupported, "the artifacts are not comparable on every dimension"
	case len(invDiff.Limitations) > 0:
		inventoryOutcome, inventoryReason = model.Unavailable, "coverage is limited, so absence of differences is not established"
	}
	newFindings := 0
	gaps := 0
	findings := []model.Finding{}
	for _, item := range findingDiff.Items {
		switch item.Class {
		case reporting.New:
			newFindings++
			if item.Finding != nil && len(findings) < 100 {
				f := *item.Finding
				f.CheckID = "diff.findings"
				findings = append(findings, f)
			}
		case reporting.UnsupportedDiff:
			gaps++
		}
	}
	findings = append(findings, diffFindings(invDiff.Changes, cur.Identity.SHA256)...)
	if len(findings) > 200 {
		findings = findings[:200]
	}
	findingOutcome := model.NotDetected
	if newFindings > 0 {
		findingOutcome = model.Observed
	}
	coverageOutcome, coverageReason := model.NotDetected, "no required check was unavailable or unsupported"
	if gaps > 0 {
		coverageOutcome, coverageReason = model.Unavailable, strconv.Itoa(gaps)+" check(s) were unavailable, unsupported or errored; they are not treated as resolved"
	}
	report := model.Report{
		Schema: model.ReportSchema, ID: "report-" + job.ID, Artifact: cur.Identity, Operation: model.Diff,
		Checks: []model.Check{
			{ID: "diff.inventory", Outcome: inventoryOutcome, Reason: inventoryReason, Evidence: evidence},
			{ID: "diff.findings", Outcome: findingOutcome, Reason: strconv.Itoa(newFindings) + " new finding(s) relative to the comparison artifact", Evidence: []model.Evidence{}},
			{ID: "diff.coverage", Outcome: coverageOutcome, Reason: coverageReason, Evidence: []model.Evidence{}},
		},
		Findings:    findings,
		Limitations: boundedLimitations(append([]string{"comparison artifact " + base.Identity.SHA256, "provenance changed: " + strconv.FormatBool(invDiff.ProvenanceChanged || findingDiff.ProvenanceChanged)}, invDiff.Limitations...)),
		GeneratedAt: s.now().UTC(),
	}
	if len(invDiff.Changes) > 64 {
		report.Limitations = boundedLimitations(append(report.Limitations, strconv.Itoa(len(invDiff.Changes)-64)+" further inventory change(s) omitted from evidence"))
	}
	report.Outcome = overallOutcome(report.Checks, report.Findings)
	return s.completeJob(exec, job, report, reporting.Policy{RequiredChecks: []string{"diff.inventory", "diff.coverage"}, FailSeverities: []model.Severity{model.High, model.Critical}}, "comparison")
}

func diffFindings(changes []analysis.Change, artifactSHA string) []model.Finding {
	type rule struct {
		sev          model.Severity
		title, descr string
	}
	rules := map[string]rule{
		"signer_sha256":           {model.High, "Signing certificate changed", "The signing certificate differs from the comparison artifact."},
		"permission":              {model.Low, "Permission added", "A declared permission is new relative to the comparison artifact."},
		"ats_exception":           {model.Medium, "App Transport Security exception added", "An ATS exception is new relative to the comparison artifact."},
		"ios_bundled_image":       {model.Medium, "Bundled image added or changed", "A bundled Mach-O image is new or changed relative to the comparison artifact."},
		"ios_bundle_executable":   {model.Medium, "Bundle executable changed", "A bundle executable hash differs from the comparison artifact."},
		"entitlements":            {model.Medium, "Entitlements changed", "Signed entitlements differ from the comparison artifact."},
		"component":               {model.Low, "Component added", "A declared component is new relative to the comparison artifact."},
		"network_security_config": {model.Medium, "Network security configuration changed", "The referenced network security configuration differs."},
	}
	var out []model.Finding
	seen := map[string]bool{}
	for _, c := range changes {
		r, ok := rules[c.Kind]
		if !ok {
			continue
		}
		if (c.Kind == "permission" || c.Kind == "component" || c.Kind == "ats_exception") && c.Classification != "new" {
			continue
		}
		if c.Kind == "ios_bundled_image" && c.Classification == "resolved" {
			continue
		}
		sum := sha256.Sum256([]byte(artifactSHA + "\x00" + c.Kind + "\x00" + c.Key + "\x00" + c.Before + "\x00" + c.After))
		fp := hex.EncodeToString(sum[:])
		if seen[fp] {
			continue
		}
		seen[fp] = true
		detail := c.Classification + " " + c.Kind + " " + c.Key
		out = append(out, model.Finding{ID: "diff." + c.Kind + "." + fp[:12], CheckID: "diff.inventory", Severity: r.sev, Confidence: model.HighConfidence, Title: r.title, Description: r.descr, Fingerprint: fp, Evidence: []model.Evidence{{Kind: "inventory_change", Detail: sanitizeDetail(detail)}}})
		if len(out) >= 100 {
			break
		}
	}
	return out
}

// ---- report assembly and policy ----

var riskRules = map[string]struct {
	sev          model.Severity
	conf         model.Confidence
	title, descr string
}{
	"android.debuggable":                {model.High, model.HighConfidence, "Android build is debuggable", "The decoded manifest enables the debuggable attribute."},
	"android.allow_backup":              {model.Low, model.MediumConfidence, "Application backup is enabled", "The manifest enables or defaults to application backup."},
	"android.cleartext":                 {model.Medium, model.MediumConfidence, "Cleartext network traffic is permitted", "The manifest or target SDK default permits cleartext traffic."},
	"android.network_security_config":   {model.Medium, model.HighConfidence, "Network security config permits cleartext", "The referenced network security configuration permits cleartext traffic."},
	"android.component.exported":        {model.Medium, model.HighConfidence, "Exported component without permission", "A component is exported without a declared permission."},
	"android.instrumentation_libraries": {model.Low, model.LowConfidence, "Instrumentation library markers present", "Known instrumentation signatures were found as inventory evidence only; this does not establish runtime execution."},
	"ios.ats.exceptions":                {model.Medium, model.HighConfidence, "App Transport Security exceptions present", "Info.plist declares ATS exceptions."},
	"android.signer.matches_expected":   {model.High, model.HighConfidence, "Signer differs from the configured baseline", "The signing certificate differs from the operator-configured expected signer."},
	"ios.signature.matches_expected":    {model.High, model.HighConfidence, "Signer differs from the configured baseline", "The signing identity differs from the operator-configured expected signer."},
}

func failedDecompileReport(job model.Job, art model.Artifact, result engines.Result, cause error, generatedAt time.Time) model.Report {
	limitations := []string{"backend execution failed; indexed output, if any, is partial"}
	for _, limitation := range result.Limitations {
		limitations = append(limitations, sanitizeDetail(limitation))
	}
	if cause != nil {
		if detail := sanitizeDetail(cause.Error()); detail != "" {
			limitations = append(limitations, "backend error: "+cleanText(detail, 512))
		}
	}
	evidence := []model.Evidence{}
	if len(result.Files) > 0 {
		evidence = append(evidence, model.Evidence{Kind: "partial_output", Detail: strconv.Itoa(len(result.Files)) + " safe indexed file(s) retained"})
	}
	for _, provenance := range result.Provenance {
		if len(evidence) >= 64 {
			break
		}
		evidence = append(evidence, model.Evidence{
			Kind: cleanText(provenance.Kind, 120), Source: cleanText(provenance.Source, 200),
			Detail: sanitizeDetail(provenance.Detail),
		})
	}
	return model.Report{
		Schema: model.ReportSchema, ID: "report-" + job.ID, Operation: model.Decompile,
		Artifact: art.Identity, Outcome: model.Error,
		Checks:   []model.Check{{ID: "decompile.output", Outcome: model.Error, Reason: "analysis backend failed; partial output is incomplete", Evidence: evidence}},
		Findings: []model.Finding{}, Limitations: boundedLimitations(limitations), GeneratedAt: generatedAt,
	}
}

// finalizeStatic turns the analyzer report into the persisted job report. It
// adds findings only for facts the analyzer observed.
func finalizeStatic(job model.Job, art model.Artifact, r model.Report, op model.Operation, extra []model.Check) model.Report {
	r.ID = "report-" + job.ID
	r.Operation = op
	r.Artifact = art.Identity
	r.Checks = append(r.Checks, extra...)
	have := map[string]bool{}
	for _, f := range r.Findings {
		have[f.CheckID] = true
	}
	for _, c := range r.Checks {
		rule, ok := riskRules[c.ID]
		if !ok || c.Outcome != model.Observed || have[c.ID] {
			continue
		}
		fingerprint := staticFindingFingerprint(c.ID, art.Identity, c.Evidence)
		ev := append([]model.Evidence{}, c.Evidence...)
		r.Findings = append(r.Findings, model.Finding{ID: "finding." + c.ID, CheckID: c.ID, Severity: rule.sev, Confidence: rule.conf, Title: rule.title, Description: rule.descr, Fingerprint: fingerprint, Evidence: ev})
	}
	r.Limitations = boundedLimitations(r.Limitations)
	r.Outcome = overallOutcome(r.Checks, r.Findings)
	if r.GeneratedAt.IsZero() {
		r.GeneratedAt = time.Now().UTC()
	}
	return r
}

func staticFindingFingerprint(checkID string, identity model.ArtifactIdentity, evidence []model.Evidence) string {
	// Strings and string-only evidence cannot produce a JSON marshaling error.
	facts, _ := json.Marshal(struct {
		Platform model.Platform
		AppID    string
		CheckID  string
		Evidence []model.Evidence
	}{identity.Platform, identity.AppID, checkID, evidence})
	sum := sha256.Sum256(facts)
	return hex.EncodeToString(sum[:])
}

func boundedLimitations(in []string) []string {
	out := make([]string, 0, len(in))
	seen := map[string]bool{}
	for _, l := range in {
		l = cleanText(l, 2000)
		if l == "" || seen[l] {
			continue
		}
		seen[l] = true
		out = append(out, l)
		if len(out) >= 128 {
			break
		}
	}
	return out
}

// overallOutcome never reports not_detected unless every applicable check ran.
func overallOutcome(checks []model.Check, findings []model.Finding) model.Outcome {
	if len(findings) > 0 {
		return model.Observed
	}
	unavailable := false
	for _, c := range checks {
		switch c.Outcome {
		case model.Error:
			return model.Error
		case model.Unavailable:
			unavailable = true
		}
	}
	if unavailable {
		return model.Unavailable
	}
	return model.NotDetected
}

func policyFor(profile string, r model.Report) reporting.Policy {
	if profile == "strict" {
		var required []string
		for _, c := range r.Checks {
			if c.Outcome != model.Unsupported {
				required = append(required, c.ID)
			}
		}
		return reporting.Policy{RequiredChecks: required, FailSeverities: []model.Severity{model.Medium, model.High, model.Critical}}
	}
	required := []string{"android.debuggable", "android.allow_backup", "android.cleartext", "android.component.exported"}
	if r.Artifact.Platform == model.IOS {
		required = []string{"ios.ats.exceptions", "ios.encryption", "ios.entitlements"}
	}
	return reporting.Policy{RequiredChecks: required, FailSeverities: []model.Severity{model.High, model.Critical}}
}

// completeJob validates and persists the report, classifies policy exit and
// records the job result.
func (s *Service) completeJob(exec *jobs.Execution, job model.Job, report model.Report, policy reporting.Policy, label string) error {
	return s.completeJobWithFailure(exec, job, report, policy, label, 0)
}

func (s *Service) completeJobWithFailure(exec *jobs.Execution, job model.Job, report model.Report, policy reporting.Policy, label string, failureCode int) error {
	if err := report.Validate(); err != nil {
		return execFail(ExitInternal, "generated report failed validation", err)
	}
	if err := s.ws.SaveReport(report); err != nil {
		return internal(err)
	}
	class := reporting.ClassifyExit(report, policy, failureCode)
	passed, code := class.Passed, class.ExitCode
	coverage := make([]string, 0, len(report.Checks))
	status := "complete"
	for _, c := range report.Checks {
		coverage = append(coverage, c.ID+":"+string(c.Outcome))
		if c.Outcome == model.Unavailable || c.Outcome == model.Error || c.Outcome == model.Unsupported {
			status = "incomplete"
		}
	}
	summary := label + ": " + string(report.Outcome) + ", " + strconv.Itoa(len(report.Findings)) + " finding(s), " + strconv.Itoa(len(report.Checks)) + " check(s), policy exit " + strconv.Itoa(code)
	if err := exec.SetResult(model.JobResult{Outcome: report.Outcome, ReportID: report.ID, Summary: summary, Coverage: coverage, PolicyPassed: &passed, ExitCode: &code, CoverageStatus: status}); err != nil {
		return internal(err)
	}
	return nil
}

func (s *Service) failAfterVerifiedRestoration(exec *jobs.Execution, cause error) error {
	code := ExitInternal
	passed := false
	result := model.JobResult{
		Outcome: model.Error, Summary: "simulation report could not be recorded",
		PolicyPassed: &passed, ExitCode: &code, CoverageStatus: "unavailable",
	}
	if err := exec.SetResult(result); err != nil {
		return execFail(ExitInternal, result.Summary, errors.Join(cause, err))
	}
	if err := exec.FinishRestoration(true); err != nil {
		return execFail(ExitInternal, result.Summary, errors.Join(cause, err))
	}
	return execFail(ExitInternal, result.Summary, cause)
}

// ---- simulate ----

func (s *Service) runSimulate(ctx context.Context, exec *jobs.Execution, job model.Job) error {
	s.restorationGate.RLock()
	defer s.restorationGate.RUnlock()
	if s.recoveryBlocked(job.Request.DeviceID) {
		return execFail(ExitInternal, "device restoration is pending", nil)
	}
	art, rec, err := s.loadInspected(ctx, job.Request.ArtifactID)
	if err != nil {
		return err
	}
	if _, err = s.resolveDevice(ctx, job.Request.DeviceID); err != nil {
		return execFail(ExitToolchain, "device is unavailable", err)
	}
	lr, err := s.labRequest(job.ID, art, rec, job.Request.DeviceID, job.Request.ScenarioID)
	if err != nil {
		return err
	}
	var mu sync.Mutex
	var lastLease lab.Lease
	restoring := false
	lr.Hooks = lab.Hooks{
		Progress: func(jobID, phase, message string) {
			if jobID == job.ID {
				s.progress(exec, cleanText(phase, 64), sanitizeDetail(message))
			}
		},
		Journal: func(jobID string, lease lab.Lease) error {
			if jobID != job.ID {
				return errors.New("journal job mismatch")
			}
			data, merr := json.Marshal(lease)
			if merr != nil {
				return merr
			}
			mu.Lock()
			lastLease = lease
			mu.Unlock()
			return s.ws.SaveJournal(store.Journal{JobID: job.ID, DeviceID: job.Request.DeviceID, Pending: lease.Pending, Data: data})
		},
		Phase: func(jobID, phase string) error {
			if jobID != job.ID {
				return errors.New("phase job mismatch")
			}
			if phase != "restoring" {
				return exec.Progress(model.Progress{Phase: cleanText(phase, 64)})
			}
			mu.Lock()
			already := restoring
			restoring = true
			lease := lastLease
			mu.Unlock()
			if already {
				return nil
			}
			data, merr := json.Marshal(lease)
			if merr != nil {
				return merr
			}
			return exec.BeginRestoration(data)
		},
	}
	res, runErr := s.lab.Run(ctx, lr)
	mu.Lock()
	inRestoring := restoring
	lease := lastLease
	mu.Unlock()
	if runErr != nil {
		cancelled := ctx.Err() != nil
		if inRestoring {
			detail := cleanText(sanitizeDetail(res.Error), 256)
			if cancelled && res.Outcome != "" {
				detail = cleanText("lab outcome: "+cleanText(string(res.Outcome), 32)+"; "+detail, 256)
			}
			restored := res.Restoration == "complete" && !lease.Pending
			lease.Error = detail
			lease.Pending = !restored
			if restored {
				lease.Error = ""
			}
			data, _ := json.Marshal(lease)
			_ = s.ws.SaveJournal(store.Journal{JobID: job.ID, DeviceID: job.Request.DeviceID, Pending: !restored, Data: data})
			report := s.simulationReport(job, art, res)
			if detail != "" {
				report.Limitations = append(report.Limitations, detail)
			}
			if restored {
				report.Outcome = model.Error
				if err = s.completeJobWithFailure(exec, job, report,
					reporting.Policy{RequiredChecks: []string{"lab.action.performed", "lab.restoration"}, FailSeverities: []model.Severity{model.High, model.Critical}},
					"simulation", ExitToolchain); err != nil {
					return s.failAfterVerifiedRestoration(exec, err)
				}
				if err = exec.FinishRestoration(true); err != nil {
					return execFail(ExitInternal, "restoration could not be finalized", err)
				}
			} else if report.Validate() == nil {
				_ = s.ws.SaveReport(report)
			}
		}
		if cancelled {
			return ctx.Err()
		}
		if inRestoring {
			if res.Restoration == "complete" && !lease.Pending {
				if detail := cleanText(sanitizeDetail(res.Error), 256); detail != "" {
					return execFail(ExitToolchain, "lab run failed: "+detail, runErr)
				}
				return execFail(ExitToolchain, "lab run failed", runErr)
			}
			return execFail(ExitInternal, "simulation ended before restoration was verified", runErr)
		}
		return execFail(ExitToolchain, "lab run failed", runErr)
	}
	report := s.simulationReport(job, art, res)
	labFailed := res.Outcome == lab.OutcomeFailed || res.Outcome == lab.OutcomeNoObservation
	labCancelled := res.Outcome == lab.OutcomeCancelled
	if labFailed || labCancelled {
		report.Limitations = append(report.Limitations, "lab outcome: "+cleanText(string(res.Outcome), 32))
		if detail := sanitizeDetail(res.Error); detail != "" {
			report.Limitations = append(report.Limitations, cleanText(detail, 256))
		}
		report.Outcome = model.Error
	}
	restored := (res.Restoration == "complete" && (!inRestoring || !lease.Pending)) ||
		(res.Restoration == "" && !inRestoring)
	if !restored {
		if rerr := report.Validate(); rerr == nil {
			_ = s.ws.SaveReport(report)
		}
		lease.Error = cleanText(sanitizeDetail(res.Error), 256)
		data, _ := json.Marshal(lease)
		if !inRestoring {
			if berr := exec.BeginRestoration(data); berr != nil {
				return execFail(ExitInternal, "restoration state could not be recorded", berr)
			}
		}
		_ = s.ws.SaveJournal(store.Journal{JobID: job.ID, DeviceID: job.Request.DeviceID, Pending: true, Data: data})
		return execFail(ExitInternal, "target restoration is "+cleanText(res.Restoration, 16)+"; recovery is pending", nil)
	}
	policy := reporting.Policy{RequiredChecks: []string{"lab.action.performed", "lab.restoration"}, FailSeverities: []model.Severity{model.High, model.Critical}}
	failureCode := 0
	if labFailed {
		failureCode = ExitToolchain
	}
	if err = s.completeJobWithFailure(exec, job, report, policy, "simulation", failureCode); err != nil {
		if inRestoring {
			return s.failAfterVerifiedRestoration(exec, err)
		}
		return err
	}
	if inRestoring {
		if err = exec.FinishRestoration(true); err != nil {
			return execFail(ExitInternal, "restoration could not be finalized", err)
		}
	} else if labFailed || labCancelled {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return execFail(ExitToolchain, "lab run did not complete successfully", nil)
	}
	return nil
}

// simulationReport maps the lab result to checks. Action success is never
// treated as detection; detection comes only from validated kit evidence.
func (s *Service) simulationReport(job model.Job, art model.Artifact, res lab.Result) model.Report {
	checks := []model.Check{}
	findings := []model.Finding{}
	limitations := []string{}
	if !res.Supported {
		reason := sanitizeDetail(res.UnsupportedReason)
		if reason == "" {
			reason = "scenario prerequisites are unsupported"
		}
		for _, id := range []string{"lab.action.performed", "lab.kit.detection", "lab.restoration"} {
			checks = append(checks, model.Check{ID: id, Outcome: model.Unsupported, Reason: reason, Evidence: []model.Evidence{}})
		}
		return s.assembleSimulation(job, art, model.Unsupported, checks, findings, limitations)
	}
	var latestReport *lab.Evidence
	type signalAgg struct {
		count int
		first []string
		src   string
	}
	signals := map[string]*signalAgg{}
	for i := range res.Evidence {
		ev := &res.Evidence[i]
		if ev.Source == "actual_kit_report" && (latestReport == nil || ev.Sequence > latestReport.Sequence) {
			latestReport = ev
		}
		for _, sig := range ev.Signals {
			agg := signals[sig.Type]
			if agg == nil {
				agg = &signalAgg{src: ev.Source}
				signals[sig.Type] = agg
			}
			agg.count++
			if len(agg.first) < 8 {
				agg.first = append(agg.first, sig.ObservedAt.UTC().Format(time.RFC3339))
			}
		}
	}
	if latestReport != nil {
		for _, rc := range latestReport.Checks {
			detail := "{}"
			if b, err := json.Marshal(rc.Evidence); err == nil {
				detail = string(b)
			}
			if len(detail) > 1024 {
				detail = detail[:1024]
			}
			checks = append(checks, model.Check{ID: rc.ID, Outcome: rc.Outcome, Reason: sanitizeDetail(rc.Reason), Evidence: []model.Evidence{{Kind: "runtime_check", Source: "actual_kit_report", Detail: detail}}})
		}
	}
	if latestReport != nil && latestReport.Performance != nil {
		detail, _ := json.Marshal(latestReport.Performance)
		checks = append(checks, model.Check{
			ID: "lab.report.performance", Outcome: model.Observed,
			Reason:   "informational consumer report round-trip and UI-isolate heartbeat measurements from the latest actual kit report",
			Evidence: []model.Evidence{{Kind: "report_performance", Source: "actual_kit_report", Detail: string(detail)}},
		})
	}
	types := make([]string, 0, len(signals))
	for t := range signals {
		types = append(types, t)
	}
	sort.Strings(types)
	for _, t := range types {
		agg := signals[t]
		ev := []model.Evidence{}
		for _, at := range agg.first {
			ev = append(ev, model.Evidence{Kind: "runtime_signal", Source: agg.src, Detail: t + " at " + at})
		}
		checks = append(checks, model.Check{ID: "signal." + t, Outcome: model.Observed, Reason: "kit reported " + t + " " + strconv.Itoa(agg.count) + " time(s) during the bounded observation window", Evidence: ev})
	}
	action := model.Check{ID: "lab.action.performed", Evidence: []model.Evidence{}}
	detection := model.Check{ID: "lab.kit.detection", Evidence: []model.Evidence{}}
	switch {
	case res.ActionSucceeded:
		action.Outcome, action.Reason = model.Observed, "the scenario action completed on the owned target; this is not detection evidence"
		if res.DetectionObserved {
			detection.Outcome, detection.Reason = model.Observed, "validated actual kit evidence contains a detection signal or check"
		} else {
			detection.Outcome, detection.Reason = model.NotDetected, "no kit signal was observed within the bounded observation window"
		}
	default:
		action.Outcome, action.Reason = model.Unavailable, "the scenario action did not complete"
		detection.Outcome, detection.Reason = model.Unavailable, "no detection claim: the action did not complete"
	}
	if res.ScenarioID == lab.ScenarioDebugger {
		clearance := model.Check{ID: "lab.debugger.post_detach_clearance", Evidence: []model.Evidence{}}
		switch res.DetachedDebugger {
		case "clear":
			clearance.Outcome, clearance.Reason = model.NotDetected, "actual kit post-detach snapshot reported no debugger attachment"
		case "not_clear":
			clearance.Outcome, clearance.Reason = model.Observed, "actual kit post-detach snapshot still reported debugger attachment"
		default:
			clearance.Outcome, clearance.Reason = model.Unavailable, "actual kit post-detach debugger clearance snapshot is unavailable"
		}
		if res.DetachedDebuggerSource != "" && res.DetachedDebuggerObservedAt != "" {
			clearance.Evidence = append(clearance.Evidence, model.Evidence{Kind: "post_detach_snapshot", Source: res.DetachedDebuggerSource, Detail: "observed_at=" + res.DetachedDebuggerObservedAt})
		}
		checks = append(checks, clearance)
	}
	restoration := model.Check{ID: "lab.restoration", Evidence: []model.Evidence{}}
	overall := model.NotDetected
	if res.Restoration == "complete" || res.Restoration == "" {
		restoration.Outcome, restoration.Reason = model.Observed, "target restoration was verified"
	} else {
		restoration.Outcome, restoration.Reason = model.Error, "target restoration is "+cleanText(res.Restoration, 16)
		fp := sha256.Sum256([]byte("lab.restoration\x00" + job.ID))
		findings = append(findings, model.Finding{ID: "finding.lab.restoration", CheckID: "lab.restoration", Severity: model.High, Confidence: model.HighConfidence, Title: "Target restoration incomplete", Description: "The lab could not verify that the target was restored; recovery is pending.", Fingerprint: hex.EncodeToString(fp[:]), Evidence: []model.Evidence{}})
	}
	checks = append(checks, action, detection, restoration)
	switch {
	case restoration.Outcome == model.Error:
		overall = model.Error
	case !res.ActionSucceeded:
		overall = model.Unavailable
	case res.ScenarioID == lab.ScenarioDebugger && res.DetachedDebugger == "unavailable":
		overall = model.Unavailable
	case res.DetectionObserved:
		overall = model.Observed
	}
	return s.assembleSimulation(job, art, overall, checks, findings, limitations)
}

func (s *Service) assembleSimulation(job model.Job, art model.Artifact, outcome model.Outcome, checks []model.Check, findings []model.Finding, limitations []string) model.Report {
	seen := map[string]bool{}
	unique := checks[:0:0]
	for _, c := range checks {
		if seen[c.ID] || len(unique) >= 256 {
			continue
		}
		seen[c.ID] = true
		unique = append(unique, c)
	}
	return model.Report{Schema: model.ReportSchema, ID: "report-" + job.ID, Artifact: art.Identity, Operation: model.Simulate, Outcome: outcome, Checks: unique, Findings: findings, Limitations: boundedLimitations(limitations), GeneratedAt: s.now().UTC()}
}
