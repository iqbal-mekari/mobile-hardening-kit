package main

import (
	"encoding/json"
	"strings"
)

// Effects of a finding, weakest first. Every finding above effectContext is also
// a possible action; a report without any gives actionAllow.
const (
	effectContext = "context"
	actionAllow   = "allow"
	actionReview  = "review"
	actionStepUp  = "step_up"
	actionDeny    = "deny"
)

var effectRank = map[string]int{effectContext: 0, actionAllow: 0, actionReview: 1, actionStepUp: 2, actionDeny: 3}

type playDialog struct {
	TypeCode int    `json:"typeCode"`
	Name     string `json:"name"`
}

// Type codes: https://developer.android.com/google/play/integrity/remediation
var (
	dialogGetLicensed            = &playDialog{1, "GET_LICENSED"}
	dialogCloseUnknownAccessRisk = &playDialog{2, "CLOSE_UNKNOWN_ACCESS_RISK"}
	dialogGetIntegrity           = &playDialog{4, "GET_INTEGRITY"}
	dialogGetStrongIntegrity     = &playDialog{5, "GET_STRONG_INTEGRITY"}
)

type finding struct {
	Code    string `json:"code"`
	Effect  string `json:"effect"`
	Message string `json:"message"`
	dialog  *playDialog
}

type reportResponse struct {
	Verification string      `json:"verification"`
	Action       string      `json:"action"`
	Reasons      []finding   `json:"reasons"`
	PlayDialog   *playDialog `json:"playDialog,omitempty"`
}

// observedChecks and observedSignals say what an observed kit finding leads to.
var observedChecks = map[string]finding{
	"android.signer.matches_expected":         {Effect: actionDeny, Message: "The app signer differs from the expected signer.", dialog: dialogGetLicensed},
	"android.signer.apk_consistent":           {Effect: actionDeny, Message: "The reported signer differs from the certificates in the installed APK.", dialog: dialogGetLicensed},
	"android.native_libraries.match_expected": {Effect: actionDeny, Message: "A native library differs from the expected build.", dialog: dialogGetLicensed},
	"android.app.virtual_host":                {Effect: actionDeny, Message: "The app appears to run inside an app-cloning host."},
	"android.accessibility.control_risk":      {Effect: actionStepUp, Message: "An accessibility service could read or control the app."},
	"android.install_source.matches_expected": {Effect: actionReview, Message: "The app was not installed by an expected installer."},
	"android.debuggable":                      {Effect: actionReview, Message: "The installed build is debuggable."},
	"android.app.secondary_profile":           {Effect: effectContext, Message: "The app runs in a managed or secondary profile, which is often legitimate."},
}

var observedSignals = map[string]finding{
	"signatureMismatch":         {Effect: actionDeny, Message: "The app signer differs from the expected signer.", dialog: dialogGetLicensed},
	"instrumentation":           {Effect: actionStepUp, Message: "Instrumentation evidence was found."},
	"debuggerAttach":            {Effect: actionStepUp, Message: "A debugger appears to be attached."},
	"root":                      {Effect: actionReview, Message: "Root evidence was found."},
	"jailbreak":                 {Effect: actionReview, Message: "Jailbreak evidence was found."},
	"emulator":                  {Effect: actionReview, Message: "Emulator evidence was found."},
	"devModeEnabled":            {Effect: effectContext, Message: "Developer mode is enabled."},
	"accessibilityUnrecognized": {Effect: effectContext, Message: "An unlisted accessibility service is enabled; it can be a legitimate assistive tool."},
	"screenCaptureActive":       {Effect: effectContext, Message: "Screen capture was active."},
	"screenshotTaken":           {Effect: effectContext, Message: "A screenshot was taken."},
	"externalDisplay":           {Effect: effectContext, Message: "An external display was connected."},
}

// evaluateReport maps verified evidence to an illustrative action. The strongest
// effect wins. The dialog comes from the first winning finding that has one, so
// the user is never sent to fix something that would not change the action.
func evaluateReport(report kitReport, play *payload) reportResponse {
	findings := append(playFindings(play), kitFindings(report)...)
	out := reportResponse{Verification: "verified", Action: actionAllow, Reasons: findings}
	for _, f := range findings {
		if effectRank[f.Effect] > effectRank[out.Action] {
			out.Action, out.PlayDialog = f.Effect, nil
		}
		if out.PlayDialog == nil && f.Effect == out.Action {
			out.PlayDialog = f.dialog
		}
	}
	return out
}

func kitFindings(report kitReport) []finding {
	findings := []finding{}
	for _, id := range reportCheckIDs {
		outcome := report.outcomes[id]
		if strings.HasPrefix(id, "ios.") {
			// Play Integrity tokens come from Android, where the kit does not support these.
			if outcome != "unsupported" {
				findings = append(findings, finding{Code: id + ".unexpected_platform", Effect: actionReview, Message: "An iOS check has a result in an Android report."})
			}
			continue
		}
		switch outcome {
		case "not_detected":
		case "observed":
			f := observedChecks[id]
			f.Code = id + ".observed"
			findings = append(findings, f)
		default:
			// not_configured counts as missing too: a modified app could drop its baseline.
			findings = append(findings, finding{Code: id + "." + outcome, Effect: actionReview, Message: "The check gave no usable evidence."})
		}
	}
	for _, name := range signalOrder {
		if report.signals[name] {
			f := observedSignals[name]
			f.Code = "signal." + name
			findings = append(findings, f)
		}
	}
	return findings
}

// signalOrder keeps the reasons deterministic.
var signalOrder = []string{"signatureMismatch", "instrumentation", "debuggerAttach", "root", "jailbreak", "emulator", "devModeEnabled", "accessibilityUnrecognized", "screenCaptureActive", "screenshotTaken", "externalDisplay"}

func playFindings(p *payload) []finding {
	findings := []finding{}
	add := func(code, effect, message string, dialog *playDialog) {
		findings = append(findings, finding{Code: code, Effect: effect, Message: message, dialog: dialog})
	}

	recognition := ""
	if p.AppIntegrity != nil {
		recognition = p.AppIntegrity.AppRecognitionVerdict
	}
	switch recognition {
	case "PLAY_RECOGNIZED":
	case "UNRECOGNIZED_VERSION":
		add("play.app.unrecognized_version", actionDeny, "Google Play does not recognize this app version.", dialogGetLicensed)
	default:
		add("play.app.not_evaluated", actionReview, "App recognition was not evaluated or has an unknown value.", nil)
	}

	licensing := ""
	if p.AccountDetails != nil {
		licensing = p.AccountDetails.AppLicensingVerdict
	}
	switch licensing {
	case "LICENSED":
	case "UNLICENSED":
		add("play.licensing.unlicensed", actionReview, "The user account has no Play license for the app.", dialogGetLicensed)
	default:
		add("play.licensing.not_evaluated", actionReview, "App licensing was not evaluated or has an unknown value.", nil)
	}

	if p.DeviceIntegrity == nil {
		add("play.device.not_evaluated", actionReview, "Device integrity was not evaluated.", nil)
	} else {
		meetsDevice, unknown := false, false
		for _, label := range p.DeviceIntegrity.DeviceRecognitionVerdict {
			meetsDevice = meetsDevice || label == "MEETS_DEVICE_INTEGRITY"
			unknown = unknown || !validDeviceLabel[label]
		}
		if !meetsDevice {
			add("play.device.not_met", actionReview, "The device does not meet Play device integrity.", dialogGetIntegrity)
		}
		if unknown {
			add("play.device.unknown_value", actionReview, "Device integrity contains an unknown value.", nil)
		}
	}
	return append(findings, environmentFindings(p.EnvironmentDetails)...)
}

// environmentFindings reads the opt-in verdicts described at
// https://developer.android.com/google/play/integrity/verdicts#environment-details-field
// An absent or empty verdict means not evaluated. An unknown value or shape is
// reported as such; neither counts as clean.
func environmentFindings(raw json.RawMessage) []finding {
	findings := []finding{}
	add := func(code, effect, message string, dialog *playDialog) {
		findings = append(findings, finding{Code: code, Effect: effect, Message: message, dialog: dialog})
	}
	var environment struct {
		AppAccessRiskVerdict json.RawMessage `json:"appAccessRiskVerdict"`
		PlayProtectVerdict   json.RawMessage `json:"playProtectVerdict"`
	}
	malformed := !decodeOptional(raw, &environment)

	var access struct {
		AppsDetected []string `json:"appsDetected"`
	}
	accessValid := !malformed && decodeOptional(environment.AppAccessRiskVerdict, &access)
	detected := map[string]bool{}
	unknown := !accessValid
	for _, value := range access.AppsDetected {
		switch value {
		case "KNOWN_INSTALLED", "UNKNOWN_INSTALLED", "KNOWN_CAPTURING", "UNKNOWN_CAPTURING", "KNOWN_CONTROLLING", "UNKNOWN_CONTROLLING", "KNOWN_OVERLAYS", "UNKNOWN_OVERLAYS":
			detected[value] = true
		default:
			unknown = true
		}
	}
	if detected["UNKNOWN_CONTROLLING"] {
		add("play.access_risk.unknown_controlling", actionStepUp, "An app from outside Google Play could control the device.", dialogCloseUnknownAccessRisk)
	}
	if detected["UNKNOWN_CAPTURING"] {
		add("play.access_risk.unknown_capturing", actionStepUp, "An app from outside Google Play could capture the screen.", dialogCloseUnknownAccessRisk)
	}
	if detected["UNKNOWN_OVERLAYS"] {
		add("play.access_risk.unknown_overlays", actionReview, "An app from outside Google Play could draw over the app.", nil)
	}
	if detected["KNOWN_CONTROLLING"] || detected["KNOWN_CAPTURING"] || detected["KNOWN_OVERLAYS"] {
		add("play.access_risk.known_app", effectContext, "A Play or system app could capture, control or overlay the app.", nil)
	}
	if unknown {
		add("play.access_risk.unknown_value", actionReview, "App access risk has an unknown value.", nil)
	} else if len(access.AppsDetected) == 0 {
		add("play.access_risk.not_evaluated", actionReview, "App access risk was not evaluated.", nil)
	}

	protect := ""
	if malformed || !decodeOptional(environment.PlayProtectVerdict, &protect) {
		protect = "malformed"
	}
	switch protect {
	case "NO_ISSUES":
	case "MEDIUM_RISK":
		add("play.protect.medium_risk", actionReview, "Play Protect found potentially harmful apps.", dialogGetStrongIntegrity)
	case "HIGH_RISK":
		add("play.protect.high_risk", actionReview, "Play Protect found dangerous apps.", dialogGetStrongIntegrity)
	case "POSSIBLE_RISK":
		add("play.protect.possible_risk", actionReview, "Play Protect is turned off.", dialogGetStrongIntegrity)
	case "NO_DATA":
		add("play.protect.no_data", actionReview, "Play Protect has not scanned the device yet.", nil)
	case "", "UNEVALUATED":
		add("play.protect.not_evaluated", actionReview, "Play Protect was not evaluated.", nil)
	default:
		add("play.protect.unknown_value", actionReview, "Play Protect has an unknown value.", nil)
	}
	return findings
}

// decodeOptional leaves target untouched when raw is absent, and returns false
// when raw is present but has another shape.
func decodeOptional(raw json.RawMessage, target any) bool {
	return len(raw) == 0 || json.Unmarshal(raw, target) == nil
}
