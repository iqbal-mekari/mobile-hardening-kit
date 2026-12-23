package main

import (
	"encoding/json"
	"testing"
	"time"
)

type policyInput struct {
	report kitReport
	play   *payload
}

func cleanPolicyInput() policyInput {
	in := policyInput{report: kitReport{signals: map[string]bool{}, outcomes: map[string]string{}}, play: goodPayload(testPackage, time.Now(), "hash")}
	for _, id := range reportCheckIDs {
		in.report.outcomes[id] = "not_detected"
	}
	in.report.outcomes["ios.bundled_images.match_expected"] = "unsupported"
	in.report.outcomes["ios.signing_identity.matches_expected"] = "unsupported"
	in.play.EnvironmentDetails = json.RawMessage(cleanEnvironment)
	return in
}

func outcome(id, value string) func(*policyInput) {
	return func(in *policyInput) { in.report.outcomes[id] = value }
}
func signals(names ...string) func(*policyInput) {
	return func(in *policyInput) {
		for _, name := range names {
			in.report.signals[name] = true
		}
	}
}
func environment(raw string) func(*policyInput) {
	return func(in *policyInput) { in.play.EnvironmentDetails = json.RawMessage(raw) }
}
func apps(list string) func(*policyInput) {
	return environment(`{"appAccessRiskVerdict":{"appsDetected":` + list + `},"playProtectVerdict":"NO_ISSUES"}`)
}
func protect(value string) func(*policyInput) {
	return environment(`{"appAccessRiskVerdict":{"appsDetected":["KNOWN_INSTALLED"]},"playProtectVerdict":` + value + `}`)
}

func TestEvaluateReportRules(t *testing.T) {
	cases := []struct {
		name   string
		change []func(*policyInput)
		action string
		dialog int
		reason string // expected finding code; empty means no findings
	}{
		{"clean", nil, actionAllow, 0, ""},

		{"signer", []func(*policyInput){outcome("android.signer.matches_expected", "observed")}, actionDeny, 1, "android.signer.matches_expected.observed"},
		{"signer signal", []func(*policyInput){signals("signatureMismatch")}, actionDeny, 1, "signal.signatureMismatch"},
		{"apk signer", []func(*policyInput){outcome("android.signer.apk_consistent", "observed")}, actionDeny, 1, "android.signer.apk_consistent.observed"},
		{"native library", []func(*policyInput){outcome("android.native_libraries.match_expected", "observed")}, actionDeny, 1, "android.native_libraries.match_expected.observed"},
		{"unrecognized version", []func(*policyInput){func(in *policyInput) { in.play.AppIntegrity.AppRecognitionVerdict = "UNRECOGNIZED_VERSION" }}, actionDeny, 1, "play.app.unrecognized_version"},
		{"virtual host", []func(*policyInput){outcome("android.app.virtual_host", "observed")}, actionDeny, 0, "android.app.virtual_host.observed"},

		{"controlling app", []func(*policyInput){apps(`["UNKNOWN_CONTROLLING"]`)}, actionStepUp, 2, "play.access_risk.unknown_controlling"},
		{"capturing app", []func(*policyInput){apps(`["UNKNOWN_CAPTURING"]`)}, actionStepUp, 2, "play.access_risk.unknown_capturing"},
		{"instrumentation", []func(*policyInput){signals("instrumentation")}, actionStepUp, 0, "signal.instrumentation"},
		{"debugger", []func(*policyInput){signals("debuggerAttach")}, actionStepUp, 0, "signal.debuggerAttach"},
		{"accessibility control", []func(*policyInput){outcome("android.accessibility.control_risk", "observed")}, actionStepUp, 0, "android.accessibility.control_risk.observed"},

		{"root", []func(*policyInput){signals("root")}, actionReview, 0, "signal.root"},
		{"jailbreak", []func(*policyInput){signals("jailbreak")}, actionReview, 0, "signal.jailbreak"},
		{"emulator", []func(*policyInput){signals("emulator")}, actionReview, 0, "signal.emulator"},
		{"install source", []func(*policyInput){outcome("android.install_source.matches_expected", "observed")}, actionReview, 0, "android.install_source.matches_expected.observed"},
		{"debuggable", []func(*policyInput){outcome("android.debuggable", "observed")}, actionReview, 0, "android.debuggable.observed"},
		{"medium risk", []func(*policyInput){protect(`"MEDIUM_RISK"`)}, actionReview, 5, "play.protect.medium_risk"},
		{"high risk", []func(*policyInput){protect(`"HIGH_RISK"`)}, actionReview, 5, "play.protect.high_risk"},
		{"Play Protect off", []func(*policyInput){protect(`"POSSIBLE_RISK"`)}, actionReview, 5, "play.protect.possible_risk"},
		{"overlay app", []func(*policyInput){apps(`["UNKNOWN_OVERLAYS"]`)}, actionReview, 0, "play.access_risk.unknown_overlays"},
		{"unlicensed", []func(*policyInput){func(in *policyInput) { in.play.AccountDetails.AppLicensingVerdict = "UNLICENSED" }}, actionReview, 1, "play.licensing.unlicensed"},
		{"weak device", []func(*policyInput){func(in *policyInput) { in.play.DeviceIntegrity.DeviceRecognitionVerdict = nil }}, actionReview, 4, "play.device.not_met"},

		{"unavailable", []func(*policyInput){outcome("android.signer.apk_consistent", "unavailable")}, actionReview, 0, "android.signer.apk_consistent.unavailable"},
		{"accessibility details unreadable", []func(*policyInput){outcome("android.accessibility.control_risk", "unavailable")}, actionReview, 0, "android.accessibility.control_risk.unavailable"},
		{"error", []func(*policyInput){outcome("android.debuggable", "error")}, actionReview, 0, "android.debuggable.error"},
		{"not configured", []func(*policyInput){outcome("android.signer.matches_expected", "not_configured")}, actionReview, 0, "android.signer.matches_expected.not_configured"},
		{"unsupported", []func(*policyInput){outcome("android.install_source.matches_expected", "unsupported")}, actionReview, 0, "android.install_source.matches_expected.unsupported"},
		{"iOS result", []func(*policyInput){outcome("ios.bundled_images.match_expected", "not_detected")}, actionReview, 0, "ios.bundled_images.match_expected.unexpected_platform"},
		{"no app verdict", []func(*policyInput){func(in *policyInput) { in.play.AppIntegrity = nil }}, actionReview, 0, "play.app.not_evaluated"},
		{"new app verdict", []func(*policyInput){func(in *policyInput) { in.play.AppIntegrity.AppRecognitionVerdict = "FUTURE" }}, actionReview, 0, "play.app.not_evaluated"},
		{"no licensing", []func(*policyInput){func(in *policyInput) { in.play.AccountDetails = nil }}, actionReview, 0, "play.licensing.not_evaluated"},
		{"no device verdict", []func(*policyInput){func(in *policyInput) { in.play.DeviceIntegrity = nil }}, actionReview, 0, "play.device.not_evaluated"},
		{"new device label", []func(*policyInput){func(in *policyInput) {
			in.play.DeviceIntegrity.DeviceRecognitionVerdict = []string{"MEETS_DEVICE_INTEGRITY", "FUTURE"}
		}}, actionReview, 0, "play.device.unknown_value"},

		{"no environment, access risk", []func(*policyInput){environment("")}, actionReview, 0, "play.access_risk.not_evaluated"},
		{"no environment, Play Protect", []func(*policyInput){environment("")}, actionReview, 0, "play.protect.not_evaluated"},
		{"null environment", []func(*policyInput){environment("null")}, actionReview, 0, "play.protect.not_evaluated"},
		{"empty access risk", []func(*policyInput){environment(`{"appAccessRiskVerdict":{},"playProtectVerdict":"NO_ISSUES"}`)}, actionReview, 0, "play.access_risk.not_evaluated"},
		{"empty app list", []func(*policyInput){apps(`[]`)}, actionReview, 0, "play.access_risk.not_evaluated"},
		{"new app value", []func(*policyInput){apps(`["KNOWN_INSTALLED","UNKNOWN_FUTURE"]`)}, actionReview, 0, "play.access_risk.unknown_value"},
		{"new access shape", []func(*policyInput){environment(`{"appAccessRiskVerdict":"x","playProtectVerdict":"NO_ISSUES"}`)}, actionReview, 0, "play.access_risk.unknown_value"},
		{"new environment shape", []func(*policyInput){environment(`[]`)}, actionReview, 0, "play.protect.unknown_value"},
		{"unevaluated Play Protect", []func(*policyInput){protect(`"UNEVALUATED"`)}, actionReview, 0, "play.protect.not_evaluated"},
		{"no Play Protect scan", []func(*policyInput){protect(`"NO_DATA"`)}, actionReview, 0, "play.protect.no_data"},
		{"new Play Protect value", []func(*policyInput){protect(`"FUTURE"`)}, actionReview, 0, "play.protect.unknown_value"},
		{"new Play Protect shape", []func(*policyInput){protect(`{}`)}, actionReview, 0, "play.protect.unknown_value"},

		{"developer mode", []func(*policyInput){signals("devModeEnabled")}, actionAllow, 0, "signal.devModeEnabled"},
		{"secondary profile", []func(*policyInput){outcome("android.app.secondary_profile", "observed")}, actionAllow, 0, "android.app.secondary_profile.observed"},
		{"known app", []func(*policyInput){apps(`["KNOWN_CONTROLLING"]`)}, actionAllow, 0, "play.access_risk.known_app"},
		{"other context", []func(*policyInput){signals("accessibilityUnrecognized", "screenCaptureActive", "screenshotTaken", "externalDisplay")}, actionAllow, 0, "signal.externalDisplay"},

		{"deny beats step_up and its dialog", []func(*policyInput){outcome("android.app.virtual_host", "observed"), apps(`["UNKNOWN_CAPTURING"]`)}, actionDeny, 0, "play.access_risk.unknown_capturing"},
		{"step_up beats review and its dialog", []func(*policyInput){signals("instrumentation", "root"), protect(`"HIGH_RISK"`)}, actionStepUp, 0, "signal.root"},
		{"dialog from an equal finding", []func(*policyInput){outcome("android.app.virtual_host", "observed"), outcome("android.signer.apk_consistent", "observed")}, actionDeny, 1, "android.app.virtual_host.observed"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			in := cleanPolicyInput()
			for _, change := range c.change {
				change(&in)
			}
			got := evaluateReport(in.report, in.play)
			dialog := 0
			if got.PlayDialog != nil {
				dialog = got.PlayDialog.TypeCode
			}
			if got.Action != c.action || dialog != c.dialog {
				t.Fatalf("action=%s dialog=%d want %s %d; reasons=%+v", got.Action, dialog, c.action, c.dialog, got.Reasons)
			}
			found := c.reason == "" && len(got.Reasons) == 0
			for _, f := range got.Reasons {
				found = found || f.Code == c.reason
			}
			if !found {
				t.Fatalf("reason %q not in %+v", c.reason, got.Reasons)
			}
		})
	}
}

func TestPolicyCoversEveryAndroidCheckAndSignal(t *testing.T) {
	for _, id := range reportCheckIDs {
		if _, ok := observedChecks[id]; !ok && id[:4] != "ios." {
			t.Errorf("no rule for check %s", id)
		}
	}
	if len(signalOrder) != len(knownSignals) {
		t.Errorf("signalOrder has %d names, want %d", len(signalOrder), len(knownSignals))
	}
	for _, name := range signalOrder {
		if _, ok := observedSignals[name]; !ok || !knownSignals[name] {
			t.Errorf("no rule for signal %s", name)
		}
	}
}
