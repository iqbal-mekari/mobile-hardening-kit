package lab

import (
	"errors"
	"fmt"
)

// Phase is one step of the strict owned-lab lifecycle.
type Phase string

const (
	PhaseDiscovered Phase = "discovered"
	PhasePreflight  Phase = "preflight"
	PhasePrepared   Phase = "prepared"
	PhaseBaseline   Phase = "baseline"
	PhaseAction     Phase = "action"
	PhaseObserving  Phase = "observing"
	PhaseRestoring  Phase = "restoring"
	PhaseComplete   Phase = "complete"
	PhasePending    Phase = "pending"
	PhaseFailed     Phase = "failed"
)

// Lifecycle enforces one action and requires restoration to be verified before success.
type Lifecycle struct {
	phase       Phase
	actionCount int
	lease       Lease
}

func NewLifecycle(l Lease) *Lifecycle { return &Lifecycle{phase: PhaseDiscovered, lease: l} }
func (l *Lifecycle) Phase() Phase     { return l.phase }
func (l *Lifecycle) Lease() Lease     { return l.lease }

// UpdateLease applies a non-mutating bookkeeping change to the lease copy.
// Callers must journal the returned lease durably before relying on it.
func (l *Lifecycle) UpdateLease(f func(*Lease)) Lease {
	f(&l.lease)
	return l.lease
}

var lifecycleTransitions = map[Phase][]Phase{
	PhaseDiscovered: {PhasePreflight, PhaseFailed},
	PhasePreflight:  {PhasePrepared, PhaseFailed},
	PhasePrepared:   {PhaseBaseline, PhaseRestoring, PhaseFailed},
	PhaseBaseline:   {PhaseAction, PhaseRestoring, PhaseFailed},
	PhaseAction:     {PhaseObserving, PhaseRestoring, PhaseFailed},
	PhaseObserving:  {PhaseRestoring, PhaseFailed},
	PhaseRestoring:  {PhaseComplete, PhasePending, PhaseFailed},
	PhasePending:    {PhaseRestoring, PhaseFailed},
}

func (l *Lifecycle) Transition(next Phase) error {
	if !containsPhase(lifecycleTransitions[l.phase], next) {
		return fmt.Errorf("invalid lab transition %s -> %s", l.phase, next)
	}
	l.phase = next
	if next == PhaseComplete {
		l.lease.Pending = false
		l.lease.Error = ""
	}
	if next == PhasePending {
		l.lease.Pending = true
	}
	return nil
}

func (l *Lifecycle) BeginAction() error {
	if l.phase != PhaseBaseline || l.actionCount != 0 {
		return errors.New("lab scenario permits exactly one action after baseline")
	}
	l.actionCount++
	l.phase = PhaseAction
	return nil
}

// RequireMutationLease persists the pending lease durably and only then runs mutate.
func (l *Lifecycle) RequireMutationLease(persist func(Lease) error, mutate func() error) error {
	if l.phase != PhasePrepared && l.phase != PhaseBaseline && l.phase != PhaseAction {
		return errors.New("mutation outside prepared lifecycle")
	}
	if persist == nil || mutate == nil {
		return errors.New("durable lease and mutation are required")
	}
	l.lease.Pending = true
	if err := persist(l.lease); err != nil {
		return fmt.Errorf("persist cleanup lease: %w", err)
	}
	return mutate()
}

func containsPhase(xs []Phase, p Phase) bool {
	for _, x := range xs {
		if x == p {
			return true
		}
	}
	return false
}

func (l *Lifecycle) Restored(verified bool) error {
	if l.phase != PhaseRestoring {
		return errors.New("restoration verification outside restoring phase")
	}
	if !verified {
		return l.Transition(PhasePending)
	}
	return l.Transition(PhaseComplete)
}

// Scenario describes one approved owned-lab workflow.
type Scenario struct {
	ID                   string   `json:"scenario_id"`
	Name                 string   `json:"name"`
	Platforms            []string `json:"platforms"`
	RequiredCapabilities []string `json:"required_capabilities"`
	Actions              []string `json:"actions"`
	Description          string   `json:"description"`
	RestorationPlan      string   `json:"restoration_plan"`
}

// Scenario IDs.
const (
	ScenarioStockControl    = "stock_control"
	ScenarioDebugger        = "debugger_attach"
	ScenarioAlternateSign   = "alternate_signed_fixture"
	ScenarioNativeLibrary   = "native_library_discrepancy"
	ScenarioBundledImage    = "unexpected_bundled_image"
	ScenarioScreenCapture   = "screen_capture"
	ScenarioEnvironment     = "environment_observation"
	ScenarioInstrumentation = "named_instrumentation"
)

var scenarios = []Scenario{
	{ID: ScenarioStockControl, Name: "Owned stock-control collector", Platforms: []string{"android", "ios_simulator"}, RequiredCapabilities: []string{"owned_lab_app", "actual_kit_collector"}, Actions: []string{"snapshot", "report"}, Description: "Collect actual kit observations from a visibly separate owned lab application. A device with root-manager markers is not a stock negative.", RestorationPlan: "stop the lab app and remove only job-created owned resources"},
	{ID: ScenarioDebugger, Name: "Owned debugger attachment", Platforms: []string{"android", "ios_simulator"}, RequiredCapabilities: []string{"owned_target", "authorized_debugger"}, Actions: []string{"attach", "observe", "detach"}, Description: "Attach jdb (Android) or lldb (iOS simulator) only to the job-launched owned process PID and observe the actual kit event stream.", RestorationPlan: "detach only the job-owned debugger session and remove only the job-owned port forward"},
	{ID: ScenarioAlternateSign, Name: "Alternate-signed owned fixture", Platforms: []string{"android"}, RequiredCapabilities: []string{"reviewed_fixture", "expected_signer"}, Actions: []string{"install", "observe", "restore"}, Description: "Use only a reviewed, hash-bound supplied owned fixture whose actual signer differs from the explicit expected signer; observe the actual kit signer check.", RestorationPlan: "restore original owned app state or remove the unchanged job-created app"},
	{ID: ScenarioNativeLibrary, Name: "Native library discrepancy", Platforms: []string{"android"}, RequiredCapabilities: []string{"reviewed_fixture", "consumer_baseline"}, Actions: []string{"install", "observe", "restore"}, Description: "Compare actual collector output for an exact known native-library variant with the explicit consumer baseline.", RestorationPlan: "restore original owned app state or remove the unchanged job-created app"},
	{ID: ScenarioBundledImage, Name: "Unexpected bundled image", Platforms: []string{"ios_simulator"}, RequiredCapabilities: []string{"reviewed_fixture", "consumer_baseline"}, Actions: []string{"install", "observe", "restore"}, Description: "Observe an explicitly supplied reviewed fixture, such as the extra-framework lab, against the consumer baseline.", RestorationPlan: "restore original owned app state or remove the unchanged job-created app"},
	{ID: ScenarioScreenCapture, Name: "Owned screen capture", Platforms: []string{"android", "ios_simulator"}, RequiredCapabilities: []string{"owned_target", "authorized_capture"}, Actions: []string{"capture", "observe", "restore"}, Description: "Take one supported screenshot while the owned lab is foreground and observe whatever the actual kit reports; no collector events are synthesized.", RestorationPlan: "discard the in-memory or job-scratch capture and stop the lab app"},
	{ID: ScenarioEnvironment, Name: "Existing root or jailbreak environment", Platforms: []string{"android", "ios_simulator"}, RequiredCapabilities: []string{"owned_target", "environment_observation"}, Actions: []string{"snapshot", "report"}, Description: "Observe existing environment markers; never provision root or jailbreak state.", RestorationPlan: "no environment mutation; stop the lab app and remove only job-created owned resources"},
	{ID: ScenarioInstrumentation, Name: "Named instrumentation observation", Platforms: []string{"android", "ios_simulator"}, RequiredCapabilities: []string{"owned_target", "instrument_client", "authorized_instrument_server"}, Actions: []string{"attach", "observe", "detach"}, Description: "Run one fixed benign script through an explicitly configured, version-checked client against an already authorized running server. Never provisions root, jailbreak or a server. Script output is not detector proof.", RestorationPlan: "end only the job-owned instrumentation client session"},
}

func Scenarios() []Scenario {
	out := make([]Scenario, len(scenarios))
	for i, s := range scenarios {
		s.Platforms = append([]string(nil), s.Platforms...)
		s.RequiredCapabilities = append([]string(nil), s.RequiredCapabilities...)
		s.Actions = append([]string(nil), s.Actions...)
		out[i] = s
	}
	return out
}

func scenarioByID(id string) (Scenario, bool) {
	for _, s := range scenarios {
		if s.ID == id {
			return s, true
		}
	}
	return Scenario{}, false
}

func (s Scenario) supportsPlatform(p string) bool {
	for _, x := range s.Platforms {
		if x == p {
			return true
		}
	}
	return false
}
