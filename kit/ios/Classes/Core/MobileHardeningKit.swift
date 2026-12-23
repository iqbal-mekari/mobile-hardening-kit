import Darwin
import Foundation
import MachO
import UIKit

/// Client-side integrity and display observations. Reports only; never blocks a flow.
/// Signals are heuristic and are not a security boundary. Call from the main thread.
///
/// `startObserving`/`stopObserving` control screen-event delivery; `startMonitoring`/
/// `stopMonitoring` control the integrity monitor; screen protection is opt-in. All three are
/// independent of each other.
public final class MobileHardeningKit {
  private let reportLock = NSLock()
  private var reportGeneration: UUID?
  private var reportCompletion: ((Result<IntegrityReport, Error>) -> Void)?
  /// Set while a report waits for the app to become active; its checks have not started.
  private var reportWait: ActivationWait?
  /// Longest time a report waits for the app to become active, in seconds.
  static let activationLimit: TimeInterval = 2
  private let probe: HardeningProbe
  private let secureContainer: SecureCaptureContainer
  private let monitorEnvironment: MonitorEnvironment
  private var monitor: IntegrityMonitor?
  private var handler: ((HardeningSignal) -> Void)?
  private var streamObservers: [NSObjectProtocol] = []
  private var protectionObservers: [NSObjectProtocol] = []
  private var captureObservation: CaptureObservation?
  private var protection = ScreenProtection.off
  private var blockCaptureFailure: String?
  private var obscuringView: UIView?
  private var captureCoverView: UIView?

  /// `blockCapture` failures that can resolve once a window is on screen.
  private static let retriedBlockCaptureFailures: Set = [
    "noWindow", SecureCaptureAttachResult.windowNotReady.rawValue,
  ]

  /// Accessibility identifier of the app-switcher blur overlay.
  public static let obscuringViewIdentifier = "mobile_hardening_kit_background_obscuring_view"

  /// Accessibility identifier of the opaque cover shown while the screen is captured.
  public static let captureCoverViewIdentifier = "mobile_hardening_kit_capture_cover_view"

  /// Protection applied by the latest `setScreenProtection(_:)` call, updated when a deferred
  /// `blockCapture` attach succeeds after the app becomes active.
  public private(set) var screenProtectionState = ScreenProtectionState.off

  /// Result of the latest `setInteractionProtection(_:)` call.
  public private(set) var interactionProtectionState = InteractionProtectionState.off

  public convenience init() {
    self.init(probe: SystemProbe())
  }

  init(
    probe: HardeningProbe,
    secureContainer: SecureCaptureContainer = SystemSecureCaptureContainer(),
    monitorEnvironment: MonitorEnvironment = .system
  ) {
    self.probe = probe
    self.secureContainer = secureContainer
    self.monitorEnvironment = monitorEnvironment
  }

  deinit {
    cancelReports()
    stopObserving()
    stopMonitoring()
    setScreenProtection(.off)
  }
  /// Performs a foreground, pull-only assessment. Completion is always delivered on main.
  ///
  /// If the app is not active yet, as during launch, the report waits up to 2 seconds for it and
  /// runs as soon as the app is active. The main thread is not blocked. In the background, or
  /// without activation in that time, the checks that need an active app are `unavailable` with the
  /// reason `app_not_active`; the signals are still reported. A launch into the background, before
  /// any scene connects, looks like a normal launch and waits for the limit. A report that waits
  /// counts as running, so another call fails with `reportBusy`.
  ///
  /// `challenge` is an optional server nonce of 16 to 128 characters from `[A-Za-z0-9_-]`. It is
  /// included in the report payload; any other value fails with `invalidChallenge`.
  public func report(
    baseline: IntegrityBaseline = IntegrityBaseline(),
    challenge: String? = nil,
    completion: @escaping (Result<IntegrityReport, Error>) -> Void
  ) {
    reportLock.lock()
    guard reportGeneration == nil else {
      reportLock.unlock()
      DispatchQueue.main.async { completion(.failure(IntegrityReportError.reportBusy)) }
      return
    }
    let generation = UUID()
    reportGeneration = generation
    reportCompletion = completion
    reportLock.unlock()
    let baseline = IntegrityBaseline(
      androidInstallerPackages: Set(baseline.androidInstallerPackages),
      androidNativeLibraryDigests: baseline.androidNativeLibraryDigests,
      iosBundledImages: Set(baseline.iosBundledImages),
      iosTeamIdentifiers: Set(baseline.iosTeamIdentifiers))
    DispatchQueue.main.async { [weak self] in
      guard let self, self.isCurrentReport(generation) else { return }
      do {
        try baseline.validate()
        try ReportPayload.validate(challenge: challenge)
      } catch {
        self.finishReport(generation: generation, result: .failure(error))
        return
      }
      self.whenActive(generation: generation) { [weak self] in
        guard let self, self.isCurrentReport(generation) else { return }
        let result = Result { try self.assess(baseline: baseline, challenge: challenge) }
        self.finishReport(generation: generation, result: result)
      }
    }
  }

  private func isCurrentReport(_ generation: UUID) -> Bool {
    reportLock.lock()
    defer { reportLock.unlock() }
    return reportGeneration == generation
  }

  /// Runs `body` now if the app is active or in the background, otherwise after the wait.
  private func whenActive(generation: UUID, _ body: @escaping () -> Void) {
    guard !probe.isApplicationActive, !probe.isApplicationInBackground else {
      body()
      return
    }
    let wait = probe.waitForActivation(limit: Self.activationLimit, body)
    reportLock.lock()
    let current = reportGeneration == generation
    if current { reportWait = wait }
    reportLock.unlock()
    // `cancelReports` can run on another thread before the wait is stored.
    if !current { wait.cancel() }
  }

  private func assess(baseline: IntegrityBaseline, challenge: String?) throws -> IntegrityReport {
    let checks =
      Self.androidSignerChecks + [bundledImagesCheck(baseline.iosBundledImages)]
      + Self.androidAppChecks + [
        SigningIdentityAssessment(baseline: baseline.iosTeamIdentifiers, probe: probe).check
      ] + Self.androidTamperChecks
    return try IntegrityReport(
      observedAt: Date(), signals: snapshot(), checks: checks, challenge: challenge)
  }

  /// Cancels only the independent pull report; event-stream stop methods do not call this.
  public func cancelReports() {
    reportLock.lock()
    guard reportGeneration != nil else {
      reportLock.unlock()
      return
    }
    reportGeneration = nil
    let completion = reportCompletion
    reportCompletion = nil
    let wait = reportWait
    reportWait = nil
    reportLock.unlock()
    DispatchQueue.main.async {
      wait?.cancel()
      completion?(.failure(IntegrityReportError.reportCancelled))
    }
  }

  private func finishReport(generation: UUID, result: Result<IntegrityReport, Error>) {
    reportLock.lock()
    guard reportGeneration == generation else {
      reportLock.unlock()
      return
    }
    reportGeneration = nil
    let completion = reportCompletion
    reportCompletion = nil
    reportWait = nil
    reportLock.unlock()
    completion?(result)
  }

  private func bundledImagesCheck(_ baseline: Set<String>) -> IntegrityCheck {
    let id = "ios.bundled_images.match_expected"
    guard probe.isApplicationActive else {
      return IntegrityCheck(id: id, outcome: .unavailable, reason: "app_not_active")
    }
    guard !baseline.isEmpty else {
      return IntegrityCheck(id: id, outcome: .notConfigured, reason: "image_baseline_absent")
    }
    let inventory = probe.loadedImageInventory()
    return BundledImageAssessment(
      baseline: baseline,
      imagePaths: inventory.paths,
      bundleRoot: probe.bundleRootPath,
      mainExecutable: probe.mainExecutablePath,
      incompleteReason: inventory.incompleteReason
    ).check
  }

  private static let androidSignerChecks = [
    "android.signer.matches_expected",
    "android.install_source.matches_expected",
    "android.native_libraries.match_expected",
  ].map { IntegrityCheck(id: $0, outcome: .unsupported, reason: "platform") }
  private static let androidAppChecks = [
    "android.debuggable",
    "android.app.virtual_host",
    "android.app.secondary_profile",
  ].map { IntegrityCheck(id: $0, outcome: .unsupported, reason: "platform") }
  private static let androidTamperChecks = [
    "android.accessibility.control_risk",
    "android.signer.apk_consistent",
  ].map { IntegrityCheck(id: $0, outcome: .unsupported, reason: "platform") }

  /// The types `snapshot()` can report on iOS, in detection order.
  static let detectionOrder: [HardeningSignalType] = [
    .jailbreak, .instrumentation, .debuggerAttach, .emulator, .screenCaptureActive,
    .externalDisplay, .signatureMismatch,
  ]

  private static let jailbreakPaths = [
    "/Applications/Cydia.app", "/Applications/Sileo.app", "/Applications/Zebra.app",
    "/Library/MobileSubstrate/MobileSubstrate.dylib", "/usr/libexec/ssh-keysign",
    "/usr/bin/ssh", "/etc/apt", "/private/var/lib/apt/", "/var/jb",
  ]

  /// Returns observations in detection order, at most one per type. Unsupported checks are omitted.
  public func snapshot() -> [HardeningSignal] {
    detect(Set(Self.detectionOrder))
  }

  /// Runs the detectors for `types` in detection order. `loads` receives the matching paths of
  /// the current dyld image list and returns observed image loads to merge into `instrumentation`.
  func detect(
    _ types: Set<HardeningSignalType>, loads: (_ listed: [String]) -> [ImageLoad] = { _ in [] }
  ) -> [HardeningSignal] {
    Self.detectionOrder.filter(types.contains).compactMap { type in
      metadata(for: type, loads: loads).map { HardeningSignal(type: type, metadata: $0) }
    }
  }

  private func metadata(
    for type: HardeningSignalType, loads: (_ listed: [String]) -> [ImageLoad]
  ) -> [String: Any]? {
    switch type {
    case .jailbreak:
      let paths = Self.jailbreakPaths.filter(probe.fileExists(atPath:))
      let schemes = ["cydia://", "sileo://"].filter(probe.canOpen(scheme:))
      let evidence = JailbreakEvidence(probe: probe)
      let techniques =
        (paths.isEmpty ? [] : ["paths"]) + (schemes.isEmpty ? [] : ["urlSchemes"])
        + evidence.techniques
      guard !techniques.isEmpty else { return nil }
      let artifacts = paths + evidence.rootlessPaths.filter { !paths.contains($0) }
      return [
        "artifacts": Array(artifacts.prefix(8)), "urlSchemes": schemes, "techniques": techniques,
      ].merging(evidence.metadata) { $1 }
    case .instrumentation:
      let listed = injectedImagePaths()
      return Self.instrumentationMetadata(listed: listed, loads: loads(listed))
    case .debuggerAttach:
      return probe.isDebuggerAttached() ? ["traced": true, "techniques": ["pTraced"]] : nil
    case .emulator:
      #if targetEnvironment(simulator)
        return ["environment": "simulator"]
      #else
        return nil
      #endif
    case .screenCaptureActive:
      return probe.isScreenCaptured() ? ["captured": true, "source": probe.captureSource] : nil
    case .externalDisplay:
      return probe.screenCount > 1 ? ["displayCount": probe.screenCount - 1] : nil
    case .signatureMismatch:
      // iOS does not expose its app-signing certificate fingerprint to sandboxed
      // applications. Report only if the signed main executable lacks a code signature.
      return probe.hasCodeSignature() ? nil : ["codeSignaturePresent": false]
    default:
      return nil
    }
  }

  /// Artifact paths of loaded dyld images that match an injection needle, in dyld order. Only
  /// matching names are copied into Swift strings.
  private func injectedImagePaths() -> [String] {
    var paths: [String] = []
    probe.forEachLoadedImage { name in
      guard InjectionNeedles.matches(name) else { return }
      let path = InjectionNeedles.artifact(String(cString: name))
      if !paths.contains(path) { paths.append(path) }
    }
    return paths
  }

  /// `listed` images are `dyldImage` evidence; observed loads add `dyldImageLoad` when live, or
  /// `dyldImage` when replayed at registration.
  static func instrumentationMetadata(listed: [String], loads: [ImageLoad]) -> [String: Any]? {
    let artifacts = listed + loads.map(\.path).filter { !listed.contains($0) }
    guard !artifacts.isEmpty else { return nil }
    var techniques: [String] = []
    if !listed.isEmpty || loads.contains(where: { !$0.live }) { techniques.append("dyldImage") }
    if loads.contains(where: \.live) { techniques.append("dyldImageLoad") }
    return ["artifacts": Array(artifacts.prefix(8)), "techniques": techniques]
  }

  /// Starts the runtime integrity monitor, replacing any running one. The first pass reports every
  /// current finding as `detected`; later passes report only `detected`, `changed`, or `cleared`
  /// findings, with `change` and `trigger` metadata. `handler` is called on the main thread.
  ///
  /// Monitoring is independent of `startObserving`. It only reports; it never blocks or exits.
  public func startMonitoring(
    _ config: IntegrityMonitorConfig = .init(), handler: @escaping (HardeningSignal) -> Void
  ) {
    stopMonitoring()
    let monitor = IntegrityMonitor(
      config: config, probe: probe, environment: monitorEnvironment,
      detect: { [weak self] types, loads in self?.detect(types, loads: loads) ?? [] },
      handler: handler)
    self.monitor = monitor
    monitor.start()
  }

  /// Stops the integrity monitor. Safe to call when not monitoring.
  public func stopMonitoring() {
    monitor?.stop()
    monitor = nil
  }

  /// Runs a full pass now; changes arrive on the monitoring handler with `trigger: manual`.
  /// No-op when not monitoring.
  public func checkIntegrityNow() {
    monitor?.checkNow()
  }

  /// Applies `protection` and reports what was actually applied. Options not requested are
  /// removed; `.off` restores the window exactly as it was.
  ///
  /// `blockCapture` is best-effort and **not supported by Apple**: it uses undocumented UIKit
  /// behaviour (see `ScreenProtection`) and may stop working in any iOS release. When it cannot be
  /// applied, `unavailable` names the reason; `noWindow` and `windowNotReady` are retried each time
  /// the app becomes active, and `screenProtectionState` reflects the retry.
  @discardableResult
  public func setScreenProtection(_ protection: ScreenProtection) -> ScreenProtectionState {
    self.protection = protection
    applyBlockCapture()
    updateProtectionObservers()
    updateCaptureObservation()
    updateCaptureCover()
    if !protection.obscureAppSwitcher {
      removeObscuringView()
    } else if !probe.isApplicationActive {
      showObscuringView()
    }
    return publishState()
  }

  /// Accepts the cross-platform interaction-protection options. iOS has no equivalent of any of
  /// them, so nothing is applied and each requested option is listed as `<option>:platform`.
  @discardableResult
  public func setInteractionProtection(_ protection: InteractionProtection)
    -> InteractionProtectionState
  {
    interactionProtectionState = InteractionProtectionState(unsupported: protection)
    return interactionProtectionState
  }

  /// Starts delivering capture, screenshot, and external-display changes to `handler`.
  public func startObserving(_ handler: @escaping (HardeningSignal) -> Void) {
    stopObserving()
    self.handler = handler
    let center = NotificationCenter.default
    streamObservers.append(
      center.addObserver(
        forName: UIApplication.userDidTakeScreenshotNotification, object: nil, queue: .main
      ) { [weak self] _ in
        self?.handler?(
          HardeningSignal(
            type: .screenshotTaken,
            metadata: ["active": true, "source": "userDidTakeScreenshotNotification"]))
      })
    streamObservers.append(
      center.addObserver(forName: UIScreen.didConnectNotification, object: nil, queue: .main) {
        [weak self] _ in
        self?.emitExternalDisplay()
      })
    streamObservers.append(
      center.addObserver(forName: UIScreen.didDisconnectNotification, object: nil, queue: .main) {
        [weak self] _ in
        self?.emitExternalDisplay()
      })
    updateCaptureObservation()
  }

  /// Stops event delivery. Safe to call when not observing.
  public func stopObserving() {
    streamObservers.forEach(NotificationCenter.default.removeObserver)
    streamObservers.removeAll()
    handler = nil
    updateCaptureObservation()
  }

  private func applyBlockCapture() {
    guard protection.blockCapture else {
      secureContainer.detach()
      blockCaptureFailure = nil
      return
    }
    blockCaptureFailure = attachSecureContainer()
  }

  /// Hosts the key window in the secure container; returns the unavailability reason on failure.
  private func attachSecureContainer() -> String? {
    if probe.isiOSAppOnMac {
      // On a Mac host the secure layer blanks the window on screen, not just in captures.
      secureContainer.detach()
      return "iosAppOnMac"
    }
    guard let window = probe.keyWindow() ?? secureContainer.attachedWindow else {
      return "noWindow"
    }
    let result = secureContainer.attach(to: window)
    guard result == .attached else { return result.rawValue }
    secureContainer.setSecure(true)
    return nil
  }

  @discardableResult
  private func publishState() -> ScreenProtectionState {
    screenProtectionState = ScreenProtectionState(
      captureBlocked: protection.blockCapture && blockCaptureFailure == nil,
      obscuresWhileCaptured: protection.obscureWhileCaptured,
      obscuresAppSwitcher: protection.obscureAppSwitcher,
      unavailable: blockCaptureFailure.map { ["blockCapture:\($0)"] } ?? [])
    return screenProtectionState
  }

  private func updateProtectionObservers() {
    guard protection != .off else {
      protectionObservers.forEach(NotificationCenter.default.removeObserver)
      protectionObservers.removeAll()
      return
    }
    guard protectionObservers.isEmpty else { return }
    let center = NotificationCenter.default
    protectionObservers.append(
      center.addObserver(
        forName: UIApplication.willResignActiveNotification, object: nil, queue: .main
      ) { [weak self] _ in
        self?.showObscuringView()
      })
    protectionObservers.append(
      center.addObserver(
        forName: UIApplication.didBecomeActiveNotification, object: nil, queue: .main
      ) { [weak self] _ in
        self?.applicationDidBecomeActive()
      })
  }

  private func applicationDidBecomeActive() {
    removeObscuringView()
    if let failure = blockCaptureFailure, Self.retriedBlockCaptureFailures.contains(failure) {
      applyBlockCapture()
      publishState()
    }
    updateCaptureCover()
  }

  /// One capture registration serves both event delivery and the capture cover.
  private func updateCaptureObservation() {
    let needed = handler != nil || protection.obscureWhileCaptured
    if needed, captureObservation == nil {
      captureObservation = probe.observeCaptureChanges { [weak self] in
        self?.captureStateChanged()
      }
    } else if !needed {
      captureObservation?.cancel()
      captureObservation = nil
    }
  }

  private func captureStateChanged() {
    let captured = probe.isScreenCaptured()
    handler?(
      HardeningSignal(
        type: .screenCaptureActive, metadata: ["active": captured, "source": probe.captureSource]))
    updateCaptureCover(captured: captured)
  }

  private func emitExternalDisplay() {
    let count = probe.screenCount - 1
    handler?(
      HardeningSignal(
        type: .externalDisplay,
        metadata: ["connected": count > 0, "displayCount": max(0, count)]))
  }

  private func updateCaptureCover(captured: Bool? = nil) {
    guard protection.obscureWhileCaptured, captured ?? probe.isScreenCaptured() else {
      captureCoverView?.removeFromSuperview()
      captureCoverView = nil
      return
    }
    guard captureCoverView == nil, let window = probe.keyWindow() else { return }
    let cover = UIView(frame: window.bounds)
    cover.backgroundColor = .black
    cover.autoresizingMask = [.flexibleWidth, .flexibleHeight]
    cover.accessibilityIdentifier = Self.captureCoverViewIdentifier
    window.addSubview(cover)
    captureCoverView = cover
  }

  private func showObscuringView() {
    guard protection.obscureAppSwitcher, obscuringView == nil, let window = probe.keyWindow()
    else { return }
    let view = UIVisualEffectView(effect: UIBlurEffect(style: .regular))
    view.frame = window.bounds
    view.autoresizingMask = [.flexibleWidth, .flexibleHeight]
    view.accessibilityIdentifier = Self.obscuringViewIdentifier
    window.addSubview(view)
    obscuringView = view
  }

  private func removeObscuringView() {
    obscuringView?.removeFromSuperview()
    obscuringView = nil
  }
}

/// Environment reads behind the detectors; replaceable in tests.
protocol HardeningProbe {
  var screenCount: Int { get }
  var isApplicationActive: Bool { get }
  /// True when the app is in the background; false while it launches.
  var isApplicationInBackground: Bool { get }
  /// Calls `onEnd` on main, never before returning, once the app becomes active, enters the
  /// background, or `limit` seconds pass. Not called after `cancel()`.
  func waitForActivation(limit: TimeInterval, _ onEnd: @escaping () -> Void) -> ActivationWait
  /// True when an iPhone/iPad app runs on an Apple silicon Mac.
  var isiOSAppOnMac: Bool { get }
  /// The API behind `isScreenCaptured()`: `"sceneCaptureState"` (iOS 17+) or `"screenIsCaptured"`.
  var captureSource: String { get }
  func keyWindow() -> UIWindow?
  func fileExists(atPath path: String) -> Bool
  /// True when `/` belongs to a host Mac, not to an iOS device.
  var sharesHostRootFileSystem: Bool { get }
  /// Looks `path` up without following a final symbolic link.
  func presence(ofPath path: String) -> PathPresence
  /// The mounted file systems; empty when the mount table cannot be read.
  func mountTable() -> [MountEntry]
  func canOpen(scheme: String) -> Bool
  /// Calls `body` with each loaded dyld image path; the pointer is valid only during the call.
  func forEachLoadedImage(_ body: (UnsafePointer<CChar>) -> Void)
  /// Delivers injection-matching dyld image loads on the main queue until cancelled.
  func observeImageLoads(_ onLoad: @escaping ([ImageLoad]) -> Void) -> ImageLoadObservation
  func isDebuggerAttached() -> Bool
  func isScreenCaptured() -> Bool
  /// Calls `onChange` on the main queue whenever the capture state may have changed.
  func observeCaptureChanges(_ onChange: @escaping () -> Void) -> CaptureObservation
  func hasCodeSignature() -> Bool
  var bundleRootPath: String? { get }
  var mainExecutablePath: String? { get }
  /// Nil when the file cannot be opened for reading.
  func openFile(atPath path: String) -> ByteSource?
  func loadedImageInventory() -> LoadedImageInventory
}

/// A live capture-state registration; `cancel()` ends it and is idempotent.
protocol CaptureObservation: AnyObject {
  func cancel()
}

struct SystemProbe: HardeningProbe {
  var screenCount: Int { UIScreen.screens.count }

  var isApplicationActive: Bool { UIApplication.shared.applicationState == .active }

  var isApplicationInBackground: Bool {
    let application = UIApplication.shared
    return Self.isInBackground(
      state: application.applicationState, hasScene: !application.connectedScenes.isEmpty)
  }

  var isiOSAppOnMac: Bool { ProcessInfo.processInfo.isiOSAppOnMac }

  var captureSource: String {
    if #available(iOS 17.0, *) { return "sceneCaptureState" }
    return "screenIsCaptured"
  }

  /// Connected window scenes, foreground-active first. Apps on the app-delegate lifecycle still
  /// get one implicit window scene.
  static func windowScenes() -> [UIWindowScene] {
    let scenes = UIApplication.shared.connectedScenes.compactMap { $0 as? UIWindowScene }
    return scenes.filter { $0.activationState == .foregroundActive }
      + scenes.filter { $0.activationState != .foregroundActive }
  }

  func keyWindow() -> UIWindow? {
    Self.windowScenes().lazy.compactMap { $0.windows.first(where: \.isKeyWindow) }.first
  }

  func fileExists(atPath path: String) -> Bool {
    FileManager.default.fileExists(atPath: path)
  }

  func canOpen(scheme: String) -> Bool {
    guard let url = URL(string: scheme) else { return false }
    return UIApplication.shared.canOpenURL(url)
  }

  func forEachLoadedImage(_ body: (UnsafePointer<CChar>) -> Void) {
    for index in 0..<_dyld_image_count() {
      // An image can unload between the count and the lookup.
      _dyld_get_image_name(index).map(body)
    }
  }
  var bundleRootPath: String? { Bundle.main.bundleURL.path }
  var mainExecutablePath: String? { Bundle.main.executableURL?.path }
  func openFile(atPath path: String) -> ByteSource? { FileByteSource(path: path) }

  func loadedImageInventory() -> LoadedImageInventory {
    guard let root = bundleRootPath, let executable = mainExecutablePath else {
      return LoadedImageInventory(paths: [], incompleteReason: "bundle_identity_unavailable")
    }
    var paths: [String] = []
    var incompleteReason: String?
    root.withCString { rootPointer in
      executable.withCString { executablePointer in
        let rootLength = strlen(rootPointer)
        let executableLength = strlen(executablePointer)
        forEachLoadedImage { pointer in
          let length = strnlen(pointer, 513)
          guard rootLength < length, strncmp(pointer, rootPointer, rootLength) == 0,
            pointer[rootLength] == 47
          else { return }
          guard length <= 512 else {
            incompleteReason = "image_path_too_long"
            return
          }
          if length == executableLength && strncmp(pointer, executablePointer, length) == 0 {
            return
          }
          guard paths.count < 256 else {
            incompleteReason = "image_inventory_limit"
            return
          }
          paths.append(String(cString: pointer))
        }
      }
    }
    return LoadedImageInventory(paths: paths, incompleteReason: incompleteReason)
  }

  func observeImageLoads(_ onLoad: @escaping ([ImageLoad]) -> Void) -> ImageLoadObservation {
    DyldImageLoadObserver.shared.observe(onLoad)
  }

  func isDebuggerAttached() -> Bool {
    var process = kinfo_proc()
    var size = MemoryLayout<kinfo_proc>.stride
    var mib: [Int32] = [CTL_KERN, KERN_PROC, KERN_PROC_PID, getpid()]
    let result = sysctl(&mib, u_int(mib.count), &process, &size, nil, 0)
    return result == 0 && (process.kp_proc.p_flag & P_TRACED) != 0
  }

  func isScreenCaptured() -> Bool {
    if #available(iOS 17.0, *) {
      return Self.windowScenes().contains { $0.traitCollection.sceneCaptureState == .active }
    }
    return UIScreen.main.isCaptured
  }

  func observeCaptureChanges(_ onChange: @escaping () -> Void) -> CaptureObservation {
    if #available(iOS 17.0, *) { return SceneCaptureStateObservation(onChange: onChange) }
    return ScreenCapturedObservation(onChange: onChange)
  }

  func hasCodeSignature() -> Bool {
    guard let executable = Bundle.main.executableURL,
      let data = Self.readHeaderAndLoadCommands(of: executable)
    else { return false }
    return Self.containsCodeSignature(data)
  }

  /// Upper bound on `sizeofcmds`; larger values are treated as malformed.
  static let maxLoadCommandsSize = 4 << 20

  /// Reads only the 64-bit Mach-O header and its load commands, not the whole executable.
  static func readHeaderAndLoadCommands(of url: URL) -> Data? {
    guard let handle = try? FileHandle(forReadingFrom: url) else { return nil }
    defer { try? handle.close() }
    guard let header = try? handle.read(upToCount: 32), header.count == 32 else { return nil }
    let size = Int(header[20..<24].withUnsafeBytes { $0.loadUnaligned(as: UInt32.self) })
    guard size <= maxLoadCommandsSize else { return nil }
    // `read` returns nil at end of file; a short read leaves truncated commands for the parser.
    return header + ((try? handle.read(upToCount: size)) ?? Data())
  }

  /// Scans little-endian 64-bit Mach-O load commands for `LC_CODE_SIGNATURE`.
  static func containsCodeSignature(_ data: Data) -> Bool {
    guard data.count >= 32 else { return false }
    let magic = data.prefix(4).withUnsafeBytes { $0.loadUnaligned(as: UInt32.self) }
    guard magic == 0xfeed_facf else { return false }
    let commandCount = data[16..<20].withUnsafeBytes { $0.loadUnaligned(as: UInt32.self) }
    var offset = 32
    for _ in 0..<min(commandCount, 4096) {
      guard offset + 8 <= data.count else { break }
      let command = data[offset..<(offset + 4)].withUnsafeBytes {
        $0.loadUnaligned(as: UInt32.self)
      }
      let commandSize = data[(offset + 4)..<(offset + 8)].withUnsafeBytes {
        $0.loadUnaligned(as: UInt32.self)
      }
      if command == 0x1d { return true }
      guard commandSize >= 8, Int(commandSize) <= data.count - offset else { break }
      offset += Int(commandSize)
    }
    return false
  }
}

/// iOS 15–16 capture changes: `UIScreen.capturedDidChangeNotification`.
final class ScreenCapturedObservation: CaptureObservation {
  private var token: NSObjectProtocol?

  init(onChange: @escaping () -> Void) {
    token = NotificationCenter.default.addObserver(
      forName: UIScreen.capturedDidChangeNotification, object: nil, queue: .main
    ) { _ in onChange() }
  }

  deinit {
    cancel()
  }

  func cancel() {
    token.map(NotificationCenter.default.removeObserver)
    token = nil
  }
}

/// iOS 17+ capture changes: the `UITraitSceneCaptureState` trait of every connected window scene,
/// including scenes that connect after registration.
@available(iOS 17.0, *)
final class SceneCaptureStateObservation: CaptureObservation {
  private struct Registration {
    weak var environment: AnyObject?
    let unregister: () -> Void
  }

  private let onChange: () -> Void
  private var registrations: [Registration] = []
  private var connectToken: NSObjectProtocol?

  init(onChange: @escaping () -> Void) {
    self.onChange = onChange
    for scene in SystemProbe.windowScenes() { register(scene) }
    connectToken = NotificationCenter.default.addObserver(
      forName: UIScene.willConnectNotification, object: nil, queue: .main
    ) { [weak self] notification in
      (notification.object as? UIWindowScene).map { self?.register($0) }
    }
  }

  deinit {
    cancel()
  }

  /// Follows the capture trait of `environment` (a window scene in production) until cancelled.
  /// The kit runs on the main thread, and scene notifications are delivered on `.main`.
  func register<Environment: UITraitChangeObservable & UITraitEnvironment>(
    _ environment: Environment
  ) {
    guard !registrations.contains(where: { $0.environment === environment }) else { return }
    let onChange = self.onChange
    let token = MainActor.assumeIsolated {
      environment.registerForTraitChanges([UITraitSceneCaptureState.self]) {
        (_: Environment, _: UITraitCollection) in onChange()
      }
    }
    registrations.append(
      Registration(environment: environment) { [weak environment] in
        MainActor.assumeIsolated { environment?.unregisterForTraitChanges(token) }
      })
  }

  func cancel() {
    connectToken.map(NotificationCenter.default.removeObserver)
    connectToken = nil
    let registrations = self.registrations
    self.registrations.removeAll()
    for registration in registrations { registration.unregister() }
  }
}
