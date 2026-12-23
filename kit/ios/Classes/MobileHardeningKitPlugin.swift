import Flutter

/// Flutter adapter: maps channel calls onto the native `MobileHardeningKit` core.
public class MobileHardeningKitPlugin: NSObject, FlutterPlugin, FlutterStreamHandler {
  private let kit: MobileHardeningKit
  private var engineAttached = true
  /// Handler of the integrity-monitor stream; separate from the screen-events handler (`self`).
  let integrityStreamHandler: IntegrityStreamHandler

  public override init() {
    let kit = MobileHardeningKit()
    self.kit = kit
    integrityStreamHandler = IntegrityStreamHandler(kit: kit)
    super.init()
  }

  public static func register(with registrar: FlutterPluginRegistrar) {
    let methods = FlutterMethodChannel(
      name: "mobile_hardening_kit", binaryMessenger: registrar.messenger())
    let events = FlutterEventChannel(
      name: "mobile_hardening_kit/events", binaryMessenger: registrar.messenger())
    let integrityEvents = FlutterEventChannel(
      name: "mobile_hardening_kit/integrity_events", binaryMessenger: registrar.messenger())
    let instance = MobileHardeningKitPlugin()
    registrar.addMethodCallDelegate(instance, channel: methods)
    events.setStreamHandler(instance)
    integrityEvents.setStreamHandler(instance.integrityStreamHandler)
  }
  public func detachFromEngine(for registrar: FlutterPluginRegistrar) {
    engineAttached = false
    kit.cancelReports()
    kit.stopObserving()
    kit.stopMonitoring()
  }
  public func handle(_ call: FlutterMethodCall, result: @escaping FlutterResult) {
    switch call.method {
    case "snapshot": result(kit.snapshot().map(\.dictionary))
    case "report":
      do {
        let arguments = call.arguments as? [String: Any] ?? [:]
        let baseline = try Self.parseBaseline(arguments["baseline"])
        let challenge = try Self.parseChallenge(arguments["challenge"])
        kit.report(baseline: baseline, challenge: challenge) { [weak self] outcome in
          guard let self, self.engineAttached else { return }
          switch outcome {
          case .success(let report): result(report.channelReply)
          case .failure(let error):
            result(
              FlutterError(
                code: Self.reportErrorCode(error), message: "Unable to produce integrity report.",
                details: nil))
          }
        }
      } catch IntegrityReportError.invalidChallenge {
        result(
          FlutterError(
            code: "invalid_challenge", message: "Invalid report challenge.", details: nil))
      } catch {
        result(
          FlutterError(
            code: "invalid_baseline", message: "Invalid integrity baseline.", details: nil))
      }
    case "setScreenProtection":
      let arguments = call.arguments as? [String: Any]
      func option(_ key: String) -> Bool { arguments?[key] as? Bool ?? false }
      let protection = ScreenProtection(
        blockCapture: option("blockCapture"),
        obscureWhileCaptured: option("obscureWhileCaptured"),
        obscureAppSwitcher: option("obscureAppSwitcher"))
      result(kit.setScreenProtection(protection).toMap())
    case "setInteractionProtection":
      let arguments = call.arguments as? [String: Any]
      func option(_ key: String) -> Bool { arguments?[key] as? Bool ?? false }
      let protection = InteractionProtection(
        hideOverlays: option("hideOverlays"),
        filterObscuredTouches: option("filterObscuredTouches"),
        restrictAccessibility: option("restrictAccessibility"))
      result(kit.setInteractionProtection(protection).toMap())
    case "checkLocation":
      // A location check needs a location the host already holds; the adapter never obtains one.
      result(
        IntegrityCheck(
          id: "ios.location.simulated", outcome: .unsupported, reason: "host_location_required"
        ).dictionary)
    case "checkIntegrityNow":
      kit.checkIntegrityNow()
      result(nil)
    default: result(FlutterMethodNotImplemented)
    }
  }

  static func reportErrorCode(_ error: Error) -> String {
    switch error as? IntegrityReportError {
    case .reportBusy: return "report_busy"
    case .payloadEncodingFailed: return "report_failed"
    default: return "report_cancelled"
    }
  }

  private static func parseChallenge(_ value: Any?) throws -> String? {
    guard let value else { return nil }
    guard let challenge = value as? String else { throw IntegrityReportError.invalidChallenge }
    try ReportPayload.validate(challenge: challenge)
    return challenge
  }

  private static func parseBaseline(_ value: Any?) throws -> IntegrityBaseline {
    guard let value else { return IntegrityBaseline() }
    guard let map = value as? [String: Any],
      Set(map.keys).isSubset(of: [
        "androidInstallerPackages", "androidNativeLibraryDigests", "iosBundledImages",
        "iosTeamIdentifiers",
      ])
    else { throw IntegrityReportError.invalidBaseline }
    func strings(_ key: String) throws -> Set<String> {
      guard let array = map[key] else { return [] }
      guard let values = array as? [String] else { throw IntegrityReportError.invalidBaseline }
      return Set(values)
    }
    let digests: [String: String]
    if let raw = map["androidNativeLibraryDigests"] {
      guard let value = raw as? [String: String] else { throw IntegrityReportError.invalidBaseline }
      digests = value
    } else {
      digests = [:]
    }
    let baseline = IntegrityBaseline(
      androidInstallerPackages: try strings("androidInstallerPackages"),
      androidNativeLibraryDigests: digests,
      iosBundledImages: try strings("iosBundledImages"),
      iosTeamIdentifiers: try strings("iosTeamIdentifiers"))
    try baseline.validate()
    return baseline
  }

  public func onListen(withArguments arguments: Any?, eventSink events: @escaping FlutterEventSink)
    -> FlutterError?
  {
    kit.startObserving { events($0.dictionary) }
    return nil
  }

  public func onCancel(withArguments arguments: Any?) -> FlutterError? {
    kit.stopObserving()
    return nil
  }
}

/// Streams integrity-monitor findings. The core delivers the start pass synchronously inside
/// `startMonitoring`; that is safe here because Flutter hands over a live sink in `onListen`.
final class IntegrityStreamHandler: NSObject, FlutterStreamHandler {
  private static let defaultIntervalMs = 30_000.0
  private let kit: MobileHardeningKit

  init(kit: MobileHardeningKit) {
    self.kit = kit
  }

  func onListen(withArguments arguments: Any?, eventSink events: @escaping FlutterEventSink)
    -> FlutterError?
  {
    // Missing or invalid values fall back to the defaults; the certificate and trusted
    // accessibility packages are Android-only and ignored.
    let arguments = arguments as? [String: Any]
    let intervalMs = (arguments?["intervalMs"] as? NSNumber)?.doubleValue ?? Self.defaultIntervalMs
    let config = IntegrityMonitorConfig(
      interval: intervalMs / 1000, checkOnResume: arguments?["checkOnResume"] as? Bool ?? true)
    kit.startMonitoring(config) { events($0.dictionary) }
    return nil
  }

  func onCancel(withArguments arguments: Any?) -> FlutterError? {
    kit.stopMonitoring()
    return nil
  }
}
