import Flutter
import UIKit
import XCTest

@testable import mobile_hardening_kit

/// Records channel traffic so a real `FlutterEventChannel` can be driven without an engine.
private final class FakeMessenger: NSObject, FlutterBinaryMessenger {
  private(set) var handlers: [String: FlutterBinaryMessageHandler] = [:]
  private(set) var sent: [(channel: String, message: Data?)] = []

  func send(onChannel channel: String, message: Data?) {
    sent.append((channel, message))
  }

  func send(onChannel channel: String, message: Data?, binaryReply callback: FlutterBinaryReply?) {
    sent.append((channel, message))
  }

  func setMessageHandlerOnChannel(
    _ channel: String, binaryMessageHandler handler: FlutterBinaryMessageHandler?
  ) -> FlutterBinaryMessengerConnection {
    handlers[channel] = handler
    return 1
  }

  func cleanUpConnection(_ connection: FlutterBinaryMessengerConnection) {}
}

final class RunnerTests: XCTestCase {
  /// iOS `observedAt` carries milliseconds, so fractional seconds are required.
  private static let timestampFormatter: ISO8601DateFormatter = {
    let formatter = ISO8601DateFormatter()
    formatter.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
    return formatter
  }()

  private var plugin: MobileHardeningKitPlugin!
  private var testWindow: UIWindow?

  override func setUp() {
    super.setUp()
    plugin = MobileHardeningKitPlugin()
  }

  override func tearDown() {
    _ = call("setScreenProtection", [:])
    testWindow?.isHidden = true
    testWindow = nil
    plugin = nil
    super.tearDown()
  }

  func testSimulatorSnapshotIncludesSimulatorSignal() throws {
    #if targetEnvironment(simulator)
      let plugin = MobileHardeningKitPlugin()
      var response: Any?
      plugin.handle(FlutterMethodCall(methodName: "snapshot", arguments: [:])) { value in
        response = value
      }
      let signals = try XCTUnwrap(response as? [[String: Any]])
      let emulator = try XCTUnwrap(signals.first { $0["type"] as? String == "emulator" })
      let types = signals.compactMap { $0["type"] as? String }
      XCTAssertEqual(Set(types).count, types.count)
      for signal in signals { XCTAssertNil(signal["confidence"]) }
      XCTAssertEqual((emulator["metadata"] as? [String: String])?["environment"], "simulator")
    #else
      throw XCTSkip("Simulator signal is only emitted by simulator builds.")
    #endif
  }

  // MARK: screen protection

  private func call(_ method: String, _ arguments: Any?) -> Any? {
    var response: Any?
    plugin.handle(FlutterMethodCall(methodName: method, arguments: arguments)) { response = $0 }
    return response
  }

  private func setProtection(_ arguments: Any?) throws -> [String: Any] {
    try XCTUnwrap(call("setScreenProtection", arguments) as? [String: Any])
  }

  /// A key window in the host app's window scene, as the scene-based key-window lookup sees it.
  private func makeKeyWindow() throws -> UIWindow {
    let scene = try XCTUnwrap(
      UIApplication.shared.connectedScenes.compactMap { $0 as? UIWindowScene }.first)
    let window = UIWindow(windowScene: scene)
    window.frame = scene.coordinateSpace.bounds
    window.makeKeyAndVisible()
    testWindow = window
    return window
  }

  private func overlays(in window: UIWindow, _ identifier: String) -> [UIView] {
    window.subviews.filter { $0.accessibilityIdentifier == identifier }
  }

  func testAppSwitcherProtectionDoesNotRequireEventSubscription() throws {
    let window = try makeKeyWindow()
    let state = try setProtection(["obscureAppSwitcher": true])
    XCTAssertEqual(state["obscuresAppSwitcher"] as? Bool, true)
    NotificationCenter.default.post(name: UIApplication.willResignActiveNotification, object: nil)
    XCTAssertEqual(overlays(in: window, MobileHardeningKit.obscuringViewIdentifier).count, 1)
    NotificationCenter.default.post(name: UIApplication.didBecomeActiveNotification, object: nil)
    XCTAssertTrue(overlays(in: window, MobileHardeningKit.obscuringViewIdentifier).isEmpty)
  }

  func testSetScreenProtectionReturnsTheAppliedStateMap() throws {
    let state = try setProtection([
      "blockCapture": false, "obscureWhileCaptured": true, "obscureAppSwitcher": false,
    ])
    XCTAssertEqual(
      Set(state.keys),
      ["captureBlocked", "obscuresWhileCaptured", "obscuresAppSwitcher", "unavailable"])
    XCTAssertEqual(state["captureBlocked"] as? Bool, false)
    XCTAssertEqual(state["obscuresWhileCaptured"] as? Bool, true)
    XCTAssertEqual(state["obscuresAppSwitcher"] as? Bool, false)
    XCTAssertEqual(state["unavailable"] as? [String], [])
  }

  func testMissingArgumentsRequestNoProtection() throws {
    let window = try makeKeyWindow()
    let state = try setProtection(nil)
    XCTAssertEqual(state["captureBlocked"] as? Bool, false)
    XCTAssertEqual(state["obscuresWhileCaptured"] as? Bool, false)
    XCTAssertEqual(state["obscuresAppSwitcher"] as? Bool, false)
    NotificationCenter.default.post(name: UIApplication.willResignActiveNotification, object: nil)
    XCTAssertTrue(overlays(in: window, MobileHardeningKit.obscuringViewIdentifier).isEmpty)
  }

  func testBlockCaptureReparentsTheKeyWindowAndOffRestoresIt() throws {
    let window = try makeKeyWindow()
    let originalSuperlayer = try XCTUnwrap(window.layer.superlayer)
    let originalIndex = originalSuperlayer.sublayers?.firstIndex(of: window.layer)
    let state = try setProtection(["blockCapture": true])
    XCTAssertEqual(state["captureBlocked"] as? Bool, true)
    XCTAssertEqual(state["unavailable"] as? [String], [])
    let secureLayer = try XCTUnwrap(window.layer.superlayer)
    XCTAssertFalse(secureLayer === originalSuperlayer)
    let field = try XCTUnwrap(secureLayer.superlayer?.delegate as? UITextField)
    XCTAssertTrue(field.isSecureTextEntry)
    XCTAssertTrue(secureLayer.superlayer?.superlayer === originalSuperlayer)
    XCTAssertEqual(try setProtection(["blockCapture": false])["captureBlocked"] as? Bool, false)
    XCTAssertTrue(window.layer.superlayer === originalSuperlayer)
    XCTAssertEqual(originalSuperlayer.sublayers?.firstIndex(of: window.layer), originalIndex)
  }

  func testTheRemovedBooleanMethodIsNotImplemented() {
    let response = call("setScreenProtectionEnabled", ["enabled": true])
    XCTAssertTrue((response as AnyObject) === FlutterMethodNotImplemented)
  }

  func testSnapshotReturnsSchemaMaps() throws {
    let plugin = MobileHardeningKitPlugin()
    var response: Any?
    plugin.handle(FlutterMethodCall(methodName: "snapshot", arguments: nil)) { response = $0 }
    let signals = try XCTUnwrap(response as? [[String: Any]])
    for signal in signals {
      XCTAssertEqual(Set(signal.keys), ["type", "observedAt", "metadata"])
      XCTAssertTrue(signal["type"] is String)
      XCTAssertNotNil(
        Self.timestampFormatter.date(from: try XCTUnwrap(signal["observedAt"] as? String)))
      XCTAssertTrue(signal["metadata"] is [String: Any])
    }
  }

  func testCheckLocationNeedsAHostSuppliedLocation() throws {
    let check = try XCTUnwrap(call("checkLocation", nil) as? [String: Any])
    XCTAssertEqual(check["id"] as? String, "ios.location.simulated")
    XCTAssertEqual(check["outcome"] as? String, "unsupported")
    XCTAssertEqual(check["reason"] as? String, "host_location_required")
    XCTAssertEqual((check["evidence"] as? [String: Any])?.count, 0)
  }

  func testUnknownMethodIsNotImplemented() {
    let plugin = MobileHardeningKitPlugin()
    var response: Any?
    plugin.handle(FlutterMethodCall(methodName: "unknown", arguments: nil)) { response = $0 }
    XCTAssertTrue((response as AnyObject) === FlutterMethodNotImplemented)
  }

  func testEventStreamForwardsSignalMapsUntilCancelled() throws {
    let plugin = MobileHardeningKitPlugin()
    var events: [[String: Any]] = []
    XCTAssertNil(
      plugin.onListen(withArguments: nil) { event in
        if let map = event as? [String: Any] { events.append(map) }
      })
    NotificationCenter.default.post(
      name: UIApplication.userDidTakeScreenshotNotification, object: nil)
    let delivered = expectation(description: "event delivered")
    DispatchQueue.main.async { delivered.fulfill() }
    wait(for: [delivered], timeout: 2)
    XCTAssertEqual(events.first?["type"] as? String, "screenshotTaken")
    XCTAssertNil(plugin.onCancel(withArguments: nil))
    let count = events.count
    NotificationCenter.default.post(
      name: UIApplication.userDidTakeScreenshotNotification, object: nil)
    let drained = expectation(description: "queue drained")
    DispatchQueue.main.async { drained.fulfill() }
    wait(for: [drained], timeout: 2)
    XCTAssertEqual(events.count, count)
  }

  // MARK: integrity monitor

  private var isSimulator: Bool {
    #if targetEnvironment(simulator)
      return true
    #else
      return false
    #endif
  }

  private func pumpMainQueue() {
    let drained = expectation(description: "queue drained")
    DispatchQueue.main.async { drained.fulfill() }
    wait(for: [drained], timeout: 2)
  }

  func testCheckIntegrityNowReturnsNilWhetherOrNotMonitoring() {
    XCTAssertNil(call("checkIntegrityNow", nil))
    let handler = plugin.integrityStreamHandler
    XCTAssertNil(handler.onListen(withArguments: nil) { _ in })
    XCTAssertNil(call("checkIntegrityNow", nil))
    XCTAssertNil(handler.onCancel(withArguments: nil))
    XCTAssertNil(call("checkIntegrityNow", nil))
  }

  func testIntegrityStreamDeliversTheStartPassSynchronouslyInsideOnListen() throws {
    try XCTSkipUnless(isSimulator, "The simulator always reports an emulator finding.")
    let handler = plugin.integrityStreamHandler
    var events: [[String: Any]] = []
    XCTAssertNil(
      handler.onListen(withArguments: [
        "intervalMs": 5000, "checkOnResume": false,
        "expectedSigningCertificateSha256": "ignored", "trustedAccessibilityPackages": ["a"],
      ]) { event in
        if let map = event as? [String: Any] { events.append(map) }
      })
    let emulator = try XCTUnwrap(events.first { $0["type"] as? String == "emulator" })
    let metadata = try XCTUnwrap(emulator["metadata"] as? [String: Any])
    XCTAssertEqual(metadata["change"] as? String, "detected")
    XCTAssertEqual(metadata["trigger"] as? String, "start")
    XCTAssertNotNil(
      Self.timestampFormatter.date(from: try XCTUnwrap(emulator["observedAt"] as? String)))
    for event in events {
      XCTAssertNotEqual(event["type"] as? String, "screenCaptureActive")
      XCTAssertNotEqual(event["type"] as? String, "externalDisplay")
    }
    let count = events.count
    call("checkIntegrityNow", nil).map { XCTFail("unexpected \($0)") }
    XCTAssertEqual(events.count, count, "an unchanged manual pass reports nothing")
    XCTAssertNil(handler.onCancel(withArguments: nil))
  }

  func testIntegrityStreamFallsBackToDefaultsForInvalidArguments() throws {
    try XCTSkipUnless(isSimulator, "The simulator always reports an emulator finding.")
    let handler = plugin.integrityStreamHandler
    for arguments: Any? in [
      nil, "bad", ["intervalMs": "soon", "checkOnResume": "yes"] as [String: Any],
    ] {
      var types: [String] = []
      XCTAssertNil(
        handler.onListen(withArguments: arguments) { event in
          types.append((event as? [String: Any])?["type"] as? String ?? "?")
        })
      XCTAssertTrue(types.contains("emulator"), "\(types)")
      XCTAssertNil(handler.onCancel(withArguments: nil))
    }
  }

  func testIntegrityStreamIsSeparateFromTheScreenEventsHandler() throws {
    let handler = plugin.integrityStreamHandler
    var integrity: [String] = []
    var screen: [String] = []
    _ = handler.onListen(withArguments: nil) { event in
      integrity.append((event as? [String: Any])?["type"] as? String ?? "?")
    }
    _ = plugin.onListen(withArguments: nil) { event in
      screen.append((event as? [String: Any])?["type"] as? String ?? "?")
    }
    integrity.removeAll()
    NotificationCenter.default.post(
      name: UIApplication.userDidTakeScreenshotNotification, object: nil)
    pumpMainQueue()
    XCTAssertEqual(screen.first, "screenshotTaken")
    XCTAssertFalse(integrity.contains("screenshotTaken"))
    _ = plugin.onCancel(withArguments: nil)
    screen.removeAll()
    _ = handler.onCancel(withArguments: nil)
    NotificationCenter.default.post(
      name: UIApplication.userDidTakeScreenshotNotification, object: nil)
    pumpMainQueue()
    XCTAssertTrue(screen.isEmpty)
    XCTAssertTrue(integrity.isEmpty)
  }

  func testStartPassReachesTheMessengerThroughARealEventChannel() throws {
    try XCTSkipUnless(isSimulator, "The simulator always reports an emulator finding.")
    let messenger = FakeMessenger()
    let name = "mobile_hardening_kit/integrity_events"
    let channel = FlutterEventChannel(name: name, binaryMessenger: messenger)
    channel.setStreamHandler(plugin.integrityStreamHandler)
    let codec = FlutterStandardMethodCodec.sharedInstance()
    let handle = try XCTUnwrap(messenger.handlers[name])
    func send(_ method: String, _ arguments: Any?) {
      let message = codec.encode(FlutterMethodCall(methodName: method, arguments: arguments))
      handle(message) { _ in }
    }
    send("listen", ["intervalMs": 30000, "checkOnResume": true])
    let delivered = messenger.sent.filter { $0.channel == name }.compactMap {
      entry -> [String: Any]? in
      guard let data = entry.message else { return nil }
      return codec.decodeEnvelope(data) as? [String: Any]
    }
    XCTAssertTrue(delivered.contains { $0["type"] as? String == "emulator" }, "\(delivered)")
    send("cancel", nil)
    let count = messenger.sent.count
    XCTAssertNil(call("checkIntegrityNow", nil))
    XCTAssertEqual(messenger.sent.count, count)
  }

  func testReportMethodReturnsCanonicalMapWithoutChangingActiveStreams() throws {
    XCTAssertNil(plugin.onListen(withArguments: nil) { _ in })
    let integrityHandler = plugin.integrityStreamHandler
    XCTAssertNil(integrityHandler.onListen(withArguments: ["intervalMs": 30000]) { _ in })
    let delivered = expectation(description: "native report map")
    plugin.handle(FlutterMethodCall(methodName: "report", arguments: ["baseline": [:]])) { value in
      let report = value as? [String: Any]
      XCTAssertEqual(report?["schema"] as? String, "mhk/integrity-report@1")
      let checks = report?["checks"] as? [[String: Any]]
      XCTAssertEqual(
        checks?.compactMap { $0["id"] as? String },
        [
          "android.signer.matches_expected", "android.install_source.matches_expected",
          "android.native_libraries.match_expected", "ios.bundled_images.match_expected",
          "android.debuggable", "android.app.virtual_host", "android.app.secondary_profile",
          "ios.signing_identity.matches_expected", "android.accessibility.control_risk",
          "android.signer.apk_consistent",
        ])
      XCTAssertEqual(checks?.dropFirst(3).first?["outcome"] as? String, "not_configured")
      XCTAssertEqual(checks?.dropFirst(7).first?["reason"] as? String, "team_baseline_absent")
      XCTAssertNotNil(report?["signals"] as? [[String: Any]])
      delivered.fulfill()
    }
    wait(for: [delivered], timeout: 2)
    XCTAssertNil(plugin.onCancel(withArguments: nil))
    XCTAssertNil(integrityHandler.onCancel(withArguments: nil))
  }

  private func report(_ arguments: [String: Any]) -> Any? {
    let received = expectation(description: "report reply")
    var reply: Any?
    plugin.handle(FlutterMethodCall(methodName: "report", arguments: arguments)) {
      reply = $0
      received.fulfill()
    }
    wait(for: [received], timeout: 2)
    return reply
  }

  func testReportReplyCarriesTheContentOfItsPayload() throws {
    let challenge = "server_nonce-0123456789"
    var reply = try XCTUnwrap(report(["challenge": challenge]) as? [String: Any])
    let payload = try XCTUnwrap(reply.removeValue(forKey: "payload") as? String)
    let digest = try XCTUnwrap(reply.removeValue(forKey: "payloadSha256") as? String)
    XCTAssertNotNil(digest.range(of: "^[A-Za-z0-9_-]{43}$", options: .regularExpression))
    XCTAssertEqual(reply["challenge"] as? String, challenge)
    let decoded = try JSONSerialization.jsonObject(with: Data(payload.utf8))
    XCTAssertEqual(decoded as? NSDictionary, reply as NSDictionary)

    let plain = try XCTUnwrap(report([:]) as? [String: Any])
    XCTAssertNil(plain["challenge"])
    XCTAssertNotNil(plain["payload"] as? String)
    XCTAssertNotNil(plain["payloadSha256"] as? String)
  }

  func testReportRejectsInvalidChallenges() {
    let invalid: [Any] = ["short", "spaces are not allowed", 42, NSNull()]
    for challenge in invalid {
      XCTAssertEqual(
        (report(["challenge": challenge]) as? FlutterError)?.code, "invalid_challenge",
        "\(challenge)")
    }
  }

  func testReportErrorsMapToDistinctCodes() {
    XCTAssertEqual(
      MobileHardeningKitPlugin.reportErrorCode(IntegrityReportError.reportBusy), "report_busy")
    XCTAssertEqual(
      MobileHardeningKitPlugin.reportErrorCode(IntegrityReportError.payloadEncodingFailed),
      "report_failed")
    XCTAssertEqual(
      MobileHardeningKitPlugin.reportErrorCode(IntegrityReportError.reportCancelled),
      "report_cancelled")
  }

  func testInteractionProtectionIsUnavailableOnThisPlatform() throws {
    let state = try XCTUnwrap(
      call("setInteractionProtection", ["hideOverlays": true, "restrictAccessibility": true])
        as? [String: Any])
    XCTAssertEqual(
      Set(state.keys),
      ["overlaysHidden", "obscuredTouchesFiltered", "accessibilityRestricted", "unavailable"])
    XCTAssertEqual(state["overlaysHidden"] as? Bool, false)
    XCTAssertEqual(state["obscuredTouchesFiltered"] as? Bool, false)
    XCTAssertEqual(state["accessibilityRestricted"] as? Bool, false)
    XCTAssertEqual(
      state["unavailable"] as? [String],
      ["hideOverlays:platform", "restrictAccessibility:platform"])

    let off = try XCTUnwrap(call("setInteractionProtection", nil) as? [String: Any])
    XCTAssertEqual(off["unavailable"] as? [String], [])
  }

  func testReportMethodPropagatesMalformedBaselineAsPlatformError() {
    let received = expectation(description: "invalid baseline")
    plugin.handle(
      FlutterMethodCall(
        methodName: "report",
        arguments: [
          "baseline": ["iosBundledImages": ["../escape"]]
        ])
    ) { value in
      XCTAssertEqual((value as? FlutterError)?.code, "invalid_baseline")
      received.fulfill()
    }
    wait(for: [received], timeout: 2)
  }

  func testReportRejectsUnknownBaselineKeysAndMalformedKnownFieldTypes() {
    let invalidBaselines: [[String: Any]] = [
      ["unexpected": []],
      ["androidInstallerPackages": "not-an-array"],
      ["androidNativeLibraryDigests": ["lib/flutter/libapp.so": 42]],
      ["iosBundledImages": ["valid/image", 7]],
      ["iosTeamIdentifiers": "AAAAAAAAAA"],
      ["iosTeamIdentifiers": ["too-short"]],
    ]
    for baseline in invalidBaselines {
      let received = expectation(description: "invalid baseline rejected")
      plugin.handle(
        FlutterMethodCall(methodName: "report", arguments: ["baseline": baseline])
      ) { value in
        XCTAssertEqual((value as? FlutterError)?.code, "invalid_baseline")
        received.fulfill()
      }
      wait(for: [received], timeout: 2)
    }
  }

  func testReportAcceptsCompleteValidBaselineAndReturnsAssessmentOutcome() throws {
    let received = expectation(description: "valid baseline assessed")
    plugin.handle(
      FlutterMethodCall(
        methodName: "report",
        arguments: [
          "baseline": [
            "androidInstallerPackages": ["com.example.store"],
            "androidNativeLibraryDigests": [
              "lib/flutter/libapp.so":
                "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
            ],
            "iosBundledImages": ["Frameworks/Example.framework/Example"],
            "iosTeamIdentifiers": ["AAAAAAAAAA"],
          ]
        ])
    ) { value in
      let report = value as? [String: Any]
      let checks = report?["checks"] as? [[String: Any]]
      let images = checks?.dropFirst(3).first
      XCTAssertEqual(images?["id"] as? String, "ios.bundled_images.match_expected")
      XCTAssertTrue(
        ["observed", "not_detected", "unavailable", "error"].contains(
          images?["outcome"] as? String ?? ""))
      let identity = checks?.dropFirst(7).first
      XCTAssertEqual(identity?["id"] as? String, "ios.signing_identity.matches_expected")
      XCTAssertNotEqual(identity?["outcome"] as? String, "not_configured")
      received.fulfill()
    }
    wait(for: [received], timeout: 2)
  }

  func testReportConcurrentRequestReturnsBusyPlatformError() {
    let arguments: [String: Any] = [
      "baseline": ["iosBundledImages": ["Frameworks/Example.framework/Example"]]
    ]
    var responses: [Any?] = []
    plugin.handle(FlutterMethodCall(methodName: "report", arguments: arguments)) {
      responses.append($0)
    }
    plugin.handle(FlutterMethodCall(methodName: "report", arguments: arguments)) {
      responses.append($0)
    }
    let delivered = expectation(description: "both report responses")
    DispatchQueue.main.async {
      XCTAssertEqual(responses.count, 2)
      XCTAssertTrue(responses.contains { ($0 as? FlutterError)?.code == "report_busy" })
      delivered.fulfill()
    }
    wait(for: [delivered], timeout: 2)
  }

}
