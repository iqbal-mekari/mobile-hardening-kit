import XCTest

@testable import MobileHardeningKit

final class IntegrityReportTests: XCTestCase {
  func testReportReturnsOrderedPlatformChecksAndPreservesSnapshotSignals() {
    let probe = FakeProbe(existingPaths: ["/Applications/Cydia.app"])
    probe.imageNames = ["/tmp/App.app/App", "/tmp/App.app/Frameworks/Extra.framework/Extra"]
    let kit = MobileHardeningKit(probe: probe, secureContainer: FakeSecureContainer())
    let expectedTypes = kit.snapshot().map(\.type)
    let done = expectation(description: "report")
    kit.report(baseline: IntegrityBaseline(iosBundledImages: ["Frameworks/Known.framework/Known"]))
    { result in
      let report = try! result.get()
      XCTAssertEqual(
        report.checks.map(\.id),
        [
          "android.signer.matches_expected", "android.install_source.matches_expected",
          "android.native_libraries.match_expected", "ios.bundled_images.match_expected",
          "android.debuggable", "android.app.virtual_host", "android.app.secondary_profile",
          "ios.signing_identity.matches_expected", "android.accessibility.control_risk",
          "android.signer.apk_consistent",
        ])
      for index in [0, 1, 2, 4, 5, 6, 8, 9] {
        XCTAssertEqual(report.checks[index].outcome, .unsupported)
        XCTAssertEqual(report.checks[index].reason, "platform")
      }
      XCTAssertEqual(report.checks[3].outcome, .observed)
      XCTAssertEqual(report.checks[7].outcome, .notConfigured)
      XCTAssertEqual(report.checks[7].reason, "team_baseline_absent")
      XCTAssertEqual(report.signals.map(\.type), expectedTypes)
      XCTAssertEqual(
        (report.dictionary["signals"] as? [[String: Any]])?.compactMap { $0["type"] as? String },
        expectedTypes.map(\.rawValue))
      done.fulfill()
    }
    wait(for: [done], timeout: 2)
  }

  func testBackgroundReportIsUnavailable() {
    let probe = FakeProbe()
    probe.applicationActive = false
    probe.isApplicationInBackground = true
    let kit = MobileHardeningKit(probe: probe, secureContainer: FakeSecureContainer())
    let done = expectation(description: "background report")
    kit.report { result in
      XCTAssertEqual(try? result.get().checks[3].outcome, .unavailable)
      XCTAssertTrue(probe.waits.isEmpty, "the background is answered at once")
      done.fulfill()
    }
    wait(for: [done], timeout: 2)
  }

  func testInvalidBaselineDoesNotPoisonNextReportAndBusyAndCancelAreDistinct() {
    let kit = MobileHardeningKit(probe: FakeProbe(), secureContainer: FakeSecureContainer())
    let invalid = expectation(description: "invalid baseline")
    kit.report(baseline: IntegrityBaseline(iosBundledImages: ["../escape"])) { result in
      XCTAssertEqual((result.failureValue as? IntegrityReportError), .invalidBaseline)
      invalid.fulfill()
    }
    wait(for: [invalid], timeout: 2)

    let cancelled = expectation(description: "cancelled report")
    let busy = expectation(description: "busy report")
    let count = LockedCount()
    kit.report { result in
      count.increment()
      XCTAssertEqual((result.failureValue as? IntegrityReportError), .reportCancelled)
      cancelled.fulfill()
    }
    kit.report { result in
      XCTAssertEqual((result.failureValue as? IntegrityReportError), .reportBusy)
      busy.fulfill()
    }
    kit.cancelReports()
    wait(for: [cancelled, busy], timeout: 2)
    XCTAssertEqual(count.value, 1)
  }

  func testStoppingBothStreamsDoesNotCancelQueuedReport() {
    let probe = FakeProbe()
    let environment = FakeMonitorEnvironment()
    let kit = MobileHardeningKit(
      probe: probe, secureContainer: FakeSecureContainer(),
      monitorEnvironment: environment.environment)
    kit.startObserving { _ in }
    kit.startMonitoring(.init()) { _ in }
    let completed = expectation(description: "independent report completes")
    kit.report { result in
      if case .success(let report) = result {
        XCTAssertEqual(report.checks[3].outcome, .notConfigured)
      } else {
        XCTFail("Report unexpectedly failed")
      }
      completed.fulfill()
    }
    kit.stopObserving()
    kit.stopMonitoring()
    wait(for: [completed], timeout: 2)
  }

  func testBaselineValidationAcceptsCanonicalCrossPlatformDigestAndInventory() throws {
    let digest = String(repeating: "aB", count: 32)
    let baseline = IntegrityBaseline(
      androidInstallerPackages: ["com.android.vending"],
      androidNativeLibraryDigests: ["lib/arm64-v8a/libapp.so": digest],
      iosBundledImages: ["Frameworks/App.framework/App"])
    try baseline.validate()
    XCTAssertEqual(baseline.androidInstallerPackages, ["com.android.vending"])
    XCTAssertEqual(baseline.androidNativeLibraryDigests["lib/arm64-v8a/libapp.so"], digest)
    XCTAssertEqual(baseline.iosBundledImages, ["Frameworks/App.framework/App"])
  }

  func testBaselineValidationRejectsMalformedPackageDigestAndImageBoundaries() {
    let malformed = [
      IntegrityBaseline(androidInstallerPackages: ["invalid package"]),
      IntegrityBaseline(androidNativeLibraryDigests: [
        "/lib/arm64-v8a/libapp.so": String(repeating: "a", count: 64)
      ]),
      IntegrityBaseline(androidNativeLibraryDigests: ["lib/arm64-v8a/libapp.so": "not-a-digest"]),
      IntegrityBaseline(iosBundledImages: ["Frameworks//bad"]),
      IntegrityBaseline(iosBundledImages: [String(repeating: "a", count: 513)]),
    ]
    for baseline in malformed { XCTAssertThrowsError(try baseline.validate()) }
  }

  func testBaselineCollectionCountBoundsAreEnforced() {
    let tooManyPackages = Set((0..<17).map { "com.example.pkg\($0)" })
    let tooManyImages = Set((0..<257).map { "Frameworks/F\($0).framework/F\($0)" })
    let tooManyDigests = Dictionary(
      uniqueKeysWithValues: (0..<17).map {
        ("lib/abi\($0)/libapp.so", String(repeating: "a", count: 64))
      })
    XCTAssertThrowsError(
      try IntegrityBaseline(androidInstallerPackages: tooManyPackages).validate())
    XCTAssertThrowsError(
      try IntegrityBaseline(androidNativeLibraryDigests: tooManyDigests).validate())
    XCTAssertThrowsError(try IntegrityBaseline(iosBundledImages: tooManyImages).validate())
  }

  func testCheckAndReportSerializeEveryWireField() throws {
    let check = IntegrityCheck(
      id: "ios.bundled_images.match_expected", outcome: .observed,
      reason: "unexpected_bundled_image", evidence: ["unexpectedCount": 1])
    XCTAssertEqual(check.id, "ios.bundled_images.match_expected")
    XCTAssertEqual(check.reason, "unexpected_bundled_image")
    XCTAssertEqual(check.evidence["unexpectedCount"] as? Int, 1)
    XCTAssertEqual(check.dictionary["outcome"] as? String, "observed")
    XCTAssertEqual(IntegrityCheckOutcome.notDetected.rawValue, "not_detected")
    XCTAssertEqual(IntegrityCheckOutcome.notConfigured.rawValue, "not_configured")
    XCTAssertEqual(IntegrityCheckOutcome.unsupported.rawValue, "unsupported")
    XCTAssertEqual(IntegrityCheckOutcome.unavailable.rawValue, "unavailable")
    XCTAssertEqual(IntegrityCheckOutcome.error.rawValue, "error")

    let report = try IntegrityReport(
      observedAt: Date(timeIntervalSince1970: 1_799_222_400), signals: [], checks: [check])
    let map = report.dictionary
    XCTAssertEqual(map["schema"] as? String, "mhk/integrity-report@1")
    XCTAssertTrue(try XCTUnwrap(map["signals"] as? [[String: Any]]).isEmpty)
    let checks = try XCTUnwrap(map["checks"] as? [[String: Any]])
    XCTAssertEqual(checks.count, 1)
    XCTAssertEqual(checks[0]["evidence"] as? [String: Int], ["unexpectedCount": 1])
    XCTAssertTrue(try XCTUnwrap(map["observedAt"] as? String).hasSuffix("Z"))
  }
}

private final class LockedCount {
  private let lock = NSLock()
  private var count = 0
  var value: Int {
    lock.lock()
    defer { lock.unlock() }
    return count
  }
  func increment() {
    lock.lock()
    count += 1
    lock.unlock()
  }
}

extension Result {
  fileprivate var failureValue: Failure? {
    if case .failure(let error) = self { return error }
    return nil
  }
}
