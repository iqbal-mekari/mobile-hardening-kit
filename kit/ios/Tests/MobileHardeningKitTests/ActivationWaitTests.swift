import UIKit
import XCTest

@testable import MobileHardeningKit

final class ActivationWaitTests: XCTestCase {
  private let baseline = IntegrityBaseline(
    iosBundledImages: ["Frameworks/A.framework/A"], iosTeamIdentifiers: ["AAAAAAAAAA"])
  private var probe: FakeProbe!
  private var kit: MobileHardeningKit!
  private var results: [Result<IntegrityReport, Error>] = []

  override func setUp() {
    super.setUp()
    probe = FakeProbe()
    probe.applicationActive = false
    kit = MobileHardeningKit(probe: probe, secureContainer: FakeSecureContainer())
    results = []
  }

  override func tearDown() {
    kit = nil
    probe = nil
    super.tearDown()
  }

  private func startReport(_ baseline: IntegrityBaseline? = nil, challenge: String? = nil) {
    kit.report(baseline: baseline ?? self.baseline, challenge: challenge) { [weak self] in
      XCTAssertTrue(Thread.isMainThread)
      self?.results.append($0)
    }
    pumpMainQueue()
  }

  private func error(_ index: Int) -> IntegrityReportError? {
    guard case .failure(let error) = results[index] else { return nil }
    return error as? IntegrityReportError
  }

  private func reasons(_ index: Int) throws -> [String] {
    let checks = try results[index].get().checks
    return [checks[3].reason, checks[7].reason]
  }

  // MARK: report

  func testReportWaitsForActivationAndObservesAfterwards() throws {
    startReport()
    XCTAssertTrue(results.isEmpty)
    XCTAssertEqual(probe.waits.map(\.limit), [2])

    // Changes made during the wait are visible, so nothing was read before it.
    probe.debuggerAttached = true
    probe.applicationActive = true
    let activated = Date()
    probe.waits[0].end()
    XCTAssertEqual(results.count, 1)
    XCTAssertFalse(try reasons(0).contains("app_not_active"))
    let report = try results[0].get()
    XCTAssertTrue(report.signals.contains { $0.type == .debuggerAttach })
    XCTAssertGreaterThanOrEqual(report.observedAt, activated)

    probe.waits[0].end()
    XCTAssertEqual(results.count, 1, "completion runs once")
  }

  func testReportAnswersNotActiveAfterTheLimitAndTheNextOneWorks() throws {
    startReport()
    probe.waits[0].end()
    XCTAssertEqual(try reasons(0), ["app_not_active", "app_not_active"])

    probe.applicationActive = true
    startReport()
    XCTAssertEqual(probe.waits.count, 1, "an active app does not wait")
    XCTAssertFalse(try reasons(1).contains("app_not_active"))
  }

  func testInvalidInputFailsWithoutWaiting() {
    startReport(IntegrityBaseline(iosBundledImages: ["../escape"]))
    startReport(challenge: "short")
    XCTAssertEqual(results.count, 2)
    XCTAssertEqual(error(0), .invalidBaseline)
    XCTAssertEqual(error(1), .invalidChallenge)
    XCTAssertTrue(probe.waits.isEmpty)
  }

  func testAWaitingReportIsBusyAndCancelEndsItAtOnce() throws {
    startReport()
    startReport()
    XCTAssertEqual(error(0), .reportBusy)

    kit.cancelReports()
    startReport()
    XCTAssertEqual(results.count, 2)
    XCTAssertEqual(error(1), .reportCancelled)
    XCTAssertEqual(probe.waits.map(\.cancelled), [true, false], "the next report keeps its wait")

    probe.waits[0].end()
    XCTAssertEqual(results.count, 2, "a late end of the cancelled wait does nothing")
    probe.applicationActive = true
    probe.waits[1].end()
    XCTAssertEqual(results.count, 3)
    XCTAssertFalse(try reasons(2).contains("app_not_active"))
  }

  func testCancelWhileTheWaitStartsStillEndsIt() {
    probe.onWait = { [unowned self] in kit.cancelReports() }
    startReport()
    pumpMainQueue()
    XCTAssertEqual(probe.waits.map(\.cancelled), [true])
    XCTAssertEqual(results.count, 1)
    XCTAssertEqual(error(0), .reportCancelled)
  }

  func testReleasingTheKitCancelsAWaitingReport() {
    startReport()
    weak var released = kit
    kit = nil
    XCTAssertNil(released, "the wait does not retain the kit")
    pumpMainQueue()
    XCTAssertEqual(results.count, 1)
    XCTAssertEqual(error(0), .reportCancelled)
    XCTAssertTrue(probe.waits[0].cancelled)
  }

  // MARK: system wait

  /// Counts live observers.
  private final class CountingCenter: NotificationCenter, @unchecked Sendable {
    private(set) var active = 0
    override func addObserver(
      forName name: NSNotification.Name?, object: Any?, queue: OperationQueue?,
      using block: @escaping @Sendable (Notification) -> Void
    ) -> NSObjectProtocol {
      active += 1
      return super.addObserver(forName: name, object: object, queue: queue, using: block)
    }
    override func removeObserver(_ observer: Any) {
      active -= 1
      super.removeObserver(observer)
    }
  }

  private func spinMainRunLoop(_ seconds: TimeInterval) {
    RunLoop.main.run(until: Date().addingTimeInterval(seconds))
  }

  func testSystemWaitEndsOnceOnActivationOrBackground() {
    for name in [
      UIApplication.didBecomeActiveNotification, UIApplication.didEnterBackgroundNotification,
    ] {
      let center = CountingCenter()
      var ends = 0
      let wait = SystemActivationWait(limit: 0.1, center: center) { ends += 1 }
      XCTAssertEqual(ends, 0)
      XCTAssertEqual(center.active, 2)
      center.post(name: name, object: nil)
      XCTAssertEqual(ends, 1)
      XCTAssertEqual(center.active, 0)
      center.post(name: name, object: nil)
      spinMainRunLoop(0.3)
      XCTAssertEqual(ends, 1, "neither the timer nor a second notification ends it again")
      wait.cancel()
    }
  }

  /// Blocking the main thread past the limit leaves an overdue timer, like a suspended app has.
  func testAnOverdueTimerAndActivationEndTheWaitOnce() {
    let center = CountingCenter()
    var ends = 0
    let wait = SystemActivationWait(limit: 0.05, center: center) { ends += 1 }
    Thread.sleep(forTimeInterval: 0.2)
    XCTAssertEqual(ends, 0)
    spinMainRunLoop(0.1)
    center.post(name: UIApplication.didBecomeActiveNotification, object: nil)
    XCTAssertEqual(ends, 1)
    XCTAssertEqual(center.active, 0)
    wait.cancel()
  }

  func testSystemWaitEndsAtTheLimit() {
    let center = CountingCenter()
    var ends = 0
    let wait = SystemActivationWait(limit: 0.05, center: center) { ends += 1 }
    spinMainRunLoop(0.3)
    XCTAssertEqual(ends, 1)
    XCTAssertEqual(center.active, 0)
    wait.cancel()
  }

  func testCancelledOrReleasedSystemWaitNeverEnds() {
    let center = CountingCenter()
    var ends = 0
    let cancelled = SystemActivationWait(limit: 0.05, center: center) { ends += 1 }
    cancelled.cancel()
    var released: SystemActivationWait? = SystemActivationWait(limit: 0.05, center: center) {
      ends += 1
    }
    XCTAssertNotNil(released)
    released = nil
    XCTAssertEqual(center.active, 0)
    center.post(name: UIApplication.didBecomeActiveNotification, object: nil)
    spinMainRunLoop(0.2)
    XCTAssertEqual(ends, 0)
  }

  func testLaunchIsNotTheBackground() {
    XCTAssertTrue(SystemProbe.isInBackground(state: .background, hasScene: true))
    XCTAssertFalse(SystemProbe.isInBackground(state: .background, hasScene: false))
    XCTAssertFalse(SystemProbe.isInBackground(state: .inactive, hasScene: true))
    XCTAssertFalse(SystemProbe.isInBackground(state: .active, hasScene: true))
  }

  func testSystemProbeCreatesASystemWait() {
    let wait = SystemProbe().waitForActivation(limit: 60) { XCTFail("not reached") }
    XCTAssertTrue(wait is SystemActivationWait)
    wait.cancel()
  }
}
