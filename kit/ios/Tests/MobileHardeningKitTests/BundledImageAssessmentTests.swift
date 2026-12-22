import XCTest

@testable import MobileHardeningKit

final class BundledImageAssessmentTests: XCTestCase {
  func testOnlyUnexpectedImagesInsideCanonicalBundleAreReported() {
    let assessment = BundledImageAssessment(
      baseline: ["Frameworks/Expected.framework/Expected"],
      imagePaths: [
        "/tmp/App.app/App", "/tmp/App.app/Frameworks/Expected.framework/Expected",
        "/tmp/App.app/Frameworks/Extra.framework/Extra", "/tmp/App.app2/Frameworks/System.dylib",
        "/System/Library/Frameworks/UIKit.framework/UIKit",
      ], bundleRoot: "/tmp/App.app", mainExecutable: "/tmp/App.app/App")
    XCTAssertEqual(assessment.check.outcome, .observed)
    XCTAssertEqual(assessment.check.reason, "unexpected_bundled_image")
    XCTAssertEqual(
      assessment.check.evidence["unexpectedImages"] as? [String],
      ["Frameworks/Extra.framework/Extra"])
  }

  func testEmptyBaselineAndTraversalAreNotCleanInventory() {
    let empty = BundledImageAssessment(
      baseline: [], imagePaths: [], bundleRoot: "/tmp/App.app", mainExecutable: "/tmp/App.app/App")
    XCTAssertEqual(empty.check.outcome, .notConfigured)
    XCTAssertFalse(BundledImageAssessment.isValidRelativePath("Frameworks/../Outside.dylib"))
    XCTAssertFalse(BundledImageAssessment.isValidRelativePath("/tmp/App.app/Framework.dylib"))
  }

  func testIncompleteEligibleInventoryCannotBecomeNotDetected() {
    let longPath = "/tmp/App.app/Frameworks/" + String(repeating: "A", count: 520)
    let longPathReport = BundledImageAssessment(
      baseline: ["Frameworks/Expected.framework/Expected"], imagePaths: [longPath],
      bundleRoot: "/tmp/App.app", mainExecutable: "/tmp/App.app/App")
    XCTAssertEqual(longPathReport.check.outcome, .unavailable)
    XCTAssertEqual(longPathReport.check.reason, "image_path_unreadable")

    let overflowReport = BundledImageAssessment(
      baseline: ["Frameworks/Expected.framework/Expected"], imagePaths: [],
      bundleRoot: "/tmp/App.app", mainExecutable: "/tmp/App.app/App",
      incompleteReason: "image_inventory_limit")
    XCTAssertEqual(overflowReport.check.outcome, .unavailable)
    XCTAssertEqual(overflowReport.check.reason, "image_inventory_limit")
  }

  func testExpectedImageIsDetectedAndUnavailableBundleIdentityIsExplicit() {
    let expected = BundledImageAssessment(
      baseline: ["Frameworks/Expected.framework/Expected"],
      imagePaths: ["/tmp/App.app/App", "/tmp/App.app/Frameworks/Expected.framework/Expected"],
      bundleRoot: "/tmp/App.app", mainExecutable: "/tmp/App.app/App")
    XCTAssertEqual(expected.check.outcome, .notDetected)
    XCTAssertEqual(expected.check.evidence["checkedCount"] as? Int, 1)

    let unavailable = BundledImageAssessment(
      baseline: ["Frameworks/Expected.framework/Expected"], imagePaths: [],
      bundleRoot: nil, mainExecutable: nil)
    XCTAssertEqual(unavailable.check.outcome, .unavailable)
    XCTAssertEqual(unavailable.check.reason, "bundle_identity_unavailable")
  }

  func testSymlinkEscapingBundleIsNotCountedAsLoadedBundleImage() throws {
    let root = FileManager.default.temporaryDirectory.appendingPathComponent(
      UUID().uuidString + ".app")
    let frameworks = root.appendingPathComponent("Frameworks")
    try FileManager.default.createDirectory(at: frameworks, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: root) }
    let outside = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    try Data().write(to: outside)
    defer { try? FileManager.default.removeItem(at: outside) }
    let link = frameworks.appendingPathComponent("Unexpected.dylib")
    try FileManager.default.createSymbolicLink(at: link, withDestinationURL: outside)

    let assessment = BundledImageAssessment(
      baseline: ["Frameworks/Expected.framework/Expected"], imagePaths: [link.path],
      bundleRoot: root.path, mainExecutable: root.appendingPathComponent("App").path)
    XCTAssertEqual(assessment.check.outcome, .notDetected)
    XCTAssertEqual(assessment.check.evidence["checkedCount"] as? Int, 0)
  }
  func testDirectoryAndFilenameFragmentsDoNotSatisfyExactInventoryEntries() {
    let assessment = BundledImageAssessment(
      baseline: ["Frameworks/Expected.framework/Expected"],
      imagePaths: [
        "/tmp/App.app/Frameworks/Expected.framework",
        "/tmp/App.app/Frameworks/Expected.framework/ExpectedHelper",
      ], bundleRoot: "/tmp/App.app", mainExecutable: "/tmp/App.app/App")
    XCTAssertEqual(assessment.check.outcome, .observed)
    XCTAssertEqual(
      assessment.check.evidence["unexpectedImages"] as? [String],
      [
        "Frameworks/Expected.framework", "Frameworks/Expected.framework/ExpectedHelper",
      ])
  }

  func testContainerUUIDChangePreservesRelativeImageInventory() {
    let first = BundledImageAssessment(
      baseline: ["Frameworks/Expected.framework/Expected"],
      imagePaths: ["/tmp/container-one/App.app/Frameworks/Expected.framework/Expected"],
      bundleRoot: "/tmp/container-one/App.app",
      mainExecutable: "/tmp/container-one/App.app/App")
    let second = BundledImageAssessment(
      baseline: ["Frameworks/Expected.framework/Expected"],
      imagePaths: ["/tmp/container-two/App.app/Frameworks/Expected.framework/Expected"],
      bundleRoot: "/tmp/container-two/App.app",
      mainExecutable: "/tmp/container-two/App.app/App")

    XCTAssertEqual(first.check.outcome, .notDetected)
    XCTAssertEqual(second.check.outcome, .notDetected)
    XCTAssertEqual(first.check.evidence["checkedCount"] as? Int, 1)
    XCTAssertEqual(second.check.evidence["checkedCount"] as? Int, 1)
  }

  func testSystemAndSharedCacheImagesOutsideBundleAreIgnored() {
    let assessment = BundledImageAssessment(
      baseline: ["Frameworks/Expected.framework/Expected"],
      imagePaths: [
        "/System/Library/Frameworks/Foundation.framework/Foundation",
        "/System/Library/Caches/com.apple.dyld/dyld_shared_cache_arm64e",
      ], bundleRoot: "/tmp/App.app", mainExecutable: "/tmp/App.app/App")

    XCTAssertEqual(assessment.check.outcome, .notDetected)
    XCTAssertEqual(assessment.check.evidence["checkedCount"] as? Int, 0)
    XCTAssertEqual(assessment.check.evidence["unexpectedCount"] as? Int, 0)
  }

  func testBundlePathLookalikeOutsideMainBundleIsIgnored() {
    let assessment = BundledImageAssessment(
      baseline: ["Frameworks/Expected.framework/Expected"],
      imagePaths: ["/tmp/App.app.other/Frameworks/Unexpected.framework/Unexpected"],
      bundleRoot: "/tmp/App.app", mainExecutable: "/tmp/App.app/App")

    XCTAssertEqual(assessment.check.outcome, .notDetected)
    XCTAssertEqual(assessment.check.evidence["checkedCount"] as? Int, 0)
    XCTAssertEqual(assessment.check.evidence["unexpectedCount"] as? Int, 0)
  }

  func testInvalidAndUnreadableImagePathsMakeInventoryUnavailable() {
    let invalid = BundledImageAssessment(
      baseline: ["Frameworks/Expected.framework/Expected"],
      imagePaths: ["/tmp/App.app/Frameworks/\0Invalid"],
      bundleRoot: "/tmp/App.app", mainExecutable: "/tmp/App.app/App")
    XCTAssertEqual(invalid.check.outcome, .unavailable)
    XCTAssertEqual(invalid.check.reason, "image_path_unreadable")
    XCTAssertEqual(invalid.check.evidence["checkedCount"] as? Int, 0)

    let unreadable = BundledImageAssessment(
      baseline: ["Frameworks/Expected.framework/Expected"],
      imagePaths: ["/tmp/App.app/Frameworks/" + String(repeating: "A", count: 520)],
      bundleRoot: "/tmp/App.app", mainExecutable: "/tmp/App.app/App")
    XCTAssertEqual(unreadable.check.outcome, .unavailable)
    XCTAssertEqual(unreadable.check.reason, "image_path_unreadable")
    XCTAssertEqual(unreadable.check.evidence["checkedCount"] as? Int, 0)
  }

  func testUnexpectedLabelsAreSortedAndCappedAtEight() {
    let paths = (0..<10).map { "/tmp/App.app/Frameworks/F\($0).framework/F\($0)" }
    let assessment = BundledImageAssessment(
      baseline: ["Frameworks/Expected.framework/Expected"], imagePaths: paths,
      bundleRoot: "/tmp/App.app", mainExecutable: "/tmp/App.app/App")
    XCTAssertEqual(assessment.check.evidence["unexpectedCount"] as? Int, 10)
    XCTAssertEqual(
      assessment.check.evidence["unexpectedImages"] as? [String],
      paths.map {
        String($0.dropFirst("/tmp/App.app/".count))
      }.sorted().prefix(8).map { $0 })
  }
}
