import Darwin
import XCTest

@testable import MobileHardeningKit

final class JailbreakEvidenceTests: XCTestCase {
  private func mount(_ path: String, _ type: String, readOnly: Bool = true) -> MountEntry {
    MountEntry(mountPoint: path, fileSystemType: type, isReadOnly: readOnly)
  }

  func testPresentAbsentAndDeniedPathsStayApart() {
    let probe = FakeProbe()
    probe.presences = ["/var/jb": .present, "/cores/binpack": .denied]
    let evidence = JailbreakEvidence(probe: probe)
    XCTAssertEqual(evidence.rootlessPaths, ["/var/jb"])
    XCTAssertEqual(evidence.deniedPathCount, 1)
    XCTAssertEqual(evidence.techniques, ["rootlessPaths"])
    XCTAssertEqual(evidence.metadata["deniedPathCount"] as? Int, 1)
    XCTAssertNil(evidence.metadata["mountMarkers"])
  }

  /// Synthetic table: no capture from a physical device was available.
  func testReadOnlyRootAndOrdinaryMountsAreClean() {
    let mounts = [
      mount("/", "apfs"), mount("/dev", "devfs", readOnly: false),
      mount("/private/preboot", "apfs", readOnly: false),
      mount("/private/var", "apfs", readOnly: false),
      mount("/private/preboot/Cryptexes/OS", "apfs"), mount("/Developer", "hfs"),
    ]
    XCTAssertEqual(JailbreakEvidence.markers(in: mounts), [])
    XCTAssertEqual(JailbreakEvidence.markers(in: []), [])
  }

  func testMountMarkersAreFixedNamesInAFixedOrder() {
    let mounts = [
      mount("/cores/fs/real", "apfs"), mount("/cores/binpack/Applications", "hfs"),
      mount("/cores/binpack", "hfs"), mount("/cores", "tmpfs", readOnly: false),
      mount("/private/preboot/00AAFF/usr", "bindfs"), mount("/usr/lib", "bindfs"),
      mount("/", "apfs", readOnly: false),
    ]
    let markers = JailbreakEvidence.markers(in: mounts)
    XCTAssertEqual(
      markers,
      ["rootWritable", "usrLibBind", "prebootBind", "cores", "coresBinpack", "coresRealRoot"])
    XCTAssertLessThanOrEqual(markers.count, 8)
  }

  func testNearMissesAreNotMarkers() {
    let mounts = [
      mount("/usr/lib", "apfs"), mount("/usr/libexec", "bindfs"), mount("/cores", "apfs"),
      mount("/cores/binpacks", "hfs"), mount("/private/preboot/00AAFF/usr", "apfs"),
      mount("/private/preboot/00AAFF/other", "bindfs"),
      mount("/private/preboot/Cryptexes/usr", "bindfs"),
      mount("/private/preboot//usr", "bindfs"), mount("/private/var/00AA/usr", "bindfs"),
    ]
    XCTAssertEqual(JailbreakEvidence.markers(in: mounts), [])
  }

  func testAHostMacRootFileSystemIsNeverInspected() {
    let probe = FakeProbe()
    probe.sharesHostRootFileSystem = true
    probe.presences = ["/var/jb": .present, "/cores/binpack": .denied]
    probe.mounts = [mount("/", "apfs", readOnly: false)]
    let evidence = JailbreakEvidence(probe: probe)
    XCTAssertTrue(evidence.techniques.isEmpty)
    XCTAssertTrue(evidence.metadata.isEmpty)
  }

  func testMonitorReportsAChangedMountMarker() {
    let probe = FakeProbe()
    probe.mounts = [mount("/", "apfs", readOnly: false)]
    let environment = FakeMonitorEnvironment()
    let kit = MobileHardeningKit(
      probe: probe, secureContainer: FakeSecureContainer(),
      monitorEnvironment: environment.environment)
    var changes: [String] = []
    kit.startMonitoring { signal in
      guard signal.type == .jailbreak else { return }
      changes.append(signal.metadata["change"] as? String ?? "?")
    }
    kit.checkIntegrityNow()
    probe.mounts.append(mount("/usr/lib", "bindfs"))
    kit.checkIntegrityNow()
    probe.mounts = []
    kit.checkIntegrityNow()
    kit.stopMonitoring()
    XCTAssertEqual(changes, ["detected", "changed", "cleared"])
  }

  // MARK: system probe

  func testPresenceSeesFilesAndDanglingLinks() throws {
    let directory = FileManager.default.temporaryDirectory
      .appendingPathComponent(UUID().uuidString)
    try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: directory) }
    let file = directory.appendingPathComponent("file").path
    XCTAssertTrue(FileManager.default.createFile(atPath: file, contents: Data()))
    let link = directory.appendingPathComponent("link").path
    XCTAssertEqual(symlink("/nonexistent/target", link), 0)

    let probe = SystemProbe()
    XCTAssertEqual(probe.presence(ofPath: file), .present)
    XCTAssertEqual(probe.presence(ofPath: directory.path), .present)
    XCTAssertEqual(probe.presence(ofPath: link), .present)
    XCTAssertFalse(probe.fileExists(atPath: link))
    XCTAssertEqual(probe.presence(ofPath: directory.path + "/missing"), .absent)
    XCTAssertEqual(probe.presence(ofPath: file + "/child"), .absent)
  }

  func testLookupFailuresOtherThanMissingAreDenied() {
    for code in [EPERM, EACCES, EIO, ELOOP] {
      XCTAssertEqual(SystemProbe.presence(readlinkResult: -1, error: code), .denied)
    }
  }

  func testMountTableListsTheRootFileSystem() throws {
    let root = try XCTUnwrap(SystemProbe().mountTable().first { $0.mountPoint == "/" })
    XCTAssertEqual(root.fileSystemType, "apfs")
    XCTAssertTrue(root.isReadOnly)
  }

  func testTheSystemProbeStaysCleanOnTheSimulator() throws {
    #if targetEnvironment(simulator)
      XCTAssertTrue(SystemProbe().sharesHostRootFileSystem)
      XCTAssertTrue(JailbreakEvidence(probe: SystemProbe()).techniques.isEmpty)
    #else
      throw XCTSkip("Covers the simulator's use of the host root file system.")
    #endif
  }
}
