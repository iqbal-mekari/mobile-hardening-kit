import XCTest

@testable import MobileHardeningKit

private let expected = "AAAAAAAAAA"
private let other = "BBBBBBBBBB"
private let arm64: UInt32 = 0x0100_000c
private let x86: UInt32 = 0x0100_0007

private func big(_ values: UInt32...) -> Data {
  values.reduce(into: Data()) { data, value in
    withUnsafeBytes(of: value.bigEndian) { data.append(contentsOf: $0) }
  }
}

private func little(_ values: UInt32...) -> Data {
  values.reduce(into: Data()) { data, value in
    withUnsafeBytes(of: value.littleEndian) { data.append(contentsOf: $0) }
  }
}

extension Data {
  fileprivate func patched(_ offset: Int, _ bytes: Data) -> Data {
    var copy = self
    copy.replaceSubrange(offset..<(offset + bytes.count), with: bytes)
    return copy
  }
}

/// CodeDirectory whose team string, when present, starts at byte 52.
private func codeDirectory(team: String?, version: UInt32 = 0x20400) -> Data {
  let text = team.map { Data($0.utf8) + Data([0]) } ?? Data()
  var data = big(0xfade_0c02, UInt32(52 + text.count), version)
  data += Data(count: 36)
  data += big(team == nil ? 0 : 52)
  return data + text
}

private func superBlob(_ blobs: [(slot: UInt32, data: Data)]) -> Data {
  var index = Data()
  var body = Data()
  let start = 12 + blobs.count * 8
  for blob in blobs {
    index += big(blob.slot, UInt32(start + body.count))
    body += blob.data
  }
  return big(0xfade_0cc0, UInt32(start + body.count), UInt32(blobs.count)) + index + body
}

/// Thin little-endian Mach-O: header, optional encryption and signature commands, signature.
private func machO(
  signature: Data?, cryptid: UInt32? = nil, is64: Bool = true
) -> Data {
  let headerSize = is64 ? 32 : 28
  var commandsSize = 0
  if cryptid != nil { commandsSize += 24 }
  if signature != nil { commandsSize += 16 }
  var commands = Data()
  var count: UInt32 = 0
  if let cryptid {
    commands += little(0x2c, 24, 0, 0, cryptid, 0)
    count += 1
  }
  if let signature {
    commands += little(0x1d, 16, UInt32(headerSize + commandsSize), UInt32(signature.count))
    count += 1
  }
  var header = little(is64 ? 0xfeed_facf : 0xfeed_face, arm64, 0, 2, count, UInt32(commandsSize), 0)
  if is64 { header += little(0) }
  return header + commands + (signature ?? Data())
}

private func signed(_ team: String?, version: UInt32 = 0x20400, cryptid: UInt32? = nil) -> Data {
  machO(
    signature: superBlob([(0, codeDirectory(team: team, version: version))]), cryptid: cryptid)
}

private func fat(_ slices: [(cpu: UInt32, data: Data)], wide: Bool = false) -> Data {
  let entrySize = wide ? 32 : 20
  var table = Data()
  var body = Data()
  let start = 8 + slices.count * entrySize
  for slice in slices {
    let offset = UInt32(start + body.count)
    let length = UInt32(slice.data.count)
    table +=
      wide
      ? big(slice.cpu, 0, 0, offset, 0, length, 0, 0) : big(slice.cpu, 0, offset, length, 0)
    body += slice.data
  }
  return big(wide ? 0xcafe_babf : 0xcafe_babe, UInt32(slices.count)) + table + body
}

private func profile(teams: [String]?, getTaskAllow: Bool?) -> Data {
  var plist: [String: Any] = [
    "Name": "Dummy profile", "ProvisionedDevices": ["dummy-device"],
  ]
  if let teams { plist["TeamIdentifier"] = teams }
  if let getTaskAllow { plist["Entitlements"] = ["get-task-allow": getTaskAllow] }
  let xml = try! PropertyListSerialization.data(fromPropertyList: plist, format: .xml, options: 0)
  return Data([0x30, 0x82, 0x00, 0xff]) + xml + Data([0xa0, 0x82, 0x01])
}

final class SigningIdentityTests: XCTestCase {
  private func assess(
    _ executable: Data?, profile: Data? = nil, baseline: Set<String> = [expected]
  ) -> IntegrityCheck {
    let probe = FakeProbe()
    probe.files["/tmp/App.app/App"] = executable
    probe.files["/tmp/App.app/embedded.mobileprovision"] = profile
    let check = SigningIdentityAssessment(baseline: baseline, probe: probe).check
    XCTAssertEqual(check.id, "ios.signing_identity.matches_expected")
    let allowed: Set = [
      "codeDirectoryTeamPresent", "profilePresent", "profileGetTaskAllow",
      "mainExecutableEncrypted",
    ]
    XCTAssertTrue(Set(check.evidence.keys).isSubset(of: allowed), "\(check.evidence)")
    XCTAssertTrue(check.evidence.values.allSatisfy { $0 is Bool }, "\(check.evidence)")
    return check
  }

  private func assertCheck(
    _ check: IntegrityCheck, _ outcome: IntegrityCheckOutcome, _ reason: String,
    file: StaticString = #filePath, line: UInt = #line
  ) {
    XCTAssertEqual(check.outcome, outcome, file: file, line: line)
    XCTAssertEqual(check.reason, reason, file: file, line: line)
  }

  private func assertUnreadable(
    _ executable: Data?, file: StaticString = #filePath, line: UInt = #line
  ) {
    assertCheck(assess(executable), .error, "signature_unreadable", file: file, line: line)
  }

  func testMatchingAndMismatchingTeam() {
    let match = assess(signed(expected))
    assertCheck(match, .notDetected, "team_matches_baseline")
    XCTAssertEqual(match.evidence["codeDirectoryTeamPresent"] as? Bool, true)
    XCTAssertEqual(match.evidence["profilePresent"] as? Bool, false)
    XCTAssertNil(match.evidence["profileGetTaskAllow"])
    XCTAssertNil(match.evidence["mainExecutableEncrypted"])
    assertCheck(assess(signed(other)), .observed, "team_outside_baseline")
    assertCheck(
      assess(machO(signature: superBlob([(0, codeDirectory(team: expected))]), is64: false)),
      .notDetected, "team_matches_baseline")
  }

  func testNotConfiguredAndInactiveReadNothing() {
    let probe = FakeProbe()
    assertCheck(
      SigningIdentityAssessment(baseline: [], probe: probe).check, .notConfigured,
      "team_baseline_absent")
    probe.applicationActive = false
    assertCheck(
      SigningIdentityAssessment(baseline: [expected], probe: probe).check, .unavailable,
      "app_not_active")
    XCTAssertTrue(probe.openedPaths.isEmpty)
  }

  func testNoTeamIsNeverReportedAsAMatch() {
    for executable in [
      signed(nil), signed(expected, version: 0x20100), machO(signature: nil),
      machO(
        signature: superBlob([
          (0, codeDirectory(team: expected)), (0x1000, codeDirectory(team: nil)),
        ])),
    ] {
      assertCheck(assess(executable), .unavailable, "team_not_present")
    }
  }

  func testAlternateCodeDirectoriesAndUnrelatedBlobs() {
    let blobs = superBlob([
      (2, Data(count: 8)), (0, codeDirectory(team: expected)),
      (0x1000, codeDirectory(team: other)),
    ])
    assertCheck(assess(machO(signature: blobs)), .observed, "team_outside_baseline")
  }

  func testFatFilesReadEverySliceOfTheHostArchitecture() throws {
    for wide in [false, true] {
      let binary = fat([(x86, signed(other)), (arm64, signed(expected))], wide: wide)
      let signature = try EmbeddedSignature.read(DataByteSource(binary), cpuType: arm64)
      XCTAssertEqual(signature.teams, [expected])
      XCTAssertTrue(signature.complete)
    }
    let host = EmbeddedSignature.hostCPUType
    assertCheck(
      assess(fat([(host, signed(expected))])), .notDetected, "team_matches_baseline")
    assertCheck(
      assess(fat([(host, signed(expected)), (host, signed(other))])), .observed,
      "team_outside_baseline")
    assertCheck(
      assess(fat([(host, signed(expected)), (host, signed(nil))])), .unavailable,
      "team_not_present")
    assertUnreadable(fat([(0x1234, signed(expected))]))
    assertUnreadable(fat([]))
    assertUnreadable(big(0xcafe_babe, UInt32.max))
    assertUnreadable(big(0xcafe_babe, 1, host, 0, UInt32.max, 100, 0))
    assertUnreadable(big(0xcafe_babf, 1, host, 0, .max, .max, .max, .max, 0, 0))
    assertUnreadable(big(0xcafe_babe, 2, host))
  }

  func testEncryptionFlagComesFromTheLoadCommand() {
    for (cryptid, encrypted) in [(UInt32(0), false), (1, true)] {
      let check = assess(signed(expected, cryptid: cryptid))
      XCTAssertEqual(check.evidence["mainExecutableEncrypted"] as? Bool, encrypted)
      assertCheck(check, .notDetected, "team_matches_baseline")
    }
  }

  func testMalformedMachO() {
    let valid = signed(expected)
    assertUnreadable(nil)
    assertUnreadable(Data())
    assertUnreadable(Data(count: 64))
    assertUnreadable(valid.prefix(20))
    assertUnreadable(valid.prefix(40))
    assertUnreadable(valid.patched(16, little(9)))  // more commands than the region holds
    assertUnreadable(valid.patched(20, little(.max)))  // sizeofcmds over the cap
    assertUnreadable(valid.patched(36, little(4)))  // command smaller than its header
    assertUnreadable(valid.patched(36, little(.max)))
    assertUnreadable(valid.patched(36, little(8)))  // signature command too short
    assertUnreadable(valid.patched(40, little(.max)))  // signature offset
    assertUnreadable(valid.patched(44, little(.max)))  // signature size
    assertUnreadable(valid.patched(44, little(4)))
    let encrypted = signed(expected, cryptid: 0)
    assertUnreadable(encrypted.patched(36, little(12)))
    let twice = little(0x1d, 16, 64, 0)
    assertUnreadable(little(0xfeed_facf, arm64, 0, 2, 2, 32, 0, 0) + twice + twice)
  }

  func testHostileSignatureBlobs() {
    // Signature starts at byte 48; the only CodeDirectory starts 20 bytes later.
    let valid = signed(expected)
    let blob = 48
    let directory = blob + 20
    assertUnreadable(valid.patched(blob, big(0)))
    assertUnreadable(valid.patched(blob + 8, big(.max)))
    assertUnreadable(valid.patched(blob + 8, big(20)))  // index past the signature
    assertUnreadable(valid.patched(blob + 8, big(0)))  // no CodeDirectory
    assertUnreadable(valid.patched(blob + 16, big(.max)))
    assertUnreadable(valid.patched(directory, big(0)))
    assertUnreadable(valid.patched(directory + 4, big(.max)))
    assertUnreadable(valid.patched(directory + 4, big(8)))
    assertUnreadable(valid.patched(directory + 4, big(50)))  // no room for teamOffset
    assertUnreadable(valid.patched(directory + 48, big(.max)))
    assertUnreadable(valid.patched(directory + 48, big(4)))  // inside the header
    assertUnreadable(valid.patched(directory + 62, Data([0x41])))  // unterminated
    assertUnreadable(signed("short"))
    assertUnreadable(signed("aaaaaaaaaa"))
    assertUnreadable(signed("AAAAAAAAAAA"))
  }

  func testEveryTruncationAndByteCorruptionIsHandled() {
    let valid = fat([(arm64, signed(expected, cryptid: 1))])
    for length in 0..<valid.count {
      let source = DataByteSource(valid.prefix(length))
      XCTAssertThrowsError(try EmbeddedSignature.read(source, cpuType: arm64), "\(length)")
    }
    for offset in 0..<valid.count {
      for byte: UInt8 in [0, 0x7f, 0xff] {
        let source = DataByteSource(valid.patched(offset, Data([byte])))
        _ = try? EmbeddedSignature.read(source, cpuType: arm64)
        XCTAssertLessThanOrEqual(source.largestRead, ByteSourceLimits.maxRead)
      }
    }
  }

  func testProfileIsSecondaryEvidence() {
    let matching = assess(
      signed(expected), profile: profile(teams: [expected], getTaskAllow: true))
    assertCheck(matching, .notDetected, "team_matches_baseline")
    XCTAssertEqual(matching.evidence["profilePresent"] as? Bool, true)
    XCTAssertEqual(matching.evidence["profileGetTaskAllow"] as? Bool, true)

    let mismatch = assess(signed(expected), profile: profile(teams: [other], getTaskAllow: false))
    assertCheck(mismatch, .observed, "profile_team_outside_baseline")
    XCTAssertEqual(mismatch.evidence["profileGetTaskAllow"] as? Bool, false)

    assertCheck(
      assess(signed(other), profile: profile(teams: [expected], getTaskAllow: nil)), .observed,
      "team_outside_baseline")
    // A profile never stands in for a team that the executable does not carry.
    assertCheck(
      assess(signed(nil), profile: profile(teams: [other], getTaskAllow: nil)), .unavailable,
      "team_not_present")
    assertCheck(
      assess(signed(expected), profile: profile(teams: nil, getTaskAllow: nil)), .unavailable,
      "profile_unreadable")
  }

  func testUnreadableOrOversizedProfileIsUnavailable() {
    for data in [
      Data(), Data("<?xml".utf8), Data("<?xml nonsense </plist>".utf8),
      Data(count: ByteSourceLimits.maxRead + 1),
      // A decoy property list with the expected team hides the real one.
      profile(teams: [expected], getTaskAllow: nil) + profile(teams: [other], getTaskAllow: nil),
      profile(teams: [expected], getTaskAllow: nil) + Data("<plist></plist>".utf8),
    ] {
      let check = assess(signed(expected), profile: data)
      assertCheck(check, .unavailable, "profile_unreadable")
      XCTAssertEqual(check.evidence["profilePresent"] as? Bool, true)
      XCTAssertNil(check.evidence["profileGetTaskAllow"])
    }
    let probe = FakeProbe(existingPaths: ["/tmp/App.app/embedded.mobileprovision"])
    probe.bundleRootPath = nil
    probe.mainExecutablePath = nil
    let check = SigningIdentityAssessment(baseline: [expected], probe: probe).check
    assertCheck(check, .error, "signature_unreadable")
    XCTAssertEqual(check.evidence["profilePresent"] as? Bool, false)
  }

  func testFileByteSourceIsBounded() throws {
    let url = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    try signed(expected).write(to: url)
    defer { try? FileManager.default.removeItem(at: url) }
    let source = try XCTUnwrap(SystemProbe().openFile(atPath: url.path))
    XCTAssertEqual(try EmbeddedSignature.read(source, cpuType: arm64).teams, [expected])
    XCTAssertNil(source.read(at: source.size, count: 1))
    XCTAssertNil(source.read(at: .max, count: 1))
    XCTAssertNil(source.read(at: 0, count: -1))
    XCTAssertNil(source.read(at: 0, count: ByteSourceLimits.maxRead + 1))
    XCTAssertNil(SystemProbe().openFile(atPath: url.path + ".missing"))
  }

  func testTheSimulatorHostIsNeverReportedAsAMatch() {
    let check = SigningIdentityAssessment(baseline: [expected], probe: SystemProbe()).check
    XCTAssertNotEqual(check.outcome, .notDetected)
  }

  func testTeamBaselineValidation() throws {
    try IntegrityBaseline(iosTeamIdentifiers: [expected, "0123456789"]).validate()
    for invalid in ["", "short", "aaaaaaaaaa", "AAAAAAAAAA\n", "AAAAAAAAA-", "ÅAAAAAAAA"] {
      XCTAssertThrowsError(
        try IntegrityBaseline(iosTeamIdentifiers: [invalid]).validate(), invalid)
    }
    let nine = Set((0..<9).map { "AAAAAAAAA\($0)" })
    XCTAssertThrowsError(try IntegrityBaseline(iosTeamIdentifiers: nine).validate())
  }

  func testReportCarriesTheSigningCheck() {
    let probe = FakeProbe()
    probe.files["/tmp/App.app/App"] = signed(expected)
    let kit = MobileHardeningKit(probe: probe, secureContainer: FakeSecureContainer())
    let done = expectation(description: "report")
    kit.report(baseline: IntegrityBaseline(iosTeamIdentifiers: [expected])) { result in
      let check = try? result.get().checks.first {
        $0.id == "ios.signing_identity.matches_expected"
      }
      XCTAssertEqual(check?.outcome, .notDetected)
      done.fulfill()
    }
    wait(for: [done], timeout: 2)
  }
}
