import Foundation

/// Random access to a file, so parsers read only the ranges they need.
protocol ByteSource {
  var size: UInt64 { get }
  /// Exactly `count` bytes at `offset`, or nil when the range is out of bounds, larger than
  /// `ByteSourceLimits.maxRead`, or cannot be read.
  func read(at offset: UInt64, count: Int) -> Data?
}

enum ByteSourceLimits {
  static let maxRead = 1 << 20

  static func contains(offset: UInt64, count: Int, size: UInt64) -> Bool {
    count >= 0 && count <= maxRead && offset <= size && UInt64(count) <= size - offset
  }
}

final class FileByteSource: ByteSource {
  private let handle: FileHandle
  let size: UInt64

  init?(path: String) {
    guard let handle = FileHandle(forReadingAtPath: path), let size = try? handle.seekToEnd()
    else { return nil }
    self.handle = handle
    self.size = size
  }

  deinit {
    try? handle.close()
  }

  func read(at offset: UInt64, count: Int) -> Data? {
    guard ByteSourceLimits.contains(offset: offset, count: count, size: size),
      (try? handle.seek(toOffset: offset)) != nil,
      let data = try? handle.read(upToCount: count), data.count == count
    else { return nil }
    return data
  }
}

/// Team identifiers found in the embedded code signature of a Mach-O executable.
///
/// The signature is **parsed, not cryptographically verified**: hashes and certificates are not
/// checked, and injected code can alter what is read or the result itself. The file is treated as
/// untrusted input; every offset and length is bounds-checked and every loop is capped.
struct EmbeddedSignature: Equatable {
  var teams: Set<String> = []
  /// False when any inspected slice or CodeDirectory carries no team identifier.
  var complete = true
  /// Nil when no slice has `LC_ENCRYPTION_INFO_64`.
  var encrypted: Bool?

  struct Malformed: Error {}

  #if arch(x86_64)
    static let hostCPUType: UInt32 = 0x0100_0007
  #else
    static let hostCPUType: UInt32 = 0x0100_000c
  #endif

  private static let maxSlices: UInt32 = 16
  private static let maxLoadCommandsSize: UInt32 = 1 << 20
  private static let maxBlobs: UInt32 = 64

  /// Reads a thin file, or every slice of a fat file that matches `cpuType`.
  static func read(_ source: ByteSource, cpuType: UInt32 = hostCPUType) throws -> EmbeddedSignature
  {
    let header = try bytes(source, 0, 8)
    var result = EmbeddedSignature()
    let magic = header.bigEndian(at: 0)
    guard magic == 0xcafe_babe || magic == 0xcafe_babf else {
      try result.readSlice(source, start: 0, length: source.size)
      return result
    }
    let wide = magic == 0xcafe_babf
    let count = header.bigEndian(at: 4)
    guard count > 0, count <= maxSlices else { throw Malformed() }
    let entrySize = wide ? 32 : 20
    let table = try bytes(source, 8, Int(count) * entrySize)
    var matched = false
    for index in 0..<Int(count) {
      let entry = index * entrySize
      guard table.bigEndian(at: entry) == cpuType else { continue }
      let start = wide ? table.bigEndian64(at: entry + 8) : UInt64(table.bigEndian(at: entry + 8))
      let length =
        wide ? table.bigEndian64(at: entry + 16) : UInt64(table.bigEndian(at: entry + 12))
      guard start <= source.size, length <= source.size - start else { throw Malformed() }
      try result.readSlice(source, start: start, length: length)
      matched = true
    }
    guard matched else { throw Malformed() }
    return result
  }

  private mutating func readSlice(_ source: ByteSource, start: UInt64, length: UInt64) throws {
    let header = try Self.bytes(source, start, 28, within: (start, length))
    let headerSize: UInt64
    switch header.littleEndian(at: 0) {
    case 0xfeed_facf: headerSize = 32
    case 0xfeed_face: headerSize = 28
    default: throw Malformed()
    }
    let commandCount = header.littleEndian(at: 16)
    let commandsSize = header.littleEndian(at: 20)
    guard commandsSize <= Self.maxLoadCommandsSize else { throw Malformed() }
    let commands = try Self.bytes(
      source, start + headerSize, Int(commandsSize), within: (start, length))
    var offset = 0
    var signature: (offset: UInt32, size: UInt32)?
    for _ in 0..<commandCount {
      guard offset + 8 <= commands.count else { throw Malformed() }
      let command = commands.littleEndian(at: offset)
      let size = Int(commands.littleEndian(at: offset + 4))
      guard size >= 8, size <= commands.count - offset else { throw Malformed() }
      if command == 0x1d {
        guard size >= 16, signature == nil else { throw Malformed() }
        signature = (
          commands.littleEndian(at: offset + 8), commands.littleEndian(at: offset + 12)
        )
      } else if command == 0x2c {
        guard size >= 20 else { throw Malformed() }
        encrypted = (encrypted ?? false) || commands.littleEndian(at: offset + 16) != 0
      }
      offset += size
    }
    guard let signature else {
      complete = false
      return
    }
    guard UInt64(signature.offset) <= length,
      UInt64(signature.size) <= length - UInt64(signature.offset)
    else { throw Malformed() }
    try readSuperBlob(
      source, start: start + UInt64(signature.offset), length: UInt64(signature.size))
  }

  private mutating func readSuperBlob(_ source: ByteSource, start: UInt64, length: UInt64) throws {
    let bounds = (start, length)
    let header = try Self.bytes(source, start, 12, within: bounds)
    let count = header.bigEndian(at: 8)
    guard header.bigEndian(at: 0) == 0xfade_0cc0, count <= Self.maxBlobs else { throw Malformed() }
    let index = try Self.bytes(source, start + 12, Int(count) * 8, within: bounds)
    var directories = 0
    for entry in 0..<Int(count) {
      // The primary CodeDirectory slot and the five alternate slots.
      let slot = index.bigEndian(at: entry * 8)
      guard slot == 0 || (0x1000..<0x1005).contains(slot) else { continue }
      let offset = UInt64(index.bigEndian(at: entry * 8 + 4))
      guard offset <= length else { throw Malformed() }
      try readCodeDirectory(source, start: start + offset, available: length - offset)
      directories += 1
    }
    guard directories > 0 else { throw Malformed() }
  }

  private mutating func readCodeDirectory(
    _ source: ByteSource, start: UInt64, available: UInt64
  ) throws {
    let bounds = (start, available)
    let header = try Self.bytes(source, start, 44, within: bounds)
    let length = UInt64(header.bigEndian(at: 4))
    guard header.bigEndian(at: 0) == 0xfade_0c02, length >= 44, length <= available else {
      throw Malformed()
    }
    // `teamOffset` exists from CodeDirectory version 0x20200.
    guard header.bigEndian(at: 8) >= 0x20200 else {
      complete = false
      return
    }
    let teamOffset = UInt64(
      try Self.bytes(source, start + 48, 4, within: (start, length)).bigEndian(at: 0))
    guard teamOffset != 0 else {
      complete = false
      return
    }
    guard teamOffset >= 52, teamOffset < length else { throw Malformed() }
    let text = try Self.bytes(source, start + teamOffset, Int(min(11, length - teamOffset)))
    guard let end = text.firstIndex(of: 0),
      let team = String(data: text[text.startIndex..<end], encoding: .utf8),
      SigningIdentityAssessment.isValidTeamIdentifier(team)
    else { throw Malformed() }
    teams.insert(team)
  }

  /// Reads a range that must lie inside `within` (start and length), when given.
  private static func bytes(
    _ source: ByteSource, _ offset: UInt64, _ count: Int,
    within: (start: UInt64, length: UInt64)? = nil
  ) throws -> Data {
    if let within {
      // Callers only pass offsets at or after `within.start`.
      let relative = offset - within.start
      guard relative <= within.length, UInt64(count) <= within.length - relative else {
        throw Malformed()
      }
    }
    guard let data = source.read(at: offset, count: count) else { throw Malformed() }
    return data
  }
}

/// The two non-personal keys read from `embedded.mobileprovision`. Nothing else in the profile
/// (names, certificates, device identifiers) is kept or reported. The CMS signature around the
/// property list is not verified. A file with more than one property list is ambiguous and rejected.
struct ProvisioningProfile: Equatable {
  var teams: Set<String> = []
  var getTaskAllow: Bool?

  init?(_ source: ByteSource) {
    guard source.size <= UInt64(ByteSourceLimits.maxRead),
      let data = source.read(at: 0, count: Int(source.size)),
      let start = data.range(of: Data("<?xml".utf8)),
      let end = data.range(of: Data("</plist>".utf8), in: start.upperBound..<data.endIndex),
      data.range(of: Data("<?xml".utf8), in: start.upperBound..<data.endIndex) == nil,
      data.range(of: Data("</plist>".utf8), in: end.upperBound..<data.endIndex) == nil,
      let plist = try? PropertyListSerialization.propertyList(
        from: data.subdata(in: start.lowerBound..<end.upperBound), format: nil) as? [String: Any]
    else { return nil }
    teams = Set(plist["TeamIdentifier"] as? [String] ?? [])
    getTaskAllow = (plist["Entitlements"] as? [String: Any])?["get-task-allow"] as? Bool
  }
}

/// Detects a re-signed app by comparing the team identifier of the main executable's code
/// signature, and of the provisioning profile when one is bundled, with a host baseline.
///
/// This is a report-only heuristic. It parses but does **not** cryptographically verify the
/// signature, and code injected into the process can alter the inputs or the result.
struct SigningIdentityAssessment {
  static let id = "ios.signing_identity.matches_expected"

  let check: IntegrityCheck

  static func isValidTeamIdentifier(_ value: String) -> Bool {
    value.utf8.count == 10
      && value.utf8.allSatisfy { (0x30...0x39).contains($0) || (0x41...0x5a).contains($0) }
  }

  init(baseline: Set<String>, probe: HardeningProbe) {
    func result(
      _ outcome: IntegrityCheckOutcome, _ reason: String, _ evidence: [String: Any] = [:]
    ) -> IntegrityCheck {
      IntegrityCheck(id: Self.id, outcome: outcome, reason: reason, evidence: evidence)
    }
    guard !baseline.isEmpty else {
      check = result(.notConfigured, "team_baseline_absent")
      return
    }
    guard probe.isApplicationActive else {
      check = result(.unavailable, "app_not_active")
      return
    }

    var signature: EmbeddedSignature?
    if let path = probe.mainExecutablePath, let source = probe.openFile(atPath: path) {
      signature = try? EmbeddedSignature.read(source)
    }
    var evidence: [String: Any] = [
      "codeDirectoryTeamPresent": !(signature?.teams.isEmpty ?? true)
    ]
    if let encrypted = signature?.encrypted { evidence["mainExecutableEncrypted"] = encrypted }

    var profile: ProvisioningProfile?
    var profilePresent = false
    if let root = probe.bundleRootPath {
      let path = root + "/embedded.mobileprovision"
      profilePresent = probe.fileExists(atPath: path)
      if profilePresent { profile = probe.openFile(atPath: path).flatMap(ProvisioningProfile.init) }
    }
    evidence["profilePresent"] = profilePresent
    if let allow = profile?.getTaskAllow { evidence["profileGetTaskAllow"] = allow }

    guard let signature else {
      check = result(.error, "signature_unreadable", evidence)
      return
    }
    if !signature.teams.isSubset(of: baseline) {
      check = result(.observed, "team_outside_baseline", evidence)
    } else if !signature.complete || signature.teams.isEmpty {
      check = result(.unavailable, "team_not_present", evidence)
    } else if !(profile?.teams.isSubset(of: baseline) ?? true) {
      check = result(.observed, "profile_team_outside_baseline", evidence)
    } else if profilePresent, profile?.teams.isEmpty ?? true {
      // A re-signer controls this file, so a damaged profile must not read as a match.
      check = result(.unavailable, "profile_unreadable", evidence)
    } else {
      check = result(.notDetected, "team_matches_baseline", evidence)
    }
  }
}

extension Data {
  /// Unsigned 32-bit value at `offset` from the start; callers check the length first.
  fileprivate func bigEndian(at offset: Int) -> UInt32 {
    dropFirst(offset).prefix(4).reduce(0) { $0 << 8 | UInt32($1) }
  }

  fileprivate func bigEndian64(at offset: Int) -> UInt64 {
    UInt64(bigEndian(at: offset)) << 32 | UInt64(bigEndian(at: offset + 4))
  }

  fileprivate func littleEndian(at offset: Int) -> UInt32 {
    bigEndian(at: offset).byteSwapped
  }
}
