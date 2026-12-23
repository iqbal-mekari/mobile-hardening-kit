import Darwin
import Foundation

/// Result of a path lookup. `denied` covers every failure other than "no such file", such as a
/// sandbox refusal, and is never evidence by itself.
enum PathPresence {
  case present, absent, denied
}

/// One mounted file system.
struct MountEntry: Equatable {
  let mountPoint: String
  let fileSystemType: String
  let isReadOnly: Bool
}

/// Rootless-jailbreak paths and mounts. Every marker comes from the source code of the tool that
/// creates it. Tools that hide or randomize these locations are not found.
struct JailbreakEvidence {
  /// - `/var/jb`: Procursus rootless prefix, a symbolic link created by Dopamine and palera1n.
  /// - `.procursus_strapped`, `etc/apt`: Procursus bootstrap.
  /// - `.installed_dopamine`, `basebin/systemhook.dylib`: Dopamine.
  /// - `usr/lib/TweakLoader.dylib`: tweak loader that Dopamine opens in app processes.
  /// - `/cores/...`: palera1n payload and tools.
  static let paths = [
    "/var/jb", "/var/jb/.procursus_strapped", "/var/jb/etc/apt", "/var/jb/.installed_dopamine",
    "/var/jb/basebin/systemhook.dylib", "/var/jb/usr/lib/TweakLoader.dylib", "/cores/binpack",
    "/cores/payload.dylib",
  ]

  let rootlessPaths: [String]
  let deniedPathCount: Int
  let mountMarkers: [String]

  init(probe: HardeningProbe) {
    guard !probe.sharesHostRootFileSystem else {
      rootlessPaths = []
      deniedPathCount = 0
      mountMarkers = []
      return
    }
    let results = Self.paths.map { ($0, probe.presence(ofPath: $0)) }
    rootlessPaths = results.filter { $0.1 == .present }.map(\.0)
    deniedPathCount = results.filter { $0.1 == .denied }.count
    mountMarkers = Self.markers(in: probe.mountTable())
  }

  var techniques: [String] {
    (rootlessPaths.isEmpty ? [] : ["rootlessPaths"]) + (mountMarkers.isEmpty ? [] : ["mounts"])
  }

  /// Optional keys, present only when they carry information.
  var metadata: [String: Any] {
    var metadata: [String: Any] = [:]
    if !mountMarkers.isEmpty { metadata["mountMarkers"] = mountMarkers }
    if deniedPathCount > 0 { metadata["deniedPathCount"] = deniedPathCount }
    return metadata
  }

  /// Marker names in a fixed order, each at most once:
  /// - `rootWritable`: `/` is mounted writable; iOS mounts it read-only.
  /// - `usrLibBind`: Dopamine binds its own copy of the libraries over `/usr/lib`.
  /// - `prebootBind`: Dopamine binds `System` and `usr` of the preboot volume onto themselves.
  /// - `cores`, `coresBinpack`, `coresRealRoot`: palera1n mounts under `/cores`.
  static func markers(in mounts: [MountEntry]) -> [String] {
    let rules: [(name: String, matches: (MountEntry) -> Bool)] = [
      ("rootWritable", { $0.mountPoint == "/" && !$0.isReadOnly }),
      ("usrLibBind", { $0.mountPoint == "/usr/lib" && $0.fileSystemType == "bindfs" }),
      ("prebootBind", isPrebootBind),
      ("cores", { $0.mountPoint == "/cores" && ["hfs", "tmpfs"].contains($0.fileSystemType) }),
      (
        "coresBinpack",
        { $0.mountPoint == "/cores/binpack" || $0.mountPoint.hasPrefix("/cores/binpack/") }
      ),
      ("coresRealRoot", { $0.mountPoint == "/cores/fs/real" }),
    ]
    return rules.filter { mounts.contains(where: $0.matches) }.map(\.name)
  }

  /// `/private/preboot/<boot manifest hash>/{System,usr}`.
  private static func isPrebootBind(_ mount: MountEntry) -> Bool {
    let parts = mount.mountPoint.split(separator: "/", omittingEmptySubsequences: false)
    return mount.fileSystemType == "bindfs" && parts.count == 5
      && parts[1] == "private" && parts[2] == "preboot"
      && !parts[3].isEmpty && parts[3].allSatisfy(\.isHexDigit)
      && (parts[4] == "System" || parts[4] == "usr")
  }
}

extension SystemProbe {
  /// The simulator and iOS apps on a Mac see the Mac's root file system.
  var sharesHostRootFileSystem: Bool {
    #if targetEnvironment(simulator)
      return true
    #else
      return isiOSAppOnMac
    #endif
  }

  /// Uses `readlink`, which never follows the final link. `lstat` would do the same, but Apple lists
  /// it as a required-reason API and none of the approved reasons covers this use.
  func presence(ofPath path: String) -> PathPresence {
    var target: CChar = 0
    let result = readlink(path, &target, 1)
    return Self.presence(readlinkResult: result, error: errno)
  }

  static func presence(readlinkResult: Int, error: Int32) -> PathPresence {
    if readlinkResult >= 0 { return .present }
    switch error {
    case EINVAL: return .present  // Exists, but is not a symbolic link.
    case ENOENT, ENOTDIR: return .absent
    default: return .denied
    }
  }

  /// `statfs` is also a required-reason API, so mount flags come from the mount table only.
  func mountTable() -> [MountEntry] {
    var buffer: UnsafeMutablePointer<statfs>?
    let count = getmntinfo_r_np(&buffer, MNT_NOWAIT)
    guard let buffer else { return [] }
    defer { free(buffer) }
    return UnsafeBufferPointer(start: buffer, count: max(0, Int(count))).map(MountEntry.init)
  }
}

extension MountEntry {
  init(_ entry: statfs) {
    mountPoint = Self.string(entry.f_mntonname)
    fileSystemType = Self.string(entry.f_fstypename)
    isReadOnly = entry.f_flags & UInt32(MNT_RDONLY) != 0
  }

  /// Decodes a fixed-size C character array up to its first NUL.
  private static func string<Characters>(_ characters: Characters) -> String {
    withUnsafeBytes(of: characters) { String(decoding: $0.prefix { $0 != 0 }, as: UTF8.self) }
  }
}
