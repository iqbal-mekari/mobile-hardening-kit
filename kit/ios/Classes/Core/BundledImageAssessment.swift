import Foundation

struct LoadedImageInventory {
  let paths: [String]
  let incompleteReason: String?
}

struct BundledImageAssessment {
  let check: IntegrityCheck

  static func isValidRelativePath(_ value: String) -> Bool {
    guard !value.isEmpty, value.utf8.count <= 512, !value.hasPrefix("/"), !value.contains("\\")
    else { return false }
    let segments = value.split(separator: "/", omittingEmptySubsequences: false)
    return segments.allSatisfy { !$0.isEmpty && $0 != "." && $0 != ".." }
  }

  init(
    baseline: Set<String>, imagePaths: [String], bundleRoot: String?, mainExecutable: String?,
    incompleteReason: String? = nil
  ) {
    guard !baseline.isEmpty else {
      check = IntegrityCheck(
        id: "ios.bundled_images.match_expected", outcome: .notConfigured,
        reason: "image_baseline_absent")
      return
    }
    if let incompleteReason {
      check = IntegrityCheck(
        id: "ios.bundled_images.match_expected", outcome: .unavailable,
        reason: incompleteReason, evidence: ["checkedCount": 0])
      return
    }
    guard let root = bundleRoot, let canonicalRoot = Self.canonical(root),
      let executable = mainExecutable, let canonicalExecutable = Self.canonical(executable)
    else {
      check = IntegrityCheck(
        id: "ios.bundled_images.match_expected", outcome: .unavailable,
        reason: "bundle_identity_unavailable")
      return
    }
    var loaded = Set<String>()
    var unexpected = Set<String>()
    for path in imagePaths {
      if path.hasPrefix(canonicalRoot + "/"),
        path.utf8.count > 512 || path.contains("..") || path.contains("\0")
      {
        check = IntegrityCheck(
          id: "ios.bundled_images.match_expected", outcome: .unavailable,
          reason: "image_path_unreadable", evidence: ["checkedCount": loaded.count])
        return
      }
      guard let canonical = Self.canonical(path), Self.isWithin(canonical, root: canonicalRoot)
      else { continue }
      if canonical == canonicalExecutable { continue }
      let relative = String(canonical.dropFirst(canonicalRoot.count + 1))
      guard Self.isValidRelativePath(relative) else { continue }
      loaded.insert(relative)
      if !baseline.contains(relative) { unexpected.insert(relative) }
    }
    let labels = unexpected.sorted().prefix(8)
    check = IntegrityCheck(
      id: "ios.bundled_images.match_expected",
      outcome: unexpected.isEmpty ? .notDetected : .observed,
      reason: unexpected.isEmpty ? "loaded_images_match_expected" : "unexpected_bundled_image",
      evidence: [
        "checkedCount": loaded.count, "unexpectedCount": unexpected.count,
        "unexpectedImages": Array(labels),
      ])
  }

  private static func canonical(_ path: String) -> String? {
    guard path.utf8.count <= 512, path.hasPrefix("/"), !path.contains("\0") else { return nil }
    let standardized = URL(fileURLWithPath: path).standardizedFileURL.path
    let resolved = (standardized as NSString).resolvingSymlinksInPath
    guard standardized == resolved else { return nil }
    let components = resolved.split(separator: "/")
    guard !components.contains("..") else { return nil }
    return resolved
  }

  private static func isWithin(_ path: String, root: String) -> Bool {
    path.hasPrefix(root.hasSuffix("/") ? root : root + "/")
  }
}
