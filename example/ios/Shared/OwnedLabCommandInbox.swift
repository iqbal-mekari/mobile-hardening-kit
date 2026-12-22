import Darwin
import Foundation

final class OwnedLabCommandInbox {
  private let session: String
  private let artifactHash: String
  private let descriptor: Int32
  private let source: DispatchSourceFileSystemObject
  private let queue = DispatchQueue(label: "com.mekari.mobile-hardening-kit.lab-inbox")
  private let onCommand: (Data) -> Bool
  private var acceptedFiles: Set<String> = []

  init?(documents: URL, session: String, artifactHash: String, onCommand: @escaping (Data) -> Bool)
  {
    guard session.range(of: "^[0-9a-f]{32}$", options: .regularExpression) != nil,
      artifactHash.range(of: "^[0-9a-f]{64}$", options: .regularExpression) != nil
    else { return nil }
    let rootFD = open(documents.path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_DIRECTORY)
    guard rootFD >= 0 else { return nil }
    defer { close(rootFD) }
    if mkdirat(rootFD, "mhk-lab", 0o700) != 0 && errno != EEXIST { return nil }
    let directoryFD = openat(rootFD, "mhk-lab", O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_DIRECTORY)
    guard directoryFD >= 0 else { return nil }
    var info = stat()
    guard fstat(directoryFD, &info) == 0, (info.st_mode & S_IFMT) == S_IFDIR,
      info.st_uid == getuid(), fchmod(directoryFD, 0o700) == 0
    else {
      close(directoryFD)
      return nil
    }
    self.session = session
    self.artifactHash = artifactHash
    self.descriptor = directoryFD
    self.onCommand = onCommand
    let eventSource = DispatchSource.makeFileSystemObjectSource(
      fileDescriptor: directoryFD, eventMask: .write, queue: queue)
    self.source = eventSource
    eventSource.setEventHandler { [weak self] in self?.readPending() }
    eventSource.setCancelHandler { close(directoryFD) }
    eventSource.resume()
    queue.async { [weak self] in self?.readPending() }
  }

  deinit { source.cancel() }

  private func readPending() {
    let name = "\(session).command.json"
    let fd = openat(descriptor, name, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK)
    guard fd >= 0 else { return }
    var info = stat()
    guard fstat(fd, &info) == 0, (info.st_mode & S_IFMT) == S_IFREG,
      info.st_size > 0, info.st_size <= 64 * 1024
    else {
      close(fd)
      return
    }
    let identity = "\(info.st_dev):\(info.st_ino)"
    guard !acceptedFiles.contains(identity) else {
      close(fd)
      return
    }
    var data = Data(count: Int(info.st_size))
    let count = data.withUnsafeMutableBytes { read(fd, $0.baseAddress, $0.count) }
    close(fd)
    guard count == data.count,
      let object = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
      object["schema"] as? String == "bulwark/lab-command@1",
      object["session_id"] as? String == session,
      object["artifact_sha256"] as? String == artifactHash,
      onCommand(data)
    else { return }
    acceptedFiles.insert(identity)
    var current = stat()
    if fstatat(descriptor, name, &current, AT_SYMLINK_NOFOLLOW) == 0,
      current.st_dev == info.st_dev, current.st_ino == info.st_ino,
      unlinkat(descriptor, name, 0) == 0
    {
      acceptedFiles.remove(identity)
    }
  }
}
enum OwnedLabEvidenceFile {
  static func append(
    documents: URL, session: String, artifactHash: String, data: Data, lineLimit: Int,
    fileLimit: Int, lineCountLimit: Int
  ) throws -> URL {
    guard session.range(of: "^[0-9a-f]{32}$", options: .regularExpression) != nil,
      artifactHash.range(of: "^[0-9a-f]{64}$", options: .regularExpression) != nil,
      data.count <= lineLimit,
      let incoming = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
      incoming["session_id"] as? String == session,
      incoming["artifact_sha256"] as? String == artifactHash,
      incoming["schema"] as? String == "bulwark/lab-evidence@1"
        || incoming["schema"] as? String == "bulwark/lab-control@1"
    else { throw InboxWriteError.invalid }
    let rootFD = open(documents.path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_DIRECTORY)
    guard rootFD >= 0 else { throw InboxWriteError.write }
    defer { close(rootFD) }
    var rootInfo = stat()
    guard fstat(rootFD, &rootInfo) == 0, (rootInfo.st_mode & S_IFMT) == S_IFDIR else {
      throw InboxWriteError.write
    }
    if mkdirat(rootFD, "mhk-lab", 0o700) != 0 && errno != EEXIST {
      throw InboxWriteError.write
    }
    let directoryFD = openat(rootFD, "mhk-lab", O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_DIRECTORY)
    guard directoryFD >= 0 else { throw InboxWriteError.write }
    defer { close(directoryFD) }
    var directoryInfo = stat()
    guard fstat(directoryFD, &directoryInfo) == 0, (directoryInfo.st_mode & S_IFMT) == S_IFDIR,
      directoryInfo.st_uid == getuid(), fchmod(directoryFD, 0o700) == 0
    else { throw InboxWriteError.write }
    let name = "\(session).jsonl"
    var fd = openat(
      directoryFD, name,
      O_RDWR | O_APPEND | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK | O_CREAT | O_EXCL, 0o600)
    if fd < 0 && errno == EEXIST {
      fd = openat(directoryFD, name, O_RDWR | O_APPEND | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK)
    }
    guard fd >= 0 else { throw InboxWriteError.write }
    defer { close(fd) }
    var fileInfo = stat()
    guard fstat(fd, &fileInfo) == 0, (fileInfo.st_mode & S_IFMT) == S_IFREG,
      fileInfo.st_uid == getuid(), fileInfo.st_nlink == 1, fileInfo.st_mode & 0o777 == 0o600
    else { throw InboxWriteError.write }
    guard fileInfo.st_size >= 0,
      fileInfo.st_size + off_t(data.count + 1) <= fileLimit
    else { throw InboxWriteError.limit }
    if fileInfo.st_size > 0 {
      var existing = Data(count: Int(fileInfo.st_size))
      let readCount = existing.withUnsafeMutableBytes {
        pread(fd, $0.baseAddress, $0.count, 0)
      }
      guard readCount == existing.count,
        let rows = String(data: existing, encoding: .utf8)?.split(separator: "\n"),
        rows.count < lineCountLimit,
        rows.allSatisfy({ line in
          guard let row = try? JSONSerialization.jsonObject(with: Data(line.utf8)) as? [String: Any]
          else { return false }
          return row["session_id"] as? String == session
            && row["artifact_sha256"] as? String == artifactHash
            && (row["schema"] as? String == "bulwark/lab-evidence@1"
              || row["schema"] as? String == "bulwark/lab-control@1")
        })
      else { throw InboxWriteError.invalid }
    }
    let row = data + Data([0x0a])
    var offset = 0
    while offset < row.count {
      let written = row.withUnsafeBytes {
        write(fd, $0.baseAddress!.advanced(by: offset), row.count - offset)
      }
      guard written > 0 else { throw InboxWriteError.write }
      offset += written
    }
    return documents.appendingPathComponent("mhk-lab", isDirectory: true)
      .appendingPathComponent(name)
  }
}

private enum InboxWriteError: Error { case invalid, limit, write }
