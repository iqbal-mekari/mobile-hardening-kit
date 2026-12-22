import BaselineFixture
import Foundation
import MobileHardeningKit
import SwiftUI
import UIKit

#if EXTRA_LAB
  import ExtraFixture
#endif

private let commandLimit = 64 * 1024
private let fileLimit = 2 * 1024 * 1024
private let lineLimit = 256 * 1024
private let lineCountLimit = 4096

@main
struct MobileHardeningKitLabApp: App {
  @StateObject private var model = LabModel()

  var body: some Scene {
    WindowGroup {
      LabView(model: model)
        .onAppear {
          model.observeApplicationLifecycle()
          model.handle(arguments: ProcessInfo.processInfo.arguments)
          model.startInboxWatcherIfReady()
        }
    }
  }
}

private struct QueuedCommand {
  let object: [String: Any]
  let nonce: String
  let hash: String
  let action: String
  let receivedAt: Date
}

private let queuedCommandLimit = 32
private let queuedCommandLifetime: TimeInterval = 30

@MainActor
final class LabModel: ObservableObject {
  @Published var status = "Waiting for host command"
  @Published var session = "—"
  @Published var signals: [[String: Any]] = []
  @Published var checks: [[String: Any]] = []
  @Published var exportPath = "No active session"
  @Published var errorText = ""
  private let kit = MobileHardeningKit()
  private var activeSession: String?
  private var artifactHash: String?
  private var sequence = 0
  private var monitorTimer: Timer?
  private var monitorGeneration: UInt64 = 0
  private var inbox: OwnedLabCommandInbox?
  private var queuedCommands: [QueuedCommand] = []
  private var isDrainingCommands = false
  private var sessionHasFinished = false
  private var readinessTimer: Timer?
  private var lifecycleTokens: [NSObjectProtocol] = []

  deinit {
    for token in lifecycleTokens { NotificationCenter.default.removeObserver(token) }
  }

  func observeApplicationLifecycle() {
    guard lifecycleTokens.isEmpty else { return }
    let center = NotificationCenter.default
    for name in [
      UIApplication.didBecomeActiveNotification, UIApplication.willEnterForegroundNotification,
    ] {
      lifecycleTokens.append(
        center.addObserver(forName: name, object: nil, queue: .main) { [weak self] _ in
          Task { @MainActor in self?.drainCommandsIfReady() }
        })
    }
    lifecycleTokens.append(
      center.addObserver(
        forName: UIApplication.willTerminateNotification, object: nil, queue: .main
      ) {
        [weak self] _ in
        Task { @MainActor in self?.cancelMonitoring() }
      })
  }

  private var hasActiveVisibleKeyWindow: Bool {
    guard UIApplication.shared.applicationState == .active else { return false }
    return UIApplication.shared.connectedScenes
      .compactMap { $0 as? UIWindowScene }
      .flatMap(\.windows)
      .contains { $0.isKeyWindow && !$0.isHidden && $0.alpha > 0 && $0.rootViewController != nil }
  }

  private func drainCommandsIfReady() {
    guard !isDrainingCommands else { return }
    if !hasActiveVisibleKeyWindow {
      if readinessTimer == nil {
        readinessTimer = Timer.scheduledTimer(withTimeInterval: 1, repeats: true) {
          [weak self] timer in
          Task { @MainActor in
            guard let self else {
              timer.invalidate()
              return
            }
            let expired = self.queuedCommands.contains {
              Date().timeIntervalSince($0.receivedAt) > queuedCommandLifetime
            }
            self.queuedCommands.removeAll {
              Date().timeIntervalSince($0.receivedAt) > queuedCommandLifetime
            }
            if expired { self.fail("command_expired") }
            if self.queuedCommands.isEmpty {
              timer.invalidate()
              self.readinessTimer = nil
            } else {
              self.drainCommandsIfReady()
            }
          }
        }
      }
      return
    }
    isDrainingCommands = true
    defer { isDrainingCommands = false }
    while hasActiveVisibleKeyWindow, !queuedCommands.isEmpty {
      let command = queuedCommands.removeFirst()
      guard Date().timeIntervalSince(command.receivedAt) <= queuedCommandLifetime else {
        fail("command_expired")
        continue
      }
      execute(command)
    }
    if queuedCommands.isEmpty {
      readinessTimer?.invalidate()
      readinessTimer = nil
    }
  }

  func handle(arguments: [String]) {
    guard let index = arguments.firstIndex(of: "--mhk-lab-command"),
      arguments.indices.contains(index + 1)
    else { return }
    _ = process(Data(arguments[index + 1].utf8))
  }

  func startInboxWatcherIfReady() {
    guard inbox == nil, let activeSession, let artifactHash else { return }
    let documents = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask)[0]
    inbox = OwnedLabCommandInbox(
      documents: documents, session: activeSession, artifactHash: artifactHash
    ) {
      [weak self] data in
      guard let self else { return false }
      return DispatchQueue.main.sync { self.process(data) }
    }
  }

  private func process(_ data: Data) -> Bool {
    guard data.count <= commandLimit,
      let object = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
      object["schema"] as? String == "bulwark/lab-command@1",
      let nonce = object["session_id"] as? String,
      nonce.range(of: "^[0-9a-f]{32}$", options: .regularExpression) != nil,
      let hash = object["artifact_sha256"] as? String,
      hash.range(of: "^[0-9a-f]{64}$", options: .regularExpression) != nil,
      let action = object["command"] as? String,
      ["snapshot", "report", "startMonitoring", "stopMonitoring", "finish"].contains(action)
    else {
      fail("invalid_command")
      return false
    }
    guard !sessionHasFinished else {
      fail("session_finished")
      return false
    }
    if let activeSession {
      guard activeSession == nonce else {
        fail("session_nonce_mismatch")
        return false
      }
      guard artifactHash == hash else {
        fail("artifact_binding_mismatch")
        return false
      }
    } else {
      activeSession = nonce
      artifactHash = hash
      session = nonce
      exportPath = outputURL.path
      do { try restoreSequence() } catch {
        fail("existing_session_output_invalid")
        return false
      }
    }
    if let rawBaseline = object["baseline"] {
      do { _ = try parseBaseline(rawBaseline) } catch {
        fail("invalid_baseline")
        return false
      }
    }
    let command = QueuedCommand(
      object: object, nonce: nonce, hash: hash, action: action, receivedAt: Date())
    guard queuedCommands.count < queuedCommandLimit else {
      fail("command_queue_full")
      return false
    }
    queuedCommands.append(command)
    drainCommandsIfReady()
    return true
  }

  private func execute(_ command: QueuedCommand) {
    guard activeSession == command.nonce, artifactHash == command.hash else { return }
    appendControl("accepted")
    status = "Command: \(command.action)"
    switch command.action {
    case "snapshot": observeSnapshot(nonce: command.nonce)
    case "report":
      let baseline: IntegrityBaseline
      do { baseline = try parseBaseline(command.object["baseline"]) } catch {
        fail("invalid_baseline")
        return
      }
      _ = BaselineFixture.keepLoaded()
      #if EXTRA_LAB
        _ = ExtraFixture.keepLoaded()
      #endif
      kit.report(baseline: baseline) {
        [weak self, nonce = command.nonce, hash = command.hash] result in
        guard let self, self.activeSession == nonce, self.artifactHash == hash else { return }
        switch result {
        case .success(let report):
          self.signals = report.signals.map(\.dictionary)
          self.checks = report.checks.map(\.dictionary)
          self.appendEvidence(
            action: "report", source: "actual_kit_report", signals: self.signals,
            checks: self.checks, nonce: nonce, hash: hash)
        case .failure(let error): self.fail(String(describing: error))
        }
      }
    case "startMonitoring":
      cancelMonitoring()
      monitorGeneration &+= 1
      let generation = monitorGeneration
      kit.startObserving { [weak self, nonce = command.nonce, hash = command.hash] signal in
        guard let self, self.monitorGeneration == generation,
          self.activeSession == nonce, self.artifactHash == hash
        else { return }
        self.signals = [signal.dictionary]
        self.appendEvidence(
          action: "screenEvents", source: "actual_kit_event", signals: [signal.dictionary],
          checks: [], nonce: nonce, hash: hash)
      }
      kit.startMonitoring(IntegrityMonitorConfig(interval: 5)) {
        [weak self, nonce = command.nonce, hash = command.hash] signal in
        guard let self, self.monitorGeneration == generation,
          self.activeSession == nonce, self.artifactHash == hash
        else { return }
        self.signals = [signal.dictionary]
        self.appendEvidence(
          action: "integrityEvents", source: "actual_kit_event", signals: [signal.dictionary],
          checks: [], nonce: nonce, hash: hash)
      }
      monitorTimer = Timer.scheduledTimer(withTimeInterval: 30, repeats: false) {
        [weak self, nonce = command.nonce, hash = command.hash, generation] _ in
        Task { @MainActor in
          guard let self, self.activeSession == nonce, self.artifactHash == hash,
            self.monitorGeneration == generation
          else { return }
          self.stopMonitor()
        }
      }
      status = "Monitoring foreground (30-second maximum)"
      appendControl("monitoring_started")
    case "stopMonitoring": stopMonitor()
    case "finish":
      inbox = nil
      stopMonitor()
      kit.cancelReports()
      appendControl("finished")
      sessionHasFinished = true
      activeSession = nil
      artifactHash = nil
      status = "Finished"
    default: break
    }
  }
  private func restoreSequence() throws {
    let url = outputURL
    guard FileManager.default.fileExists(atPath: url.path) else { return }
    let data = try Data(contentsOf: url)
    guard data.count <= fileLimit else { throw LabWriteError.limit }
    let lines = data.split(separator: 10)
    guard lines.count <= lineCountLimit else { throw LabWriteError.limit }
    if let last = lines.last,
      let row = try JSONSerialization.jsonObject(with: Data(last)) as? [String: Any],
      let storedSession = row["session_id"] as? String, storedSession == activeSession,
      let storedHash = row["artifact_sha256"] as? String, storedHash == artifactHash,
      let priorSequence = row["sequence"] as? Int
    {
      sequence = priorSequence
    } else if !lines.isEmpty {
      throw LabWriteError.limit
    }
  }

  private func parseBaseline(_ raw: Any?) throws -> IntegrityBaseline {
    guard let raw else { return IntegrityBaseline() }
    guard let map = raw as? [String: Any] else { throw LabWriteError.invalidBaseline }
    let installers = try boundedStrings(
      map["androidInstallerPackages"], key: "androidInstallerPackages", count: 16, length: 256)
    let images = try boundedStrings(
      map["iosBundledImages"], key: "iosBundledImages", count: 256, length: 1024)
    let teams = try boundedStrings(
      map["iosTeamIdentifiers"], key: "iosTeamIdentifiers", count: 8, length: 10)
    let digests: [String: String]
    if let value = map["androidNativeLibraryDigests"] {
      guard let dictionary = value as? [String: String], dictionary.count <= 16,
        dictionary.allSatisfy({ $0.key.utf8.count <= 256 && $0.value.utf8.count <= 128 })
      else { throw LabWriteError.invalidBaseline }
      digests = dictionary
    } else {
      digests = [:]
    }
    let baseline = IntegrityBaseline(
      androidInstallerPackages: Set(installers), androidNativeLibraryDigests: digests,
      iosBundledImages: Set(images), iosTeamIdentifiers: Set(teams))
    return baseline
  }

  private func boundedStrings(_ raw: Any?, key: String, count: Int, length: Int) throws -> [String]
  {
    guard let raw else { return [] }
    guard let values = raw as? [String], values.count <= count,
      values.allSatisfy({ !$0.isEmpty && $0.utf8.count <= length })
    else { throw LabWriteError.invalidBaseline }
    return values
  }

  private func observeSnapshot(nonce: String) {
    guard activeSession == nonce, let hash = artifactHash else { return }
    let snapshot = kit.snapshot().map(\.dictionary)
    signals = snapshot
    appendEvidence(
      action: "snapshot", source: "actual_kit_snapshot", signals: snapshot, checks: [],
      nonce: nonce, hash: hash)
    status = "Snapshot recorded (\(snapshot.count) signals)"
  }

  private func cancelMonitoring() {
    monitorGeneration &+= 1
    monitorTimer?.invalidate()
    monitorTimer = nil
    kit.stopObserving()
    kit.stopMonitoring()
  }

  private func stopMonitor() {
    guard monitorTimer != nil else {
      cancelMonitoring()
      return
    }
    cancelMonitoring()
    appendControl("monitoring_stopped")
    status = "Monitoring stopped"
  }

  private var outputURL: URL {
    FileManager.default.urls(for: .documentDirectory, in: .userDomainMask)[0]
      .appendingPathComponent("mhk-lab", isDirectory: true)
      .appendingPathComponent("\(activeSession ?? "invalid").jsonl")
  }

  private func appendEvidence(
    action: String, source: String, signals: [[String: Any]], checks: [[String: Any]],
    nonce: String? = nil, hash: String? = nil
  ) {
    guard let session = nonce ?? activeSession, let hash = hash ?? artifactHash else { return }
    let date = ISO8601DateFormatter()
    date.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
    append([
      "schema": "bulwark/lab-evidence@1", "session_id": session, "sequence": nextSequence(),
      "artifact_sha256": hash, "action": action, "source": source, "signals": signals,
      "checks": checks, "observed_at": date.string(from: Date()), "restoration": "not_required",
    ])
  }

  private func appendControl(_ phase: String, error: [String: String]? = nil) {
    guard let session = activeSession, let hash = artifactHash else { return }
    let date = ISO8601DateFormatter()
    date.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
    var row: [String: Any] = [
      "schema": "bulwark/lab-control@1", "session_id": session, "sequence": nextSequence(),
      "artifact_sha256": hash, "observed_at": date.string(from: Date()), "phase": phase,
    ]
    if let error { row["error"] = error }
    append(row)
  }

  private func nextSequence() -> Int {
    sequence += 1
    return sequence
  }

  private func append(_ row: [String: Any]) {
    do {
      let data = try JSONSerialization.data(withJSONObject: row, options: [.sortedKeys])
      guard data.count <= lineLimit,
        let session = row["session_id"] as? String
      else { throw LabWriteError.limit }
      let documents = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask)[0]
      let hash = row["artifact_sha256"] as? String
      guard let hash else { throw LabWriteError.writeFailed }
      let file = try OwnedLabEvidenceFile.append(
        documents: documents, session: session, artifactHash: hash, data: data,
        lineLimit: lineLimit, fileLimit: fileLimit, lineCountLimit: lineCountLimit)
      exportPath = file.path
      errorText = ""
    } catch { fail(String(describing: error), writeControl: false) }
  }

  private func fail(_ message: String, writeControl: Bool = true) {
    cancelMonitoring()
    let safe = String(
      message.filter { $0.isLetter || $0.isNumber || " _.-".contains($0) }.prefix(160))
    errorText = safe
    status = "Error: \(safe)"
    if writeControl { appendControl("error", error: ["kind": "command_error", "message": safe]) }
  }

  enum LabWriteError: Error { case limit, invalidBaseline, writeFailed }
}

struct LabView: View {
  @ObservedObject var model: LabModel
  var body: some View {
    NavigationView {
      List {
        Section {
          Text("LAB BUILD — host-owned validation only").font(.headline).foregroundColor(.orange)
          Text(Bundle.main.bundleIdentifier ?? "unknown app id").font(.caption.monospaced())
        }
        Section("Session and collector") {
          HStack {
            Text("Session")
            Spacer()
            Text(model.session)
          }
          Text(model.status)
        }
        Section("Last actual report") {
          if model.signals.isEmpty {
            Text("No signals")
          } else {
            ForEach(Array(model.signals.enumerated()), id: \.offset) { _, signal in
              Text(String(describing: signal)).font(.caption.monospaced())
            }
          }
          if !model.checks.isEmpty {
            ForEach(Array(model.checks.enumerated()), id: \.offset) { _, check in
              Text(String(describing: check)).font(.caption.monospaced())
            }
          }
        }
        Section("JSONL export (bounded)") {
          Text(model.exportPath).font(.caption.monospaced())
          if !model.errorText.isEmpty { Text(model.errorText).foregroundColor(.red) }
        }
      }.navigationTitle("MHK Owned Lab")
    }
  }
}
