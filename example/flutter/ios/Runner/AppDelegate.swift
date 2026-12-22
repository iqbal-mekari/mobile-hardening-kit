import Flutter
import UIKit

@main
@objc class AppDelegate: FlutterAppDelegate, FlutterImplicitEngineDelegate {
  #if MHK_BULWARK_LAB
    private let labChannelName = "mhk/bulwark_lab"
    private var labChannel: FlutterMethodChannel?
    private var queuedLabCommand: String?
    private var labReady = false
    private var labSessionID: String?
    private var labArtifactHash: String?
  #endif

  override func application(
    _ application: UIApplication,
    didFinishLaunchingWithOptions launchOptions: [UIApplication.LaunchOptionsKey: Any]?
  ) -> Bool {
    #if MHK_BULWARK_LAB
      if let argument = CommandLine.arguments.first(where: { $0.hasPrefix("--mhk-lab-command ") }) {
        let json = String(argument.dropFirst("--mhk-lab-command ".count))
        receiveLabCommand(json)
      }
    #endif
    return super.application(application, didFinishLaunchingWithOptions: launchOptions)
  }

  #if MHK_BULWARK_LAB
    private var inbox: OwnedLabCommandInbox?

    private func receiveLabCommand(_ json: String) {
      guard json.utf8.count <= 64 * 1024,
        let data = json.data(using: .utf8),
        let command = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
        let session = command["session_id"] as? String,
        session.range(of: "^[0-9a-f]{32}$", options: .regularExpression) != nil,
        let hash = command["artifact_sha256"] as? String,
        hash.range(of: "^[0-9a-f]{64}$", options: .regularExpression) != nil
      else { return }
      if let activeHash = labArtifactHash, activeHash != hash { return }
      labSessionID = session
      labArtifactHash = hash
      queuedLabCommand = json
      if inbox == nil {
        let documents = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask)[0]
        inbox = OwnedLabCommandInbox(
          documents: documents, session: session, artifactHash: hash
        ) { [weak self] inboxData in
          guard let self,
            let json = String(data: inboxData, encoding: .utf8)
          else { return false }
          DispatchQueue.main.sync {
            self.queuedLabCommand = json
            self.deliverLabCommandIfReady()
          }
          return true
        }
      }
      deliverLabCommandIfReady()
    }

    private func deliverLabCommandIfReady() {
      guard labReady, let channel = labChannel, let command = queuedLabCommand else { return }
      queuedLabCommand = nil
      channel.invokeMethod("command", arguments: command)
    }
  #endif

  func didInitializeImplicitFlutterEngine(_ engineBridge: FlutterImplicitEngineBridge) {
    GeneratedPluginRegistrant.register(with: engineBridge.pluginRegistry)
    #if MHK_BULWARK_LAB
      let channel = FlutterMethodChannel(
        name: labChannelName, binaryMessenger: engineBridge.applicationRegistrar.messenger())
      labChannel = channel
      channel.setMethodCallHandler { [weak self] call, result in
        guard let self else {
          result(FlutterError(code: "disposed", message: "Lab bridge unavailable", details: nil))
          return
        }
        switch call.method {
        case "ready":
          self.labReady = true
          result(nil)
          self.deliverLabCommandIfReady()
        case "appendEvidence":
          guard let line = call.arguments as? String,
            line.utf8.count <= 256 * 1024,
            let session = self.labSessionID,
            let expectedHash = self.labArtifactHash,
            let data = line.data(using: .utf8),
            let object = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
            object["schema"] as? String == "bulwark/lab-evidence@1"
              || object["schema"] as? String == "bulwark/lab-control@1",
            object["session_id"] as? String == session,
            object["artifact_sha256"] as? String == expectedHash,
            let sequence = object["sequence"] as? Int, sequence > 0
          else {
            result(
              FlutterError(code: "invalid_evidence", message: "Invalid lab evidence", details: nil))
            return
          }
          do {
            let root = try FileManager.default.url(
              for: .documentDirectory, in: .userDomainMask, appropriateFor: nil, create: false)
            let file = try OwnedLabEvidenceFile.append(
              documents: root, session: session, artifactHash: expectedHash, data: data,
              lineLimit: 256 * 1024, fileLimit: 2 * 1024 * 1024, lineCountLimit: 4096)
            result(file.path)
          } catch {
            result(
              FlutterError(
                code: "evidence_write", message: "Unable to write lab evidence", details: nil))
          }
        default:
          result(FlutterMethodNotImplemented)
        }
      }
    #endif
  }
}

#if MHK_BULWARK_LAB
  extension String {
    fileprivate var base64URLDecoded: String {
      let normalized = replacingOccurrences(of: "-", with: "+").replacingOccurrences(
        of: "_", with: "/")
      return normalized.padding(
        toLength: ((normalized.count + 3) / 4) * 4, withPad: "=", startingAt: 0)
    }
  }
#endif
