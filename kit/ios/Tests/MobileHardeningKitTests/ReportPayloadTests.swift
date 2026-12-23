import CryptoKit
import XCTest

@testable import MobileHardeningKit

final class ReportPayloadTests: XCTestCase {
  private let date = Date(timeIntervalSince1970: 1_799_222_400)

  private func makeReport(challenge: String? = nil) throws -> IntegrityReport {
    try IntegrityReport(
      observedAt: date,
      signals: [
        HardeningSignal(
          type: .jailbreak, observedAt: date, metadata: ["artifacts": ["/var/jb"], "count": 1])
      ],
      checks: [IntegrityCheck(id: "a.b", outcome: .notDetected, reason: "none")],
      challenge: challenge)
  }

  func testPayloadIsExactSortedJSONWithoutItsOwnDigest() throws {
    let report = try makeReport(challenge: "0123456789abcdef")
    XCTAssertEqual(
      report.payload,
      #"{"challenge":"0123456789abcdef","checks":[{"evidence":{},"id":"a.b","#
        + #""outcome":"not_detected","reason":"none"}],"observedAt":"2027-01-06T08:00:00.000Z","#
        + #""schema":"mhk/integrity-report@1","signals":[{"metadata":{"artifacts":["/var/jb"],"#
        + #""count":1},"observedAt":"2027-01-06T08:00:00.000Z","type":"jailbreak"}]}"#)
    XCTAssertEqual(try makeReport(challenge: "0123456789abcdef").payload, report.payload)
  }

  func testDigestIsUnpaddedBase64URLOfThePayloadBytes() throws {
    let report = try makeReport()
    XCTAssertNil(report.challenge)
    XCTAssertNil(report.dictionary["challenge"])
    XCTAssertEqual(report.payloadSha256.count, 43)
    let base64 = report.payloadSha256
      .replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
    XCTAssertEqual(
      Data(base64Encoded: base64 + "="), Data(SHA256.hash(data: Data(report.payload.utf8))))
  }

  func testDigestMatchesAKnownVector() throws {
    // printf '{}' | openssl dgst -sha256 -binary | base64
    XCTAssertEqual(try ReportPayload([:]).sha256, "RBNvo1WzZ4oRRq0W9-hknpT7T8If536DEMBg9hyq_4o")
  }

  func testChannelReplyIsThePayloadContentPlusPayloadAndDigest() throws {
    let report = try makeReport(challenge: "0123456789abcdef")
    var reply = report.channelReply
    XCTAssertEqual(reply.removeValue(forKey: "payload") as? String, report.payload)
    XCTAssertEqual(reply.removeValue(forKey: "payloadSha256") as? String, report.payloadSha256)
    let decoded = try JSONSerialization.jsonObject(with: Data(report.payload.utf8))
    XCTAssertEqual(decoded as? NSDictionary, reply as NSDictionary)
    XCTAssertEqual(reply["challenge"] as? String, "0123456789abcdef")
  }

  func testValuesThatAreNotJSONFailInsteadOfRaising() {
    XCTAssertThrowsError(try ReportPayload(["value": Date()])) {
      XCTAssertEqual($0 as? IntegrityReportError, .payloadEncodingFailed)
    }
  }

  func testChallengeValidation() {
    let valid = [
      nil, String(repeating: "a", count: 16), String(repeating: "Z", count: 128),
      "AZaz09_-AZaz09_-",
    ]
    for challenge in valid {
      XCTAssertNoThrow(try ReportPayload.validate(challenge: challenge))
    }
    let invalid = [
      "", String(repeating: "a", count: 15), String(repeating: "a", count: 129),
      "0123456789abcde=", "0123456789abcde/", "0123456789abcdef\n", "0123456789abcdé",
    ]
    for challenge in invalid {
      XCTAssertThrowsError(try ReportPayload.validate(challenge: challenge), challenge) {
        XCTAssertEqual($0 as? IntegrityReportError, .invalidChallenge)
      }
    }
  }

  func testReportCarriesTheChallengeAndRejectsAnInvalidOne() {
    let kit = MobileHardeningKit(probe: FakeProbe(), secureContainer: FakeSecureContainer())
    func outcome(_ challenge: String?) -> Result<IntegrityReport, Error>? {
      var outcome: Result<IntegrityReport, Error>?
      let done = expectation(description: "report")
      kit.report(challenge: challenge) {
        outcome = $0
        done.fulfill()
      }
      wait(for: [done], timeout: 2)
      return outcome
    }
    XCTAssertThrowsError(try outcome("short")?.get()) {
      XCTAssertEqual($0 as? IntegrityReportError, .invalidChallenge)
    }
    XCTAssertEqual(try outcome("0123456789abcdef")?.get().challenge, "0123456789abcdef")
    XCTAssertNil(try outcome(nil)?.get().challenge)
  }
}
