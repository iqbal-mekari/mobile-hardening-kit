package com.mekari.mobile_hardening_kit

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.json.JSONObject
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [33])
class IntegrityReportTest {
  @Test fun baselineSnapshotsAndNormalizesLibraryDigests() {
    val input = "AA".repeat(32)
    val baseline = IntegrityBaseline(
      androidInstallerPackages = setOf("com.android.vending"),
      androidNativeLibraryDigests = mapOf("lib/arm64-v8a/libapp.so" to input)
    ).validated()
    assertEquals("aa".repeat(32), baseline.androidNativeLibraryDigests.values.single())
    assertEquals(setOf("com.android.vending"), baseline.androidInstallerPackages)
    assertTrue(baseline.iosBundledImages.isEmpty())
    val mutablePackages = mutableSetOf("com.example.store")
    val copy = IntegrityBaseline(androidInstallerPackages = mutablePackages).validated()
    mutablePackages += "com.example.changed"
    assertEquals(setOf("com.example.store"), copy.androidInstallerPackages)
  }

  @Test fun invalidLibraryIdsAndDigestsAreRejected() {
    assertRejected { IntegrityBaseline(androidNativeLibraryDigests = mapOf("/tmp/libapp.so" to "00".repeat(32))).validated() }
    assertRejected { IntegrityBaseline(androidNativeLibraryDigests = mapOf("lib/arm64-v8a/libapp.so" to "xyz")).validated() }
    assertRejected { IntegrityBaseline(androidInstallerPackages = setOf("bad package")).validated() }
    assertRejected { IntegrityBaseline(iosBundledImages = setOf("Frameworks/../outside")).validated() }
    assertRejected {
      IntegrityBaseline(androidInstallerPackages = (1..17).map { "com.example.store$it" }.toSet()).validated()
    }
  }
  @Test fun baselineCollectionAndRelativeImageBoundsAreEnforced() {
    val oversizedLibraries = (1..17).associate { index ->
      "lib/abi$index/libapp.so" to "00".repeat(32)
    }
    assertRejected { IntegrityBaseline(androidNativeLibraryDigests = oversizedLibraries).validated() }
    assertRejected {
      IntegrityBaseline(iosBundledImages = (1..257).map { "Frameworks/F$it" }.toSet()).validated()
    }
    assertRejected { IntegrityBaseline(iosBundledImages = setOf("Frameworks/" + "a".repeat(513))).validated() }
    assertRejected { IntegrityBaseline(iosBundledImages = setOf("Frameworks\\\\Outside")).validated() }
    val colonDigest = "AA".repeat(32).chunked(2).joinToString(":")
    assertEquals("aa".repeat(32), IntegrityBaseline(
      androidNativeLibraryDigests = mapOf("lib/arm64-v8a/libflutter.so" to colonDigest)
    ).validated().androidNativeLibraryDigests.values.single())
  }
  @Test fun teamIdentifiersAreValidated() {
    val teams = (0..7).map { "AAAAAAAAA$it" }.toSet()
    assertEquals(teams, IntegrityBaseline(iosTeamIdentifiers = teams).validated().iosTeamIdentifiers)
    assertRejected { IntegrityBaseline(iosTeamIdentifiers = teams + "AAAAAAAAA8").validated() }
    for (invalid in listOf("", "aaaaaaaaaa", "AAAAAAAAA", "AAAAAAAAAAA", "AAAAAAAAAA\n")) {
      assertRejected { IntegrityBaseline(iosTeamIdentifiers = setOf(invalid)).validated() }
    }
  }
  @Test fun baselineExactCollectionLimitsAreAccepted() {
    val libraries = (1..16).associate { index ->
      "lib/abi$index/libflutter.so" to "ab".repeat(32)
    }
    val packages = (1..16).map { "com.example.store$it" }.toSet()
    val images = (1..256).map { "Frameworks/F$it" }.toSet()
    assertEquals(16, IntegrityBaseline(packages, libraries, images).validated().androidNativeLibraryDigests.size)
  }



  @Test fun reportUsesCanonicalSchemaAndCheckWireNames() {
    val report = IntegrityReport(
      "2026-11-06T00:00:00.000Z", emptyList(),
      listOf(IntegrityCheck("android.install_source.matches_expected", IntegrityCheckOutcome.UNAVAILABLE, "installer_not_attributed"))
    ).toMap()
    assertEquals("mhk/integrity-report@1", report["schema"])
    @Suppress("UNCHECKED_CAST")
    val check = (report["checks"] as List<Map<String, Any>>).single()
    assertEquals("unavailable", check["outcome"])
    assertFalse(check.containsKey("installerPackage"))
  }
  @Test fun everyCheckOutcomeHasItsCanonicalWireSpelling() {
    assertEquals(listOf("observed", "not_detected", "unsupported", "not_configured", "unavailable", "error"),
      IntegrityCheckOutcome.values().map { IntegrityCheck("x", it, "reason").toMap()["outcome"] })
  }

  private val sample = IntegrityReport(
    "2026-11-06T00:00:00.000Z",
    listOf(HardeningSignal("root", "2026-11-06T00:00:00.000Z", mapOf("artifacts" to listOf("/a"), "testKeys" to true))),
    listOf(IntegrityCheck("x", IntegrityCheckOutcome.OBSERVED, "r", mapOf("checkedCount" to 2))),
    "abcdefghijklmnop"
  )

  @Test fun payloadIsTheExactReportContentAndTheHashCoversIt() {
    assertEquals(
      """{"schema":"mhk/integrity-report@1","observedAt":"2026-11-06T00:00:00.000Z","signals":[{"type":"root",""" +
        """"observedAt":"2026-11-06T00:00:00.000Z","metadata":{"artifacts":["/a"],"testKeys":true}}],""" +
        """"checks":[{"id":"x","outcome":"observed","reason":"r","evidence":{"checkedCount":2}}],""" +
        """"challenge":"abcdefghijklmnop"}""",
      sample.payload
    )
    val digest = java.security.MessageDigest.getInstance("SHA-256").digest(sample.payload.toByteArray())
    assertEquals(java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(digest), sample.payloadSha256)
    assertEquals(43, sample.payloadSha256.length)
    val map = sample.toMap()
    assertEquals(sample.payload, map["payload"])
    assertEquals(sample.payloadSha256, map["payloadSha256"])
    assertEquals(sample.payload, toJson(map - "payload" - "payloadSha256"))
  }

  @Test fun payloadWithoutChallengeOmitsTheKeyAndCopiesRecomputeIt() {
    val plain = sample.copy(challenge = null)
    assertFalse(plain.toMap().containsKey("challenge"))
    assertFalse(JSONObject(plain.payload).has("challenge"))
    val replaced = sample.copy(checks = emptyList())
    assertEquals(0, JSONObject(replaced.payload).getJSONArray("checks").length())
    assertEquals("abcdefghijklmnop", JSONObject(replaced.payload).getString("challenge"))
    assertEquals(3, setOf(sample, plain, replaced).map { it.payloadSha256 }.toSet().size)
  }

  @Test fun jsonEncodingIsLosslessForHostileStrings() {
    val text = "q\" b\\ n\n t\t z\u0000 / \u00e9 \u2028 \ud83d\ude00 end"
    val encoded = toJson(mapOf(text to listOf(text, null, 1, 2L, false, 'c')))
    val decoded = JSONObject(encoded).getJSONArray(text)
    assertEquals(text, decoded.getString(0))
    assertTrue(decoded.isNull(1))
    assertEquals(listOf(1, 2, false, "c"), (2..5).map(decoded::get))
    assertEquals("\"\\ud83d-\\ude00\\ud83d\"", toJson("\ud83d-\ude00\ud83d"))
    assertEquals("{}[]", toJson(emptyMap<String, Any>()) + toJson(emptyList<Any>()))
  }

  @Test fun challengeFormatIsStrict() {
    for (valid in listOf("a".repeat(16), "Z9_-".repeat(32))) assertTrue(valid, IntegrityReport.isValidChallenge(valid))
    for (invalid in listOf("", "a".repeat(15), "a".repeat(129), "a".repeat(16) + "\n", "a".repeat(15) + "=", "\u00e9".repeat(16))) {
      assertFalse(invalid, IntegrityReport.isValidChallenge(invalid))
    }
  }

  private fun assertRejected(block: () -> Unit) {
    try { block(); throw AssertionError("Expected invalid baseline rejection") }
    catch (_: IllegalArgumentException) { }
  }
}
