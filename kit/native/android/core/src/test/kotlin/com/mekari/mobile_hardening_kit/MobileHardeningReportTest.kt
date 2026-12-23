package com.mekari.mobile_hardening_kit

import android.content.Context
import android.os.Build
import java.util.concurrent.Executor
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.After
import org.junit.Before
import org.robolectric.annotation.Config
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.util.ReflectionHelpers

@Config(sdk = [33])
@RunWith(RobolectricTestRunner::class)
class MobileHardeningReportTest {
  private val context: Context = RuntimeEnvironment.getApplication()
  private val expectedSigner = "ab".repeat(32)
  private val buildOriginals = mutableMapOf<String, Any?>()

  @Before fun neutralDeviceFacts() {
    mapOf(
      "TAGS" to "release-keys",
      "FINGERPRINT" to "google/pixel/pixel:14/AP1A/1:user/release-keys",
      "MODEL" to "Pixel 8",
      "HARDWARE" to "tensor",
      "PRODUCT" to "shiba",
      "MANUFACTURER" to "Google"
    ).forEach { (field, value) ->
      buildOriginals[field] = ReflectionHelpers.getStaticField(Build::class.java, field)
      ReflectionHelpers.setStaticField(Build::class.java, field, value)
    }
  }

  @After fun restoreDeviceFacts() {
    buildOriginals.forEach { (field, value) -> ReflectionHelpers.setStaticField(Build::class.java, field, value) }
  }

  @Test fun reportHasExactlyCanonicalChecksAndDisabledBaselineOutcomes() {
    val result = reportKit(FakePackageEvidence()).reportResult()
    assertEquals(listOf(
      "android.signer.matches_expected", "android.install_source.matches_expected",
      "android.native_libraries.match_expected", "ios.bundled_images.match_expected",
      "android.debuggable", "android.app.virtual_host", "android.app.secondary_profile",
      "ios.signing_identity.matches_expected", "android.accessibility.control_risk", "android.signer.apk_consistent"
    ), result.checks.map { it.id })
    assertEquals(IntegrityCheckOutcome.NOT_CONFIGURED, result.checks[0].outcome)
    assertEquals(IntegrityCheckOutcome.NOT_CONFIGURED, result.checks[1].outcome)
    assertEquals(IntegrityCheckOutcome.NOT_CONFIGURED, result.checks[2].outcome)
    assertEquals(IntegrityCheckOutcome.UNSUPPORTED, result.checks[3].outcome)
    assertEquals(IntegrityCheckOutcome.UNSUPPORTED, result.checks[7].outcome)
    assertEquals("platform", result.checks[7].reason)
    assertTrue(result.observedAt.endsWith("Z"))
  }

  @Test fun reportRequiresEveryCurrentSignerToMatchExpectedBaseline() {
    val allMatch = reportKit(FakePackageEvidence(signers = setOf(expectedSigner)))
      .reportResult(HardeningConfig(expectedSigningCertificateSha256 = expectedSigner))
    assertEquals(IntegrityCheckOutcome.NOT_DETECTED, allMatch.checks[0].outcome)

    val extraCurrent = reportKit(FakePackageEvidence(signers = setOf(expectedSigner, "cd".repeat(32))))
      .reportResult(HardeningConfig(expectedSigningCertificateSha256 = expectedSigner))
    assertEquals(IntegrityCheckOutcome.OBSERVED, extraCurrent.checks[0].outcome)
    assertEquals("unexpected_signer", extraCurrent.checks[0].reason)

    val otherSigner = reportKit(FakePackageEvidence(signers = setOf("cd".repeat(32))))
      .reportResult(HardeningConfig(expectedSigningCertificateSha256 = expectedSigner))
    assertEquals(IntegrityCheckOutcome.OBSERVED, otherSigner.checks[0].outcome)
  }


  @Test fun installerBaselineMatchMismatchAndNullAttributionAreDistinct() {
    val baseline = IntegrityBaseline(androidInstallerPackages = setOf("com.example.store"))
    val match = reportKit(FakePackageEvidence(installer = "com.example.store")).reportResult(baseline = baseline)
    assertEquals(IntegrityCheckOutcome.NOT_DETECTED, match.checks[1].outcome)
    val mismatch = reportKit(FakePackageEvidence(installer = "com.other.store")).reportResult(baseline = baseline)
    assertEquals(IntegrityCheckOutcome.OBSERVED, mismatch.checks[1].outcome)
    assertEquals("installer_outside_baseline", mismatch.checks[1].reason)
    assertFalse(mismatch.signals.any { it.type == HardeningSignalType.SIGNATURE_MISMATCH })
    assertFalse(mismatch.checks[1].evidence.values.any { it == "com.other.store" })
    val absent = reportKit(FakePackageEvidence(installer = null)).reportResult(baseline = baseline)
    assertEquals(IntegrityCheckOutcome.UNAVAILABLE, absent.checks[1].outcome)
    assertEquals("installer_not_attributed", absent.checks[1].reason)
  }

  @Test fun reportIsBusyWhilePreviousPassIsPendingAndStreamsDoNotCancelIt() {
    val queued = mutableListOf<Runnable>()
    val kit = kit(FakePackageEvidence(), Executor { queued += it })
    var first: Result<IntegrityReport>? = null
    kit.report { first = it }
    var busy: Result<IntegrityReport>? = null
    kit.report { busy = it }
    assertEquals("report_busy", busy?.exceptionOrNull()?.message)
    kit.startObserving { }
    kit.stopObserving()
    kit.startMonitoring(IntegrityMonitorConfig(), HardeningSignalListener { })
    kit.stopMonitoring()
    assertTrue(queued.size >= 2)
    queued.first().run()
    assertNotNull(first?.getOrNull())
  }

  @Test fun cancelReportsCompletesOnceWithCancellationError() {
    var pending: Runnable? = null
    val kit = kit(FakePackageEvidence(), Executor { pending = it })
    val outcomes = mutableListOf<Result<IntegrityReport>>()
    kit.report { outcomes += it }
    kit.cancelReports()
    pending!!.run()
    assertEquals(1, outcomes.size)
    assertEquals("report_cancelled", outcomes.single().exceptionOrNull()?.message)
  }

  @Test fun fullSnapshotRunsOnWorkerAndCancelledQueuedWorkDoesNoProbes() {
    val queued = mutableListOf<Runnable>()
    var probes = 0
    val files = object : FileAccess {
      override fun exists(path: String): Boolean {
        probes++
        return path == "/data/adb/magisk"
      }
      override fun readLines(path: String): List<String> {
        probes++
        return emptyList()
      }
      override fun list(path: String): List<String> {
        probes++
        return emptyList()
      }
    }
    val kit = MobileHardeningKit(
      context, files,
      monitorEnv = { MonitorEnv(Executor { queued += it }, { it.run() }, { _, _ -> ({ }) }, {}) },
      packageEvidence = FakePackageEvidence(),
      reportForeground = { true }
    )

    var cancelled: Result<IntegrityReport>? = null
    kit.report { cancelled = it }
    assertEquals(0, probes)
    assertEquals(null, cancelled)
    kit.cancelReports()
    queued[0].run()
    assertEquals(0, probes)
    assertEquals("report_cancelled", cancelled?.exceptionOrNull()?.message)

    var completed: Result<IntegrityReport>? = null
    kit.report { completed = it }
    assertEquals(0, probes)
    queued[1].run()
    val report = completed?.getOrThrow() ?: throw AssertionError("worker did not complete report")
    assertTrue(probes > 0)
    assertTrue(report.signals.any { it.type == HardeningSignalType.ROOT })
  }

  @Test @Config(sdk = [29]) fun installerCheckIsUnsupportedBeforeApi30() {
    val report = reportKit(FakePackageEvidence(installer = "com.example.store")).reportResult(
      baseline = IntegrityBaseline(androidInstallerPackages = setOf("com.example.store"))
    )
    assertEquals(IntegrityCheckOutcome.UNSUPPORTED, report.checks[1].outcome)
    assertEquals("api_level", report.checks[1].reason)
  }

  @Test fun inaccessibleSignerAndInstallerRemainErrors() {
    val unreadable = object : FakePackageEvidence() {
      override fun signingDigests(): Set<String> = throw SecurityException("signers denied")
      override fun installerPackage(): String? = throw SecurityException("installer denied")
    }
    val report = reportKit(unreadable).reportResult(
      HardeningConfig(expectedSigningCertificateSha256 = expectedSigner),
      IntegrityBaseline(androidInstallerPackages = setOf("com.example.store"))
    )
    assertEquals("signer_unreadable", report.checks[0].reason)
    assertEquals(IntegrityCheckOutcome.ERROR, report.checks[0].outcome)
    assertEquals("installer_unreadable", report.checks[1].reason)
    assertEquals(IntegrityCheckOutcome.ERROR, report.checks[1].outcome)
  }

  @Test fun eachKnownManagerProducesOneGenericRootSignal() {
    for (manager in listOf("com.topjohnwu.magisk", "me.weishu.kernelsu", "me.bmax.apatch")) {
      val result = kit(FakePackageEvidence(managers = setOf(manager))).snapshot()
      assertEquals(1, result.size)
      assertEquals(HardeningSignalType.ROOT, result.single().type)
      assertEquals(1, result.single().metadata["managerPackageCount"])
      if (manager != "com.topjohnwu.magisk") assertFalse(result.single().metadata.containsKey("managerPackage"))
    }
  }

  @Test fun foregroundUnknownMakesChecksUnavailableInsteadOfAssumingActive() {
    val report = kit(FakePackageEvidence(), Executor { it.run() }, foreground = false).reportResult(
      baseline = IntegrityBaseline(androidInstallerPackages = setOf("com.example.store"))
    )
    assertTrue(report.checks.take(3).all { it.outcome == IntegrityCheckOutcome.UNAVAILABLE })
    assertEquals("app_not_active", report.checks[0].reason)
    assertEquals(IntegrityCheckOutcome.UNSUPPORTED, report.checks[3].outcome)
    assertTrue(report.checks.subList(4, 7).all {
      it.outcome == IntegrityCheckOutcome.UNAVAILABLE && it.reason == "app_not_active"
    })
    assertEquals(IntegrityCheckOutcome.UNSUPPORTED, report.checks[7].outcome)
    assertTrue(report.checks.subList(8, 10).all {
      it.outcome == IntegrityCheckOutcome.UNAVAILABLE && it.reason == "app_not_active"
    })
    assertEquals(10, report.checks.size)
  }
  @Test fun backgroundingDuringHashPreventsAStaleForegroundAssessment() {
    var foregroundChecks = 0
    val kit = MobileHardeningKit(
      context, EmptyFiles,
      monitorEnv = { MonitorEnv(Executor { it.run() }, { it.run() }, { _, _ -> ({ }) }, {}) },
      packageEvidence = FakePackageEvidence(),
      reportForeground = { ++foregroundChecks == 1 }
    )
    val report = kit.reportResult(baseline = IntegrityBaseline(
      androidInstallerPackages = setOf("com.example.store")
    ), challenge = "challenge_1234-5678")
    assertEquals(2, foregroundChecks)
    val payload = org.json.JSONObject(report.payload)
    assertEquals("challenge_1234-5678", payload.getString("challenge"))
    val sent = payload.getJSONArray("checks")
    assertEquals(report.checks.map { it.reason }, (0 until sent.length()).map { sent.getJSONObject(it).getString("reason") })
    assertEquals("app_not_active", sent.getJSONObject(9).getString("reason"))
    assertEquals(sha256Base64Url(report.payload), report.toMap()["payloadSha256"])
    assertTrue(report.checks.take(3).all { it.outcome == IntegrityCheckOutcome.UNAVAILABLE })
    assertEquals("app_not_active", report.checks[0].reason)
  }
  @Test fun malformedExpectedSignerIsAnErrorAndMalformedBaselineFailsOuterResult() {
    val signer = reportKit(FakePackageEvidence()).reportResult(HardeningConfig(expectedSigningCertificateSha256 = "not-a-digest"))
    assertEquals(IntegrityCheckOutcome.ERROR, signer.checks[0].outcome)
    assertEquals("expected_signer_invalid", signer.checks[0].reason)

    var invalid: Result<IntegrityReport>? = null
    reportKit(FakePackageEvidence()).report(
      baseline = IntegrityBaseline(androidNativeLibraryDigests = mapOf("bad-path" to "00".repeat(32)))
    ) { invalid = it }
    assertEquals("invalid_baseline", invalid?.exceptionOrNull()?.message)
  }

  @Test fun invalidChallengeFailsBeforeAnyWork() {
    val queued = mutableListOf<Runnable>()
    val kit = kit(FakePackageEvidence(), Executor { queued += it })
    var outcome: Result<IntegrityReport>? = null
    kit.report(challenge = "too short") { outcome = it }
    assertTrue(outcome?.exceptionOrNull() is IllegalArgumentException)
    assertEquals("invalid_challenge", outcome?.exceptionOrNull()?.message)
    assertTrue(queued.isEmpty())
    kit.report { outcome = it }
    queued.single().run()
    assertEquals(null, outcome?.getOrThrow()?.challenge)
  }

  @Test fun reportComparesTheSignerWithTheInstalledApkAndTheMonitorDoesNot() {
    val certificate = "certificate".toByteArray()
    val apk = java.io.File.createTempFile("base", ".apk").apply {
      deleteOnExit()
      writeBytes(apkBytes(signingBlock(pair(0x7109871a, schemeValue(listOf(certificate))))))
    }
    context.applicationInfo.sourceDir = apk.path
    var reads = 0
    val evidence = object : FakePackageEvidence(signers = setOf(digest(certificate))) {
      override fun signingDigests(): Set<String> { reads++; return super.signingDigests() }
    }
    val check = reportKit(evidence).reportResult().checks[9]
    assertEquals("signer_matches_apk", check.reason)
    assertEquals(1, reads)
    val monitored = reportKit(evidence)
    monitored.startMonitoring(IntegrityMonitorConfig(), HardeningSignalListener { })
    monitored.checkIntegrityNow()
    monitored.stopMonitoring()
    assertEquals(1, reads)
    val faked = reportKit(FakePackageEvidence(signers = setOf(expectedSigner))).reportResult().checks[9]
    assertEquals(IntegrityCheckOutcome.OBSERVED, faked.outcome)
  }

  @Test fun reportHonoursTrustedAccessibilityPackages() {
    val component = android.content.ComponentName("com.other.helper", "com.other.helper.Service")
    val services = object : AccessibilityEvidence {
      override val hostPackage = context.packageName
      override fun enabledComponents() = listOf(component)
      override fun runningServices() = listOf(AccessibilityServiceFacts(component, true, true, false, false, false))
      override fun isSystemPackage(name: String): Boolean? = null
    }
    val kit = MobileHardeningKit(
      context, EmptyFiles,
      monitorEnv = { MonitorEnv(Executor { it.run() }, { it.run() }, { _, _ -> ({ }) }, {}) },
      packageEvidence = FakePackageEvidence(), reportForeground = { true }, accessibilityEvidence = services
    )
    assertEquals("controlling_service", kit.reportResult().checks[8].reason)
    val trusted = HardeningConfig(trustedAccessibilityPackages = setOf("com.other.helper"))
    assertEquals("no_controlling_service", kit.reportResult(trusted).checks[8].reason)
  }

  @Test fun artifactReaderFailureIsAnErrorCheckNotAnEmptySuccess() {
    val report = kit(
      FakePackageEvidence(), Executor { it.run() }, foreground = true,
      reader = object : InstalledArtifactAccess {
        override fun assess(expected: Map<String, String>): LibraryAssessment = throw SecurityException("denied")
      }
    ).reportResult(baseline = IntegrityBaseline(androidNativeLibraryDigests = mapOf(
      "lib/arm64-v8a/libapp.so" to "00".repeat(32)
    )))
    assertEquals(IntegrityCheckOutcome.ERROR, report.checks[2].outcome)
    assertEquals("library_read_error", report.checks[2].reason)
  }

  @Test fun rejectedReportWorkerCompletesWithErrorAndReleasesSlot() {
    var released = 0
    val envFactory = { MonitorEnv(Executor { throw java.util.concurrent.RejectedExecutionException("closed") },
      { it.run() }, { _, _ -> ({ }) }, { released++ }) }
    val kit = MobileHardeningKit(
      context, EmptyFiles, envFactory, FakePackageEvidence(),
      reportForeground = { true }
    )
    var first: Result<IntegrityReport>? = null
    kit.report { first = it }
    assertTrue(first?.isFailure == true)
    assertEquals(1, released)
    var second: Result<IntegrityReport>? = null
    kit.report { second = it }
    assertTrue(second?.isFailure == true)
    assertEquals(2, released)
  }

  @Test fun errorInACheckFailsTheReportAndReleasesSlot() {
    for (error in listOf(OutOfMemoryError("probe"), StackOverflowError(), NoClassDefFoundError("probe"))) {
      var broken = true
      var released = 0
      val evidence = object : FakePackageEvidence(signers = setOf(expectedSigner)) {
        override fun signingDigests(): Set<String> = if (broken) throw error else super.signingDigests()
      }
      val kit = MobileHardeningKit(
        context, EmptyFiles,
        monitorEnv = { MonitorEnv(Executor { it.run() }, { it.run() }, { _, _ -> ({ }) }, { released++ }) },
        packageEvidence = evidence, reportForeground = { true }
      )
      val config = HardeningConfig(expectedSigningCertificateSha256 = expectedSigner)
      val outcomes = mutableListOf<Result<IntegrityReport>>()
      kit.report(config) { outcomes += it }
      assertEquals("completed once", 1, outcomes.size)
      assertEquals(error, outcomes.single().exceptionOrNull())
      assertEquals(1, released)
      broken = false
      assertEquals(IntegrityCheckOutcome.NOT_DETECTED, kit.reportResult(config).checks[0].outcome)
    }
  }

  @Test fun workerThatCannotStartAThreadFailsTheReportAndReleasesSlot() {
    val kit = kit(FakePackageEvidence(), Executor { throw OutOfMemoryError("unable to create native thread") })
    repeat(2) {
      var outcome: Result<IntegrityReport>? = null
      kit.report { outcome = it }
      assertTrue(outcome?.exceptionOrNull() is OutOfMemoryError)
    }
  }

  @Test fun managerEvidenceAggregatesToOneRootSignalAndPreservesMagiskMetadata() {
    val managers = setOf("com.topjohnwu.magisk", "me.weishu.kernelsu", "me.bmax.apatch")
    val root = kit(FakePackageEvidence(managers = managers), Executor { it.run() }).snapshot().single()
    assertEquals(HardeningSignalType.ROOT, root.type)
    assertEquals(3, root.metadata["managerPackageCount"])
    assertEquals("com.topjohnwu.magisk", root.metadata["managerPackage"])
    assertFalse((root.metadata["managerPackageCount"] as Int) > 3)
  }

  @Test fun absentOrHiddenManagerDoesNotCreateManagerRootEvidence() {
    val absent = kit(FakePackageEvidence()).snapshot()
    assertTrue(absent.isEmpty())
    val hidden = object : FakePackageEvidence() {
      override fun managerPackages(): Set<String> = throw SecurityException("not visible")
    }
    assertTrue(kit(hidden).snapshot().isEmpty())
  }
  @Test fun intervalMonitorNeverReadsConfiguredInstalledLibraries() {
    var reads = 0
    val reader = object : InstalledArtifactAccess {
      override fun assess(expected: Map<String, String>): LibraryAssessment {
        reads++
        return LibraryAssessment(IntegrityCheckOutcome.NOT_DETECTED, "all_match", expected.size, 0, 0, 0, emptyList())
      }
    }
    val kit = kit(FakePackageEvidence(), Executor { it.run() }, reader = reader)
    kit.startMonitoring(IntegrityMonitorConfig(), HardeningSignalListener { })
    kit.stopMonitoring()
    assertEquals(0, reads)
    kit.report(baseline = IntegrityBaseline(androidNativeLibraryDigests = mapOf(
      "lib/arm64-v8a/libapp.so" to "00".repeat(32)
    ))) { }
    assertEquals(1, reads)
  }

  private fun reportKit(evidence: PackageEvidence) = kit(evidence, Executor { it.run() }, foreground = true)
  private fun kit(
    evidence: PackageEvidence,
    executor: Executor = Executor { it.run() },
    foreground: Boolean = true,
    reader: InstalledArtifactAccess = object : InstalledArtifactAccess {
      override fun assess(expected: Map<String, String>) = LibraryAssessment(
        IntegrityCheckOutcome.NOT_DETECTED, "all_match", expected.size, 0, 0, 0, emptyList()
      )
    }
  ) =
    MobileHardeningKit(
      context, EmptyFiles,
      monitorEnv = { MonitorEnv(executor, { it.run() }, { _, _ -> ({ }) }, {}) },
      packageEvidence = evidence,
      artifactAccess = { reader },
      reportForeground = { foreground }
    )

  private fun MobileHardeningKit.reportResult(
    config: HardeningConfig = HardeningConfig(), baseline: IntegrityBaseline = IntegrityBaseline(),
    challenge: String? = null
  ): IntegrityReport {
    var result: Result<IntegrityReport>? = null
    report(config, baseline, challenge) { result = it }
    return result?.getOrThrow() ?: throw AssertionError("synchronous report did not complete")
  }
}

private object EmptyFiles : FileAccess {
  override fun exists(path: String) = false
  override fun readLines(path: String): List<String> = emptyList()
  override fun list(path: String): List<String> = emptyList()
}

private open class FakePackageEvidence(
  private val signers: Set<String> = emptySet(),
  private val installer: String? = null,
  private val managers: Set<String> = emptySet()
) : PackageEvidence {
  override fun signingDigests() = signers
  override fun installerPackage() = installer
  override fun managerPackages() = managers
}
