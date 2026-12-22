package com.mekari.mobile_hardening_kit

import android.content.Context
import android.content.pm.InstallSourceInfo
import android.os.Parcel
import java.io.File
import java.security.MessageDigest
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.robolectric.shadows.ShadowPackageManager
import org.robolectric.util.ReflectionHelpers
import java.util.concurrent.Executor
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.junit.rules.TemporaryFolder
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import android.content.pm.PackageInfo
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [33])
class InstalledArtifactAccessTest {
  @get:Rule val temporary = TemporaryFolder()
  @Test @Suppress("DEPRECATION") fun packageProbeAggregatesOnlyTheThreeDeclaredManagerPackages() {
    val context: Context = RuntimeEnvironment.getApplication()
    val manager = shadowOf(context.packageManager)
    val known = listOf("com.topjohnwu.magisk", "me.weishu.kernelsu", "me.bmax.apatch")
    known.forEach { name -> manager.installPackage(PackageInfo().apply { packageName = name }) }
    assertEquals(known.toSet(), AndroidPackageEvidence(context).managerPackages())

  }
  @Test fun signingProbeUsesCurrentAppSignerAndExcludesCertificateHistory() {
    val context = RuntimeEnvironment.getApplication()
    val packageName = context.packageName
    val oldCertificate = android.content.pm.Signature(byteArrayOf(1, 2, 3))
    val currentCertificate = android.content.pm.Signature(byteArrayOf(4, 5, 6))
    val signingInfo = android.content.pm.SigningInfo()
    shadowOf(signingInfo).apply {
      setSignatures(arrayOf(currentCertificate))
      setPastSigningCertificates(arrayOf(oldCertificate, currentCertificate))
    }
    shadowOf(context.packageManager).installPackage(PackageInfo().apply {
      this.packageName = packageName
      this.signingInfo = signingInfo
    })

    val currentDigest = sha256(currentCertificate.toByteArray())
    val historicalDigest = sha256(oldCertificate.toByteArray())
    val observed = AndroidPackageEvidence(context).signingDigests()

    assertEquals(setOf(currentDigest), observed)
    assertEquals(false, observed.contains(historicalDigest))
  }
  @Test fun managerPackageProbeReturnsEmptyWhenNoKnownManagerIsInstalled() {
    val context: Context = RuntimeEnvironment.getApplication()
    assertEquals(emptySet<String>(), AndroidPackageEvidence(context).managerPackages())
  }
  @Test @Config(sdk = [29]) fun pre30InstallerLookupIsUnavailable() {
    val context: Context = RuntimeEnvironment.getApplication()
    assertNull(AndroidPackageEvidence(context).installerPackage())
  }

  @Test @Suppress("DEPRECATION") fun api30PlusInstallerLookupComparesOnlyAttributedInstallingPackage() {
    val context: Context = RuntimeEnvironment.getApplication()
    val packageName = context.packageName
    shadowOf(context.packageManager).installPackage(PackageInfo().apply { this.packageName = packageName })
    val expectedInstaller = "com.expected.installer"
    val parcel = Parcel.obtain()
    parcel.writeString("com.initiating.store")
    parcel.writeParcelable(null, 0)
    parcel.writeString("com.origin.store")
    parcel.writeString(expectedInstaller)
    parcel.writeInt(0)
    parcel.setDataPosition(0)
    val sourceInfo = InstallSourceInfo.CREATOR.createFromParcel(parcel)
    parcel.recycle()
    val installSources = ReflectionHelpers.getStaticField<MutableMap<String, Any>>(
      ShadowPackageManager::class.java, "packageInstallSourceInfoMap"
    )
    installSources[packageName] = sourceInfo
    assertEquals(expectedInstaller, AndroidPackageEvidence(context).installerPackage())

    val kit = MobileHardeningKit(
      context, SystemFiles,
      { MonitorEnv(Executor { it.run() }, { it.run() }, { _, _ -> ({ }) }, {}) },
      AndroidPackageEvidence(context),
      reportForeground = { true }
    )
    fun installCheck(baseline: String): IntegrityCheck {
      var report: IntegrityReport? = null
      kit.report(baseline = IntegrityBaseline(androidInstallerPackages = setOf(baseline))) { report = it.getOrThrow() }
      return report!!.checks[1]
    }
    assertEquals(IntegrityCheckOutcome.NOT_DETECTED, installCheck(expectedInstaller).outcome)
    assertEquals(IntegrityCheckOutcome.OBSERVED, installCheck("com.initiating.store").outcome)
    assertEquals(IntegrityCheckOutcome.OBSERVED, installCheck("com.origin.store").outcome)
  }


  @Test fun baseApkMatchingEntryIsHashedFromUncompressedBytes() {
    val bytes = byteArrayOf(1, 4, 9, 16, 25)
    val apk = apk("base.apk", "lib/arm64-v8a/libapp.so", bytes)
    val context: Context = RuntimeEnvironment.getApplication()
    context.applicationInfo.sourceDir = apk.absolutePath
    context.applicationInfo.splitSourceDirs = null
    val result = ApkInstalledArtifactAccess(context).assess(mapOf("lib/arm64-v8a/libapp.so" to sha256(bytes)))
    assertEquals(IntegrityCheckOutcome.NOT_DETECTED, result.outcome)
    assertEquals(1, result.checked)
    assertEquals(0, result.mismatches)
  }
  @Test fun splitApkLibraryIsReadAndDuplicateAcrossApksIsAnError() {
    val bytes = byteArrayOf(5, 8, 13)
    val base = apk("split-base.apk", "assets/data", byteArrayOf(1))
    val split = apk("feature.apk", "lib/arm64-v8a/libapp.so", bytes)
    val context: Context = RuntimeEnvironment.getApplication()
    context.applicationInfo.sourceDir = base.absolutePath
    context.applicationInfo.splitSourceDirs = arrayOf(split.absolutePath)
    val digest = sha256(bytes)
    assertEquals(IntegrityCheckOutcome.NOT_DETECTED,
      ApkInstalledArtifactAccess(context).assess(mapOf("lib/arm64-v8a/libapp.so" to digest)).outcome)

    val duplicate = apk("duplicate.apk", "lib/arm64-v8a/libapp.so", bytes)
    context.applicationInfo.splitSourceDirs = arrayOf(split.absolutePath, duplicate.absolutePath)
    val result = ApkInstalledArtifactAccess(context).assess(mapOf("lib/arm64-v8a/libapp.so" to digest))
    assertEquals(IntegrityCheckOutcome.ERROR, result.outcome)
    assertEquals(1, result.failures)
  }

  @Test fun truncatedArchiveIsAnAssessmentError() {
    val broken = temporary.newFile("truncated.apk").apply { writeBytes(byteArrayOf(1, 2, 3, 4)) }
    val context: Context = RuntimeEnvironment.getApplication()
    context.applicationInfo.sourceDir = broken.absolutePath
    context.applicationInfo.splitSourceDirs = null
    val result = ApkInstalledArtifactAccess(context).assess(mapOf("lib/arm64-v8a/libapp.so" to "0".repeat(64)))
    assertEquals(IntegrityCheckOutcome.ERROR, result.outcome)
    assertEquals(1, result.failures)
  }

  @Test fun cancellationInterruptsStreamingAssessment() {
    val archive = apk("cancel.apk", "lib/arm64-v8a/libapp.so", byteArrayOf(1))
    val context: Context = RuntimeEnvironment.getApplication()
    context.applicationInfo.sourceDir = archive.absolutePath
    context.applicationInfo.splitSourceDirs = null
    Thread.currentThread().interrupt()
    try {
      ApkInstalledArtifactAccess(context).assess(mapOf("lib/arm64-v8a/libapp.so" to "0".repeat(64)))
      throw AssertionError("expected cancellation")
    } catch (_: InterruptedException) {
      // Expected cancellation path.
    } finally {
      Thread.interrupted()
    }
  }


  @Test fun declaredEntryOverPerLibraryBudgetIsRejectedBeforeRead() {
    val name = "lib/arm64-v8a/libapp.so".toByteArray()
    val apk = temporary.newFile("over-budget.apk")
    apk.writeBytes(zipWithClaimedSize(name, 512L * 1024 * 1024 + 1))
    val context: Context = RuntimeEnvironment.getApplication()
    context.applicationInfo.sourceDir = apk.absolutePath
    context.applicationInfo.splitSourceDirs = null
    val result = ApkInstalledArtifactAccess(context).assess(mapOf("lib/arm64-v8a/libapp.so" to "0".repeat(64)))
    assertEquals(IntegrityCheckOutcome.ERROR, result.outcome)
    assertEquals(1, result.failures)
  }

  private fun zipWithClaimedSize(name: ByteArray, size: Long): ByteArray {
    val out = java.io.ByteArrayOutputStream()
    fun word(value: Int) { repeat(4) { out.write(value ushr (it * 8) and 0xff) } }
    fun half(value: Int) { repeat(2) { out.write(value ushr (it * 8) and 0xff) } }
    word(0x04034b50); half(20); half(0); half(0); half(0); half(0)
    word(0); word(0); word(0); half(name.size); half(0); out.write(name)
    val centralOffset = out.size()
    word(0x02014b50); half(20); half(20); half(0); half(0); half(0); half(0)
    word(0); word(0); word(size.toInt()); half(name.size); half(0); half(0)
    half(0); half(0); word(0); word(0); out.write(name)
    val centralSize = out.size() - centralOffset
    word(0x06054b50); half(0); half(0); half(1); half(1)
    word(centralSize); word(centralOffset); half(0)
    return out.toByteArray()
  }
  @Test fun changedAndMissingConfiguredEntriesCannotPass() {
    val apk = apk("base.apk", "lib/arm64-v8a/libflutter.so", byteArrayOf(2, 3))
    val context: Context = RuntimeEnvironment.getApplication()
    context.applicationInfo.sourceDir = apk.absolutePath
    context.applicationInfo.splitSourceDirs = null
    val result = ApkInstalledArtifactAccess(context).assess(mapOf(
      "lib/arm64-v8a/libflutter.so" to sha256(byteArrayOf(3, 2)),
      "lib/arm64-v8a/libapp.so" to "0".repeat(64)
    ))
    assertEquals(IntegrityCheckOutcome.OBSERVED, result.outcome)
    assertEquals(1, result.mismatches)
    assertEquals(1, result.unavailable)
  }

  @Test fun missingOnlyEntryIsUnavailableRatherThanMatch() {
    val apk = apk("base.apk", "assets/other", byteArrayOf(1))
    val context: Context = RuntimeEnvironment.getApplication()
    context.applicationInfo.sourceDir = apk.absolutePath
    context.applicationInfo.splitSourceDirs = null
    val result = ApkInstalledArtifactAccess(context).assess(mapOf("lib/arm64-v8a/libapp.so" to "0".repeat(64)))
    assertEquals(IntegrityCheckOutcome.UNAVAILABLE, result.outcome)
    assertEquals(1, result.unavailable)
  }
  @Test fun missingEntryOutranksASeparateMatchingEntry() {
    val bytes = byteArrayOf(3, 6, 9)
    val apk = apk("partial.apk", "lib/arm64-v8a/libapp.so", bytes)
    val context: Context = RuntimeEnvironment.getApplication()
    context.applicationInfo.sourceDir = apk.absolutePath
    context.applicationInfo.splitSourceDirs = null
    val result = ApkInstalledArtifactAccess(context).assess(mapOf(
      "lib/arm64-v8a/libapp.so" to sha256(bytes),
      "lib/arm64-v8a/libflutter.so" to "0".repeat(64)
    ))
    assertEquals(IntegrityCheckOutcome.UNAVAILABLE, result.outcome)
    assertEquals(1, result.checked)
    assertEquals(1, result.unavailable)
  }
  @Test fun readErrorOutranksAnAlreadyObservedDigestMismatch() {
    val bytes = byteArrayOf(7, 11)
    val base = apk("mismatch-base.apk", "lib/arm64-v8a/libapp.so", bytes)
    val brokenSplit = temporary.newFile("unreadable-split.apk").apply { writeBytes(byteArrayOf(1, 2, 3)) }
    val context: Context = RuntimeEnvironment.getApplication()
    context.applicationInfo.sourceDir = base.absolutePath
    context.applicationInfo.splitSourceDirs = arrayOf(brokenSplit.absolutePath)
    val result = ApkInstalledArtifactAccess(context).assess(mapOf("lib/arm64-v8a/libapp.so" to sha256(byteArrayOf(11, 7))))
    assertEquals(IntegrityCheckOutcome.ERROR, result.outcome)
    assertEquals(1, result.mismatches)
    assertEquals(1, result.failures)
  }

  @Test fun duplicateEntriesInsideOneApkAreRejectedAsAmbiguous() {
    val name = "lib/arm64-v8a/libapp.so".toByteArray()
    val apk = temporary.newFile("duplicate-in-one.apk")
    apk.writeBytes(zipWithDuplicateEntries(name))
    val context: Context = RuntimeEnvironment.getApplication()
    context.applicationInfo.sourceDir = apk.absolutePath
    context.applicationInfo.splitSourceDirs = null
    val result = ApkInstalledArtifactAccess(context).assess(mapOf("lib/arm64-v8a/libapp.so" to "0".repeat(64)))
    assertEquals(IntegrityCheckOutcome.ERROR, result.outcome)
    assertEquals(1, result.failures)
  }

  private fun zipWithDuplicateEntries(name: ByteArray): ByteArray {
    val out = java.io.ByteArrayOutputStream()
    val offsets = mutableListOf<Int>()
    fun word(value: Int) { repeat(4) { out.write(value ushr (it * 8) and 0xff) } }
    fun half(value: Int) { repeat(2) { out.write(value ushr (it * 8) and 0xff) } }
    repeat(2) {
      offsets += out.size()
      word(0x04034b50); half(20); half(0); half(0); half(0); half(0)
      word(0); word(0); word(0); half(name.size); half(0); out.write(name)
    }
    val centralOffset = out.size()
    repeat(2) { index ->
      word(0x02014b50); half(20); half(20); half(0); half(0); half(0); half(0)
      word(0); word(0); word(0); half(name.size); half(0); half(0)
      half(0); half(0); word(0); word(offsets[index]); out.write(name)
    }
    val centralSize = out.size() - centralOffset
    word(0x06054b50); half(0); half(0); half(2); half(2)
    word(centralSize); word(centralOffset); half(0)
    return out.toByteArray()
  }
  @Test fun cumulativeReadBudgetIsAppliedAcrossConfiguredEntries() {
    val appBytes = byteArrayOf(1, 2, 3)
    val flutterBytes = byteArrayOf(4, 5, 6)
    val apk = apkWithEntries("total-budget.apk", mapOf(
      "lib/arm64-v8a/libapp.so" to appBytes,
      "lib/arm64-v8a/libflutter.so" to flutterBytes
    ))
    val context: Context = RuntimeEnvironment.getApplication()
    context.applicationInfo.sourceDir = apk.absolutePath
    context.applicationInfo.splitSourceDirs = null
    val result = ApkInstalledArtifactAccess(context, maxEntryBytes = 4, maxTotalBytes = 4).assess(mapOf(
      "lib/arm64-v8a/libapp.so" to sha256(appBytes),
      "lib/arm64-v8a/libflutter.so" to sha256(flutterBytes)
    ))
    assertEquals(IntegrityCheckOutcome.ERROR, result.outcome)
    assertEquals(1, result.checked)
    assertEquals(1, result.failures)
  }

  private fun apkWithEntries(name: String, entries: Map<String, ByteArray>): File {
    val file = temporary.newFile(name)
    ZipOutputStream(file.outputStream()).use { zip ->
      entries.forEach { (path, bytes) ->
        zip.putNextEntry(ZipEntry(path)); zip.write(bytes); zip.closeEntry()
      }
    }
    return file
  }
  private fun apk(name: String, entry: String, bytes: ByteArray): File {
    val file = temporary.newFile(name)
    ZipOutputStream(file.outputStream()).use { zip ->
      zip.putNextEntry(ZipEntry(entry)); zip.write(bytes); zip.closeEntry()
    }
    return file
  }

  private fun sha256(bytes: ByteArray): String = MessageDigest.getInstance("SHA-256").digest(bytes)
    .joinToString("") { "%02x".format(it) }
}
