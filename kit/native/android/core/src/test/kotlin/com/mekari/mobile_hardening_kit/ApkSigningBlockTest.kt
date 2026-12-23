package com.mekari.mobile_hardening_kit

import android.content.pm.ApplicationInfo
import java.io.File
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.MessageDigest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

private const val V2 = 0x7109871a
private const val V3 = 0xf05368c0.toInt()
private const val V31 = 0x1b93ad61
private const val PADDING = 0x42726577
private const val BASE = "/data/app/~~aB_1==/com.example.app-cD-2==/base.apk"

private fun le(size: Int, write: ByteBuffer.() -> Unit): ByteArray =
  ByteBuffer.allocate(size).order(ByteOrder.LITTLE_ENDIAN).apply(write).array()
private fun prefixed(bytes: ByteArray): ByteArray = le(4) { putInt(bytes.size) } + bytes
private fun concat(parts: List<ByteArray>): ByteArray = parts.fold(ByteArray(0)) { all, part -> all + part }

/** A scheme value: signers, each with content digests, a certificate chain and trailing signatures. */
internal fun schemeValue(vararg signers: List<ByteArray>): ByteArray = prefixed(concat(signers.map { chain ->
  val signedData = prefixed(byteArrayOf(9, 9, 9)) + prefixed(concat(chain.map(::prefixed))) + prefixed(ByteArray(0))
  prefixed(prefixed(signedData) + prefixed(byteArrayOf(7)) + prefixed(byteArrayOf(8)))
}))

internal fun pair(id: Int, value: ByteArray): ByteArray = le(12) { putLong(value.size + 4L); putInt(id) } + value

internal fun signingBlock(
  pairs: ByteArray, header: Long = pairs.size + 24L, footer: Long = header, magic: String = "APK Sig Block 42"
): ByteArray = le(8) { putLong(header) } + pairs + le(8) { putLong(footer) } + magic.toByteArray()

internal fun apkBytes(
  block: ByteArray, beforeEnd: ByteArray = ByteArray(0), comment: ByteArray = ByteArray(0),
  offset: Int? = null, commentLength: Int = comment.size
): ByteArray {
  val entries = ByteArray(64) { 1 }
  val directory = ByteArray(46) { 2 }
  val end = le(22) {
    putInt(0x06054b50); putLong(0); putInt(directory.size + beforeEnd.size)
    putInt(offset ?: (entries.size + block.size)); putShort(commentLength.toShort())
  }
  return entries + block + directory + beforeEnd + end + comment
}

internal fun digest(bytes: ByteArray): String = MessageDigest.getInstance("SHA-256").digest(bytes).toHex()

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [33])
class ApkSigningBlockTest {
  @get:Rule val temporary = TemporaryFolder()
  private val first = "first certificate".toByteArray()
  private val second = "second certificate".toByteArray()

  private fun file(bytes: ByteArray): String = File.createTempFile("test", ".apk", temporary.root).apply { writeBytes(bytes) }.path
  private fun read(bytes: ByteArray) = ApkSigningBlock.read(file(bytes))
  private fun assertMalformed(name: String, bytes: ByteArray) {
    val path = file(bytes)
    assertThrows(name, Exception::class.java) { ApkSigningBlock.read(path) }
  }

  @Test fun everySchemeIsReadAndUnknownPairsAreSkipped() {
    val signers = read(apkBytes(signingBlock(
      pair(PADDING, ByteArray(5000)) + pair(V31, schemeValue(listOf(second))) + pair(V2, schemeValue(listOf(first))) +
        pair(V3, schemeValue(listOf(first)))
    )))
    assertEquals(listOf("v2", "v3", "v3.1"), signers.schemes)
    assertEquals(setOf(digest(first), digest(second)), signers.certificateSha256s)
  }

  @Test fun everySignerCountsButOnlyWithItsOwnCertificate() {
    val chain = "chain certificate".toByteArray()
    val signers = read(apkBytes(signingBlock(pair(V2, schemeValue(listOf(first, chain), listOf(second))))))
    assertEquals(setOf(digest(first), digest(second)), signers.certificateSha256s)
  }

  @Test fun onlyTheFirstPairOfASchemeCounts() {
    val signers = read(apkBytes(signingBlock(pair(V2, schemeValue(listOf(first))) + pair(V2, schemeValue(listOf(second))))))
    assertEquals(setOf(digest(first)), signers.certificateSha256s)
  }

  @Test fun archiveCommentsAreSkipped() {
    val block = signingBlock(pair(V2, schemeValue(listOf(first))))
    for (comment in listOf(ByteArray(30) { 3 }, ByteArray(0xffff) { 4 })) {
      assertEquals(listOf("v2"), read(apkBytes(block, comment = comment)).schemes)
    }
  }

  @Test fun absentBlocksAreNotErrors() {
    val blocks = listOf(
      ByteArray(0), signingBlock(ByteArray(0)), signingBlock(pair(PADDING, ByteArray(8))),
      signingBlock(pair(V2, schemeValue(listOf(first))), magic = "APK Sig Block 41")
    )
    for (block in blocks) assertTrue(read(apkBytes(block)).schemes.isEmpty())
    val emptyArchive = le(22) { putInt(0x06054b50) }
    assertTrue(read(emptyArchive).schemes.isEmpty())
  }

  @Test fun malformedArchivesThrow() {
    val block = signingBlock(pair(V2, schemeValue(listOf(first))))
    val valid = apkBytes(block)
    assertMalformed("empty file", ByteArray(0))
    assertMalformed("not a zip", ByteArray(4096))
    assertMalformed("truncated end", valid.copyOf(valid.size - 1))
    assertMalformed("trailing data", valid + 0)
    assertMalformed("comment length", apkBytes(block, commentLength = 12))
    assertMalformed("offset past the end", apkBytes(block, offset = Int.MAX_VALUE))
    assertMalformed("zip64 offset", apkBytes(block, offset = -1))
    assertMalformed("zip64 locator", apkBytes(block, beforeEnd = le(20) { putInt(0x07064b50) }))
    assertThrows(Exception::class.java) { ApkSigningBlock.read(File(temporary.root, "missing.apk").path) }
  }

  @Test fun hostileBlockSizesThrow() {
    val pairs = pair(V2, schemeValue(listOf(first)))
    for (size in listOf(0L, 23L, -1L, Long.MIN_VALUE, Long.MAX_VALUE, 1L shl 32, pairs.size + 25L)) {
      assertMalformed("both $size", apkBytes(signingBlock(pairs, header = size)))
    }
    assertMalformed("sizes differ", apkBytes(signingBlock(pairs, header = 5, footer = pairs.size + 24L)))
  }

  @Test fun hostilePairsThrow() {
    val value = schemeValue(listOf(first))
    for (length in listOf(0L, 3L, -1L, Long.MIN_VALUE, Long.MAX_VALUE, value.size + 5L)) {
      val pair = le(12) { putLong(length); putInt(V2) } + value
      assertMalformed("pair length $length", apkBytes(signingBlock(pair)))
    }
    assertMalformed("trailing bytes", apkBytes(signingBlock(pair(V2, value) + ByteArray(3))))
    assertMalformed("too many pairs", apkBytes(signingBlock(concat(List(1025) { pair(PADDING, ByteArray(0)) }))))
    assertMalformed("oversized scheme", apkBytes(signingBlock(pair(V2, ByteArray(1024 * 1024)))))
  }

  @Test fun hostileSignersThrow() {
    fun scheme(value: ByteArray) = apkBytes(signingBlock(pair(V2, value)))
    val huge = le(4) { putInt(Int.MAX_VALUE) }
    val negative = le(4) { putInt(-1) }
    assertMalformed("empty value", scheme(ByteArray(0)))
    assertMalformed("no signers", scheme(prefixed(ByteArray(0))))
    assertMalformed("no certificate", scheme(schemeValue(emptyList())))
    assertMalformed("empty certificate", scheme(schemeValue(listOf(ByteArray(0)))))
    assertMalformed("too many signers", scheme(schemeValue(*Array(17) { listOf(first) })))
    for (length in listOf(huge, negative)) {
      assertMalformed("signers", scheme(length))
      assertMalformed("signer", scheme(prefixed(length)))
      assertMalformed("signed data", scheme(prefixed(prefixed(length))))
      assertMalformed("digests", scheme(prefixed(prefixed(prefixed(length)))))
      assertMalformed("certificates", scheme(prefixed(prefixed(prefixed(prefixed(ByteArray(0)) + length)))))
      assertMalformed("certificate", scheme(prefixed(prefixed(prefixed(prefixed(ByteArray(0)) + prefixed(length))))))
    }
  }

  @Test fun everyTruncationOfASchemeValueThrows() {
    val value = schemeValue(listOf(first), listOf(second))
    for (size in 0 until value.size) {
      assertMalformed("truncated to $size", apkBytes(signingBlock(pair(V2, value.copyOf(size)))))
    }
  }

  private class Packages(private val signers: () -> Set<String>) : PackageEvidence {
    override fun signingDigests() = signers()
    override fun installerPackage(): String? = null
    override fun managerPackages() = emptySet<String>()
  }

  private class Environment(private val source: String?, private val maps: List<String>? = emptyList()) : AppEnvironment {
    override val packageName = "com.example.app"
    override fun uid() = 10_000
    override fun applicationInfo() = ApplicationInfo().also { it.sourceDir = source }
    override fun packagesForUid(uid: Int): List<String>? = null
    override fun processName(): String? = null
    override fun componentProcessNames() = emptySet<String>()
    override fun isManagedProfile(): Boolean? = null
    override fun mappings() = maps?.map { Mapping("r--s", it) } ?: throw SecurityException("maps")
    override fun isSystemPackage(name: String): Boolean? = null
  }

  private fun assess(source: String?, vararg signers: ByteArray) =
    ApkSignerCheck(Packages { signers.map(::digest).toSet() }, Environment(source), { false }).assess()

  @Test fun matchingAndDifferingSignersDecideTheOutcome() {
    val apk = file(apkBytes(signingBlock(pair(V2, schemeValue(listOf(first))) + pair(V3, schemeValue(listOf(second))))))
    for (current in listOf(arrayOf(first), arrayOf(second), arrayOf(first, second))) {
      val match = assess(apk, *current)
      assertEquals(IntegrityCheckOutcome.NOT_DETECTED, match.outcome)
      assertEquals("signer_matches_apk", match.reason)
      assertEquals(mapOf("checkedCount" to current.size, "schemes" to listOf("v2", "v3")), match.evidence)
    }
    val faked = assess(apk, first, "original certificate".toByteArray())
    assertEquals(IntegrityCheckOutcome.OBSERVED, faked.outcome)
    assertEquals("signer_differs_from_apk", faked.reason)
    assertEquals(mapOf("checkedCount" to 2, "schemes" to listOf("v2", "v3")), faked.evidence)
  }

  @Test @Config(sdk = [27]) fun platformsWithoutV3NeedAV2Block() {
    val v3Only = file(apkBytes(signingBlock(pair(V3, schemeValue(listOf(second))))))
    assertEquals("apk_signing_block_absent", assess(v3Only, first).reason)
    val both = file(apkBytes(signingBlock(pair(V2, schemeValue(listOf(first))) + pair(V3, schemeValue(listOf(second))))))
    assertEquals("signer_matches_apk", assess(both, first).reason)
  }

  @Test fun certificateHiddenInTheChainDoesNotMatch() {
    val apk = file(apkBytes(signingBlock(pair(V2, schemeValue(listOf(second, first))))))
    assertEquals("signer_differs_from_apk", assess(apk, first).reason)
  }

  @Test fun unreadableInputsAreNeverFindings() {
    val signed = file(apkBytes(signingBlock(pair(V2, schemeValue(listOf(first))))))
    val absent = assess(file(apkBytes(ByteArray(0))), first)
    assertEquals(IntegrityCheckOutcome.UNAVAILABLE, absent.outcome)
    assertEquals("apk_signing_block_absent", absent.reason)
    for (source in listOf(null, "/missing/base.apk", file(ByteArray(10)))) {
      val broken = assess(source, first)
      assertEquals(IntegrityCheckOutcome.ERROR, broken.outcome)
      assertEquals("apk_unreadable", broken.reason)
    }
    val denied = ApkSignerCheck(Packages { throw SecurityException("denied") }, Environment(signed), { false }).assess()
    for (check in listOf(assess(signed), denied)) {
      assertEquals(IntegrityCheckOutcome.ERROR, check.outcome)
      assertEquals("signer_unreadable", check.reason)
    }
  }

  @Test fun mappedBaseApkIsCheckedWhenTheReportedPathIsACopy() {
    fun assess(maps: List<String>?, exists: Boolean = true, mapped: ApkSigners = ApkSigners(listOf("v2"), setOf(digest(second)))) =
      ApkSignerCheck(
        Packages { setOf(digest(first)) }, Environment("/data/user/0/com.example.app/cache/origin.apk", maps), { exists },
        { path -> if (path == BASE) mapped else ApkSigners(listOf("v2", "v3"), setOf(digest(first))) }
      ).assess()
    val redirected = assess(listOf(BASE, BASE))
    assertEquals("signer_differs_from_apk", redirected.reason)
    assertEquals(listOf("v2", "v3"), redirected.evidence["schemes"])
    assertEquals("signer_matches_apk", assess(listOf(BASE), exists = false).reason)
    assertEquals("signer_matches_apk", assess(null).reason)
    assertEquals("signer_matches_apk", assess(listOf(
      "/data/app/~~x==/com.other-y==/base.apk", "/data/user/0/com.example.app/files/base.apk",
      BASE.replace("base.apk", "split_config.en.apk")
    )).reason)
    assertEquals("apk_signing_block_absent", assess(listOf(BASE), mapped = ApkSigners(emptyList(), emptySet())).reason)
  }
}
