package com.mekari.mobile_hardening_kit

import android.os.Build
import java.io.RandomAccessFile
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.MessageDigest

/** Signer certificates found in an APK Signing Block. [schemes] is empty when the APK has no such signatures. */
internal class ApkSigners(val schemes: List<String>, val certificateSha256s: Set<String>)

/**
 * Reads the signer certificates of the v2, v3 and v3.1 schemes. It does not verify any signature or digest: the
 * result says which certificates the file carries, not that they signed it.
 *
 * The file is treated as hostile. Every length is checked against its container before use, only the three known
 * schemes are loaded, and each is limited to [MAX_SCHEME_BYTES]. Anything malformed throws.
 */
internal object ApkSigningBlock {
  private const val EOCD_BYTES = 22
  private const val EOCD_SIGNATURE = 0x06054b50
  private const val ZIP64_LOCATOR_BYTES = 20
  private const val ZIP64_LOCATOR_SIGNATURE = 0x07064b50
  private const val MAX_COMMENT_BYTES = 0xffff
  private const val FOOTER_BYTES = 24
  private const val SIZE_FIELD_BYTES = 8
  private const val PAIR_HEADER_BYTES = 12
  private const val MAX_PAIRS = 1024
  private const val MAX_SCHEME_BYTES = 1024 * 1024
  private const val MAX_SIGNERS = 16
  private val MAGIC = "APK Sig Block 42".toByteArray(Charsets.US_ASCII)
  private val SCHEMES = mapOf(0x7109871a to "v2", 0xf05368c0.toInt() to "v3", 0x1b93ad61 to "v3.1")

  fun read(path: String): ApkSigners = RandomAccessFile(path, "r").use { apk ->
    val directory = centralDirectoryOffset(apk)
    val values = schemeValues(apk, directory)
    ApkSigners(SCHEMES.values.filter(values::containsKey), values.values.flatMap(::signerDigests).toSet())
  }

  private fun centralDirectoryOffset(apk: RandomAccessFile): Long {
    val tailBytes = minOf(apk.length(), (ZIP64_LOCATOR_BYTES + EOCD_BYTES + MAX_COMMENT_BYTES).toLong()).toInt()
    val tailStart = apk.length() - tailBytes
    val tail = apk.read(tailStart, tailBytes)
    val eocd = (tailBytes - EOCD_BYTES downTo 0).firstOrNull {
      tail.getInt(it) == EOCD_SIGNATURE &&
        (tail.getShort(it + 20).toInt() and 0xffff) == tailBytes - EOCD_BYTES - it
    } ?: malformed("no end of central directory")
    if (eocd >= ZIP64_LOCATOR_BYTES && tail.getInt(eocd - ZIP64_LOCATOR_BYTES) == ZIP64_LOCATOR_SIGNATURE) {
      malformed("zip64")
    }
    val size = tail.getInt(eocd + 12).toLong() and 0xffffffffL
    val offset = tail.getInt(eocd + 16).toLong() and 0xffffffffL
    if (offset + size != tailStart + eocd) malformed("central directory range")
    return offset
  }

  /** Scheme name to raw value. The platform uses the first pair of an ID, so later duplicates are ignored. */
  private fun schemeValues(apk: RandomAccessFile, directory: Long): Map<String, ByteBuffer> {
    if (directory < SIZE_FIELD_BYTES + FOOTER_BYTES) return emptyMap()
    val footer = apk.read(directory - FOOTER_BYTES, FOOTER_BYTES)
    val magic = ByteArray(MAGIC.size).also { footer.position(SIZE_FIELD_BYTES); footer.get(it) }
    if (!magic.contentEquals(MAGIC)) return emptyMap()
    val size = footer.getLong(0)
    if (size !in FOOTER_BYTES..directory - SIZE_FIELD_BYTES) malformed("block size")
    val start = directory - size - SIZE_FIELD_BYTES
    if (apk.read(start, SIZE_FIELD_BYTES).getLong(0) != size) malformed("block sizes differ")

    val values = mutableMapOf<String, ByteBuffer>()
    val end = directory - FOOTER_BYTES
    var position = start + SIZE_FIELD_BYTES
    var pairs = 0
    while (position < end) {
      if (++pairs > MAX_PAIRS || end - position < PAIR_HEADER_BYTES) malformed("pairs")
      val header = apk.read(position, PAIR_HEADER_BYTES)
      val length = header.getLong(0)
      if (length !in 4..end - position - SIZE_FIELD_BYTES) malformed("pair length")
      val scheme = SCHEMES[header.getInt(SIZE_FIELD_BYTES)]
      if (scheme != null && scheme !in values) {
        if (length > MAX_SCHEME_BYTES) malformed("scheme size")
        values[scheme] = apk.read(position + PAIR_HEADER_BYTES, (length - 4).toInt())
      }
      position += SIZE_FIELD_BYTES + length
    }
    return values
  }

  /**
   * The layout up to the certificates is the same in v2, v3 and v3.1. Only the first certificate of each signer
   * counts: it is the one that PackageManager reports, and the rest are its chain.
   */
  private fun signerDigests(value: ByteBuffer): List<String> {
    val signers = value.prefixed()
    val digests = mutableListOf<String>()
    while (signers.hasRemaining()) {
      if (digests.size == MAX_SIGNERS) malformed("signer count")
      val signedData = signers.prefixed().prefixed()
      signedData.prefixed() // Content digests.
      val certificate = signedData.prefixed().prefixed()
      if (!certificate.hasRemaining()) malformed("empty certificate")
      digests += MessageDigest.getInstance("SHA-256").apply { update(certificate) }.digest().toHex()
    }
    if (digests.isEmpty()) malformed("no signers")
    return digests
  }

  /** Consumes one block that starts with its own uint32 length. */
  private fun ByteBuffer.prefixed(): ByteBuffer {
    val length = getInt()
    if (length !in 0..remaining()) malformed("length prefix")
    val block = slice().order(ByteOrder.LITTLE_ENDIAN)
    block.limit(length)
    position(position() + length)
    return block
  }

  private fun RandomAccessFile.read(offset: Long, length: Int): ByteBuffer {
    val bytes = ByteArray(length)
    seek(offset)
    readFully(bytes)
    return ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN)
  }

  private fun malformed(what: String): Nothing = throw IllegalStateException("malformed APK: $what")
}

/**
 * Report-only heuristic: PackageManager must not name a signer that the installed base APK does not carry.
 * Repackaging tools that return the original certificate from PackageManager leave their own in the file.
 *
 * It needs no baseline, and says nothing about whether the signer is the expected one. A tool that also redirects
 * file reads to an original APK, or adds the original certificate to the signing block, evades it.
 */
internal class ApkSignerCheck(
  private val packages: PackageEvidence,
  private val environment: AppEnvironment,
  private val exists: (String) -> Boolean,
  private val read: (String) -> ApkSigners = ApkSigningBlock::read
) {
  fun assess(): IntegrityCheck {
    val current = runCatching { packages.signingDigests() }.getOrDefault(emptySet())
    if (current.isEmpty()) return IntegrityCheck(ID, IntegrityCheckOutcome.ERROR, "signer_unreadable")
    val files = try { baseApks().map(read) } catch (_: Exception) {
      return IntegrityCheck(ID, IntegrityCheckOutcome.ERROR, "apk_unreadable")
    }
    // Below Android 9 the platform knows only v1 and v2, so a v3 block does not describe the signer it reports.
    val signed = files.filter { if (Build.VERSION.SDK_INT >= 28) it.schemes.isNotEmpty() else "v2" in it.schemes }
    val evidence = mapOf("checkedCount" to current.size, "schemes" to signed.flatMap { it.schemes }.distinct())
    val consistent = signed.all { apk -> current.all { it.lowercase() in apk.certificateSha256s } }
    return when {
      !consistent -> IntegrityCheck(ID, IntegrityCheckOutcome.OBSERVED, "signer_differs_from_apk", evidence)
      // One APK that cannot be compared is enough: the other can be a copy of the original.
      signed.size < files.size -> IntegrityCheck(ID, IntegrityCheckOutcome.UNAVAILABLE, "apk_signing_block_absent")
      else -> IntegrityCheck(ID, IntegrityCheckOutcome.NOT_DETECTED, "signer_matches_apk", evidence)
    }
  }

  /**
   * The reported base APK, plus the one this process has mapped when the paths differ: some repackaging tools
   * point `sourceDir` at a copy of the original APK.
   */
  private fun baseApks(): List<String> {
    val reported = checkNotNull(environment.applicationInfo().sourceDir) { "no source directory" }
    val mapped = runCatching { environment.mappings() }.getOrDefault(emptyList()).map { it.path }.distinct().filter {
      it.endsWith("/base.apk") && installOwner(it) == environment.packageName && exists(it)
    }
    return (listOf(reported) + mapped).distinct()
  }

  companion object { const val ID = "android.signer.apk_consistent" }
}
