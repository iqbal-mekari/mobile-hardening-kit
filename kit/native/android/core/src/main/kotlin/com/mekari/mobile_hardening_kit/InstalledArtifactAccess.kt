package com.mekari.mobile_hardening_kit

import android.annotation.SuppressLint
import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import java.security.MessageDigest
import java.util.zip.ZipFile
/** Narrow seam for package provenance and installed artifact reads. */
internal interface PackageEvidence {
  fun signingDigests(): Set<String>
  fun installerPackage(): String?
  fun managerPackages(): Set<String>
}

internal class AndroidPackageEvidence(private val context: Context) : PackageEvidence {
  @SuppressLint("PackageManagerGetSignatures")
  @Suppress("DEPRECATION")
  override fun signingDigests(): Set<String> {
    val pm = context.packageManager
    val info = if (Build.VERSION.SDK_INT >= 28) pm.getPackageInfo(context.packageName, PackageManager.GET_SIGNING_CERTIFICATES)
      else pm.getPackageInfo(context.packageName, PackageManager.GET_SIGNATURES)
    val signatures = if (Build.VERSION.SDK_INT >= 28) info.signingInfo?.apkContentsSigners
      else info.signatures
    return signatures.orEmpty().map { MessageDigest.getInstance("SHA-256").digest(it.toByteArray()).toHex() }.toSet()
  }
  override fun managerPackages(): Set<String> = KNOWN_MANAGERS.filterTo(linkedSetOf()) { name ->
    try { context.packageManager.getPackageInfo(name, 0); true } catch (_: Exception) { false }
  }
  private companion object { val KNOWN_MANAGERS = listOf("com.topjohnwu.magisk", "me.weishu.kernelsu", "me.bmax.apatch") }
  override fun installerPackage(): String? {
    if (Build.VERSION.SDK_INT < 30) return null
    return context.packageManager.getInstallSourceInfo(context.packageName).installingPackageName
  }
}

internal interface InstalledArtifactAccess {
  fun assess(expected: Map<String, String>): LibraryAssessment
}

internal data class LibraryAssessment(val outcome: IntegrityCheckOutcome, val reason: String, val checked: Int, val mismatches: Int, val unavailable: Int, val failures: Int, val entries: List<Map<String, Any>>)

internal class ApkInstalledArtifactAccess(
  private val context: Context,
  private val maxEntryBytes: Long = MAX_ENTRY_BYTES,
  private val maxTotalBytes: Long = MAX_TOTAL_BYTES
) : InstalledArtifactAccess {
  override fun assess(expected: Map<String, String>): LibraryAssessment {
    var checked = 0; var mismatches = 0; var missing = 0; var failures = 0; var total = 0L
    val entryResults = mutableListOf<Map<String, Any>>()
    val app = context.applicationInfo
    val apks = listOfNotNull(app.sourceDir) + app.splitSourceDirs.orEmpty()
    val seen = mutableSetOf<String>()
    val buffer = ByteArray(32 * 1024)
    for ((id, digest) in expected) {
      var found = false
      try {
        for (apk in apks) {
          ZipFile(apk).use { zip ->
            val entries = zip.entries()
            var duplicates = 0
            while (entries.hasMoreElements()) if (entries.nextElement().name == id) duplicates++
            if (duplicates > 1) throw IllegalStateException("duplicate_library_entry")
            val entry = zip.getEntry(id) ?: return@use
            if (!seen.add(id)) throw IllegalStateException("duplicate_library_entry")
            found = true
            if (entry.size > maxEntryBytes || total + entry.size > maxTotalBytes) throw IllegalStateException("library_budget_exceeded")
            val md = MessageDigest.getInstance("SHA-256")
            zip.getInputStream(entry).use { input ->
              var size = 0L
              while (true) {
                if (Thread.currentThread().isInterrupted) throw InterruptedException("report_cancelled")
                val n = input.read(buffer); if (n < 0) break
                size += n
                total += n
                if (size > maxEntryBytes || total > maxTotalBytes) throw IllegalStateException("library_budget_exceeded")
                md.update(buffer, 0, n)
              }
            }
            checked++
            val match = md.digest().toHex().equals(digest, true)
            if (!match) mismatches++
            entryResults += mapOf("id" to id, "outcome" to if (match) "not_detected" else "observed")
          }
        }
        if (!found) { missing++; entryResults += mapOf("id" to id, "outcome" to "unavailable") }
      } catch (e: InterruptedException) { throw e }
      catch (e: Exception) { failures++; entryResults += mapOf("id" to id, "outcome" to "error", "reason" to (e.message ?: "library_read_error")) }
    }
    val outcome = when { failures > 0 -> IntegrityCheckOutcome.ERROR; mismatches > 0 -> IntegrityCheckOutcome.OBSERVED; missing > 0 -> IntegrityCheckOutcome.UNAVAILABLE; else -> IntegrityCheckOutcome.NOT_DETECTED }
    val reason = when (outcome) { IntegrityCheckOutcome.ERROR -> "library_read_error"; IntegrityCheckOutcome.OBSERVED -> "library_digest_mismatch"; IntegrityCheckOutcome.UNAVAILABLE -> "library_entry_missing"; else -> "all_match" }
    return LibraryAssessment(outcome, reason, checked, mismatches, missing, failures, entryResults.take(16))
  }
  private companion object { const val MAX_ENTRY_BYTES = 512L * 1024 * 1024; const val MAX_TOTAL_BYTES = 1024L * 1024 * 1024 }
}

internal fun ByteArray.toHex(): String = joinToString("") { "%02x".format(it) }
