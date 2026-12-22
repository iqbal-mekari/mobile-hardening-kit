package com.mekari.mobile_hardening_kit

import java.util.Locale

/** Immutable per-call expectations for explicit integrity reports. */
data class IntegrityBaseline(
  val androidInstallerPackages: Set<String> = emptySet(),
  val androidNativeLibraryDigests: Map<String, String> = emptyMap(),
  val iosBundledImages: Set<String> = emptySet(),
  /** Accepted for parity with the other platforms; Android has no check that uses it. */
  val iosTeamIdentifiers: Set<String> = emptySet()
) {
  internal fun validated(): IntegrityBaseline {
    require(androidInstallerPackages.size <= 16 && androidInstallerPackages.all { PACKAGE_NAME.matches(it) })
    require(androidNativeLibraryDigests.size <= 16)
    val libraries = androidNativeLibraryDigests.map { (id, digest) ->
      require(LIBRARY_ID.matches(id))
      val normalized = digest.replace(":", "")
      require(SHA256.matches(normalized))
      id to normalized.lowercase(Locale.ROOT)
    }.toMap()
    require(iosBundledImages.size <= 256 && iosBundledImages.all {
      it.length <= 512 && it.isNotEmpty() && !it.startsWith('/') && '\\' !in it &&
        it.split('/').none { part -> part.isEmpty() || part == ".." || part == "." }
    })
    require(iosTeamIdentifiers.size <= 8 && iosTeamIdentifiers.all { TEAM_IDENTIFIER.matches(it) })
    return IntegrityBaseline(
      androidInstallerPackages.toSortedSet(), libraries.toSortedMap(), iosBundledImages.toSortedSet(),
      iosTeamIdentifiers.toSortedSet()
    )
  }

  companion object {
    private val PACKAGE_NAME = Regex("[A-Za-z_][A-Za-z0-9_]*(\\.[A-Za-z_][A-Za-z0-9_]*)+")
    private val LIBRARY_ID = Regex("lib/[A-Za-z0-9_-]+/lib(app|flutter)\\.so")
    private val TEAM_IDENTIFIER = Regex("[A-Z0-9]{10}")
    private val SHA256 = Regex("[0-9a-fA-F]{64}")
  }
}

enum class IntegrityCheckOutcome(val wire: String) {
  OBSERVED("observed"), NOT_DETECTED("not_detected"), UNSUPPORTED("unsupported"),
  NOT_CONFIGURED("not_configured"), UNAVAILABLE("unavailable"), ERROR("error")
}

data class IntegrityCheck(
  val id: String,
  val outcome: IntegrityCheckOutcome,
  val reason: String,
  val evidence: Map<String, Any> = emptyMap()
) {
  fun toMap(): Map<String, Any> = mapOf("id" to id, "outcome" to outcome.wire, "reason" to reason, "evidence" to evidence)
}

data class IntegrityReport(
  val observedAt: String,
  val signals: List<HardeningSignal>,
  val checks: List<IntegrityCheck>
) {
  fun toMap(): Map<String, Any> = mapOf(
    "schema" to SCHEMA, "observedAt" to observedAt,
    "signals" to signals.map(HardeningSignal::toMap), "checks" to checks.map(IntegrityCheck::toMap)
  )
  companion object { const val SCHEMA = "mhk/integrity-report@1" }
}
