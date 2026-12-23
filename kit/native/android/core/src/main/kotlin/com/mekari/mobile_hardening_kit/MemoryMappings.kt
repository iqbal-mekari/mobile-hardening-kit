package com.mekari.mobile_hardening_kit

/** One row of `/proc/self/maps`. [path] is empty for anonymous memory. */
internal class Mapping(val perms: String, val path: String)

/** Reads this process's memory mappings; throws when the file is unreadable. */
internal fun FileAccess.mappings(): List<Mapping> = readLines("/proc/self/maps").mapNotNull { row ->
  val columns = row.trim().split(COLUMN_GAP, limit = 6)
  if (columns.size < 2) null else Mapping(columns[1], columns.getOrElse(5) { "" }.removeSuffix(" (deleted)"))
}

private val COLUMN_GAP = Regex("\\s+")
private const val VOLUME = "^(?:/data|/mnt/expand/[^/]+)"
// Android 11+ nests the install directory in a random "~~x==" one. A package name never contains '-'.
private val INSTALL_PATH = Regex("$VOLUME/app/(?:~~[^/]+/)?([A-Za-z0-9_]+(?:\\.[A-Za-z0-9_]+)+)(?:-[^/]*)?/.+")
private val DATA_PATH = Regex("$VOLUME/(?:data|user(?:_de)?/[0-9]+)/([A-Za-z0-9_]+(?:\\.[A-Za-z0-9_]+)+)/.+")

/** The package whose install directory contains [path], or null when it is not in one. */
internal fun installOwner(path: String): String? = INSTALL_PATH.matchEntire(path)?.groupValues?.get(1)

private fun dataOwner(path: String): String? = DATA_PATH.matchEntire(path)?.groupValues?.get(1)

private val COMPILED_CODE = setOf("dex", "odex", "vdex", "oat", "jar")

/** ART's name for the memory that holds a compressed dex file which it runs straight from an APK. */
private const val EXTRACTED_DEX = " extracted in memory from "

/**
 * The file whose code this mapping holds, or null when it holds none: an executable mapping, a dex container, a
 * dex file that ART extracted from an APK, or a private `.apk` mapping.
 *
 * A shared `.apk` mapping is ignored. Android maps an APK shared to read its resources, so any app that shows
 * another app's icon or label has one; ART maps an uncompressed dex file privately.
 */
private fun Mapping.codeSource(): String? = when {
  EXTRACTED_DEX in path -> path.substringAfter(EXTRACTED_DEX)
  perms.getOrNull(2) == 'x' || path.substringAfterLast('.', "") in COMPILED_CODE -> path
  perms.getOrNull(3) == 'p' && path.endsWith(".apk") -> path
  else -> null
}

/** Packages whose code other apps load by design: WebView, Trichrome, Play services, updatable GPU drivers, HMS. */
private val SHARED_CODE_PREFIXES =
  listOf("com.google.android.", "com.android.", "com.google.ar.", "com.huawei.hms", "com.huawei.hwid")
private val SHARED_CODE_TERMS = listOf("webview", "chromium", "trichrome", "gpudriver")

private fun providesSharedCode(name: String) =
  SHARED_CODE_PREFIXES.any(name::startsWith) || SHARED_CODE_TERMS.any { name.contains(it, ignoreCase = true) }

/**
 * Whether code that belongs to another app is mapped into this process. Known shared-code providers, declared
 * shared libraries and system packages are ignored, so a host that imitates one of those is missed. So is a dex
 * file loaded from a memory buffer, because its mapping does not name a source, and a compressed dex file that a
 * debuggable host runs straight from its APK on devices that leave extracted memory unnamed (seen on Android 14
 * and 16).
 */
internal fun hasForeignCode(
  mappings: List<Mapping>,
  packageName: String,
  sharedLibraries: List<String>,
  isSystemPackage: (String) -> Boolean?
): Boolean {
  val declared = sharedLibraries.mapNotNull(::installOwner)
  return mappings.asSequence().mapNotNull { it.codeSource() }
    .mapNotNull { installOwner(it) ?: dataOwner(it) }
    .distinct()
    .any { it != packageName && it !in declared && !providesSharedCode(it) && isSystemPackage(it) != true }
}
