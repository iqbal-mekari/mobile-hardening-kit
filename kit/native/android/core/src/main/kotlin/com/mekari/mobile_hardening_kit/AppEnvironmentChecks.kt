package com.mekari.mobile_hardening_kit

import android.annotation.SuppressLint
import android.app.Application
import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.os.Build
import android.os.Process
import android.os.UserManager

/** Facts about the running app's own install and process; replaceable in tests. */
internal interface AppEnvironment {
  val packageName: String
  fun uid(): Int
  fun applicationInfo(): ApplicationInfo
  fun packagesForUid(uid: Int): List<String>?
  fun processName(): String?
  /** Process names declared by this app's manifest components. */
  fun componentProcessNames(): Set<String>
  /** Null when the platform cannot say (below API 30, or no user service). */
  fun isManagedProfile(): Boolean?
  /** This process's memory mappings. */
  fun mappings(): List<Mapping>
  /** Null when the package is not visible to this app. */
  fun isSystemPackage(name: String): Boolean?
}

internal class AndroidAppEnvironment(private val context: Context, private val files: FileAccess) : AppEnvironment {
  override val packageName: String get() = context.packageName
  override fun uid(): Int = Process.myUid()
  override fun applicationInfo(): ApplicationInfo = context.applicationInfo
  override fun packagesForUid(uid: Int): List<String>? = context.packageManager.getPackagesForUid(uid)?.toList()

  override fun processName(): String? {
    val name = if (Build.VERSION.SDK_INT >= 28) Application.getProcessName()
      else files.readLines("/proc/self/cmdline").firstOrNull()?.substringBefore('\u0000')?.trim()
    return name?.takeIf(String::isNotEmpty)
  }

  @Suppress("DEPRECATION")
  override fun componentProcessNames(): Set<String> {
    val info = context.packageManager.getPackageInfo(
      context.packageName,
      PackageManager.GET_ACTIVITIES or PackageManager.GET_SERVICES or PackageManager.GET_RECEIVERS or
        PackageManager.GET_PROVIDERS or PackageManager.MATCH_DISABLED_COMPONENTS or
        PackageManager.MATCH_DIRECT_BOOT_AWARE or PackageManager.MATCH_DIRECT_BOOT_UNAWARE
    )
    val components = listOf(info.activities, info.services, info.receivers, info.providers)
    return components.flatMap { it.orEmpty().asList() }.mapNotNull { it.processName }.toSet()
  }

  override fun isManagedProfile(): Boolean? =
    if (Build.VERSION.SDK_INT >= 30) context.getSystemService(UserManager::class.java)?.isManagedProfile else null

  override fun mappings(): List<Mapping> = files.mappings()
  override fun isSystemPackage(name: String): Boolean? = context.isSystemPackage(name)
}

/** Report-only heuristics about how and where the app is running. */
internal class AppEnvironmentChecks(private val environment: AppEnvironment) {
  /**
   * Whether the running app has `FLAG_DEBUGGABLE`. A tool can attach to a debuggable app over JDWP and detach
   * again, which a connected-debugger check misses. Debug builds legitimately report `observed`.
   */
  fun debuggable(): IntegrityCheck = try {
    if (environment.applicationInfo().flags and ApplicationInfo.FLAG_DEBUGGABLE != 0) {
      IntegrityCheck(DEBUGGABLE_ID, IntegrityCheckOutcome.OBSERVED, "debuggable_flag_set")
    } else {
      IntegrityCheck(DEBUGGABLE_ID, IntegrityCheckOutcome.NOT_DETECTED, "debuggable_flag_clear")
    }
  } catch (_: Exception) {
    IntegrityCheck(DEBUGGABLE_ID, IntegrityCheckOutcome.ERROR, "application_info_unreadable")
  }

  /**
   * Looks for signs of an app-cloning host process. Two or more indicators are needed for `observed`; a single
   * one is listed but not reported as a finding. A host that virtualizes these values can evade the check.
   */
  fun virtualHost(): IntegrityCheck {
    val results = listOf(
      "data_dir" to read(::dataDirUnexpected),
      "uid_ownership" to read(::uidNotOwned),
      "process_name" to read(::processNameUnexpected),
      "foreign_code" to read(::foreignCodeMapped)
    )
    val indicators = results.filter { it.second == true }.map { it.first }
    val unreadable = results.filter { it.second == null }.map { it.first }
    val evidence = mutableMapOf<String, Any>("indicators" to indicators)
    if (unreadable.isNotEmpty()) evidence["unreadable"] = unreadable
    val (outcome, reason) = when {
      indicators.size >= 2 -> IntegrityCheckOutcome.OBSERVED to "sandbox_mismatch"
      unreadable.isNotEmpty() -> IntegrityCheckOutcome.UNAVAILABLE to "sandbox_inputs_unreadable"
      indicators.isEmpty() -> IntegrityCheckOutcome.NOT_DETECTED to "sandbox_consistent"
      else -> IntegrityCheckOutcome.NOT_DETECTED to "single_weak_indicator"
    }
    return IntegrityCheck(VIRTUAL_HOST_ID, outcome, reason, evidence)
  }

  /**
   * Whether the app runs in a work profile or a non-primary Android user. This is context, not risk: work
   * profiles, secondary users and vendor app-clone or secure-folder features are all legitimate.
   *
   * The managed-profile state is readable from API 30; `managedProfileReadable` is false otherwise.
   */
  fun secondaryProfile(): IntegrityCheck = try {
    val managed = runCatching { environment.isManagedProfile() }.getOrNull()
    val indicators = listOfNotNull(
      "managed_profile".takeIf { managed == true },
      "secondary_user".takeIf { userId() != 0 }
    )
    val evidence = mapOf("indicators" to indicators, "managedProfileReadable" to (managed != null))
    if (indicators.isEmpty()) {
      IntegrityCheck(SECONDARY_PROFILE_ID, IntegrityCheckOutcome.NOT_DETECTED, "primary_profile", evidence)
    } else {
      IntegrityCheck(SECONDARY_PROFILE_ID, IntegrityCheckOutcome.OBSERVED, "non_primary_profile", evidence)
    }
  } catch (_: Exception) {
    IntegrityCheck(SECONDARY_PROFILE_ID, IntegrityCheckOutcome.ERROR, "profile_unreadable")
  }

  private fun userId(): Int = environment.uid() / PER_USER_RANGE

  private fun read(indicator: () -> Boolean?): Boolean? = runCatching(indicator).getOrNull()

  // The literal paths are what is being verified, not paths used for file access.
  @SuppressLint("SdCardPath")
  private fun dataDirUnexpected(): Boolean? {
    val dataDir = environment.applicationInfo().dataDir ?: return null
    val user = userId()
    val pkg = environment.packageName
    if (dataDir == "/data/data/$pkg" || dataDir == "/data/user/$user/$pkg" || dataDir == "/data/user_de/$user/$pkg") {
      return false
    }
    // Adopted storage.
    return !Regex("/mnt/expand/[0-9A-Za-z-]+/user(_de)?/$user/${Regex.escape(pkg)}").matches(dataDir)
  }

  private fun uidNotOwned(): Boolean? =
    environment.packagesForUid(environment.uid())?.takeIf { it.isNotEmpty() }?.let { environment.packageName !in it }

  private fun processNameUnexpected(): Boolean? {
    val name = environment.processName() ?: return null
    val pkg = environment.packageName
    if (name == pkg || name.startsWith("$pkg:")) return false
    // A custom android:process on the application or a component is legitimate.
    return name != environment.applicationInfo().processName && name !in environment.componentProcessNames()
  }

  private fun foreignCodeMapped(): Boolean? = environment.mappings().takeIf { it.isNotEmpty() }?.let {
    hasForeignCode(
      it, environment.packageName, environment.applicationInfo().sharedLibraryFiles.orEmpty().filterNotNull(),
      environment::isSystemPackage
    )
  }

  companion object {
    const val DEBUGGABLE_ID = "android.debuggable"
    const val VIRTUAL_HOST_ID = "android.app.virtual_host"
    const val SECONDARY_PROFILE_ID = "android.app.secondary_profile"
    private const val PER_USER_RANGE = 100_000
  }
}
