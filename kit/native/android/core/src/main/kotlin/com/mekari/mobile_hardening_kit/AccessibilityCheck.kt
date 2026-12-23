package com.mekari.mobile_hardening_kit

import android.accessibilityservice.AccessibilityServiceInfo
import android.content.ComponentName
import android.content.Context
import android.content.pm.ApplicationInfo
import android.os.Build
import android.provider.Settings
import android.view.accessibility.AccessibilityManager

/** What the platform says about one running accessibility service. Null means the platform does not say. */
internal data class AccessibilityServiceFacts(
  val component: ComponentName?,
  val retrievesWindowContent: Boolean,
  val performsGestures: Boolean,
  val takesScreenshots: Boolean,
  val accessibilityTool: Boolean?,
  val systemApp: Boolean?
)

/** Reads accessibility service state; replaceable in tests. */
internal interface AccessibilityEvidence {
  val hostPackage: String
  /** Services enabled in secure settings, running or not. */
  fun enabledComponents(): List<ComponentName>
  /** Services that the accessibility manager reports as running. */
  fun runningServices(): List<AccessibilityServiceFacts>
  /** Null when the package is not visible to this app. */
  fun isSystemPackage(name: String): Boolean?
}

internal class AndroidAccessibilityEvidence(private val context: Context) : AccessibilityEvidence {
  override val hostPackage: String get() = context.packageName

  override fun enabledComponents(): List<ComponentName> =
    Settings.Secure.getString(context.contentResolver, Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES)
      ?.split(':').orEmpty().mapNotNull(ComponentName::unflattenFromString).distinct()

  override fun runningServices(): List<AccessibilityServiceFacts> {
    val manager = checkNotNull(context.getSystemService(AccessibilityManager::class.java)) { "no accessibility service" }
    return manager.getEnabledAccessibilityServiceList(AccessibilityServiceInfo.FEEDBACK_ALL_MASK).map(::facts)
  }

  private fun facts(info: AccessibilityServiceInfo): AccessibilityServiceFacts {
    val service = info.resolveInfo?.serviceInfo
    return AccessibilityServiceFacts(
      component = service?.let { ComponentName(it.packageName, it.name) }
        ?: runCatching { info.id }.getOrNull()?.let(ComponentName::unflattenFromString), // getId() can throw.
      retrievesWindowContent =
        info.capabilities and AccessibilityServiceInfo.CAPABILITY_CAN_RETRIEVE_WINDOW_CONTENT != 0,
      performsGestures = info.capabilities and AccessibilityServiceInfo.CAPABILITY_CAN_PERFORM_GESTURES != 0,
      takesScreenshots = Build.VERSION.SDK_INT >= 30 &&
        info.capabilities and AccessibilityServiceInfo.CAPABILITY_CAN_TAKE_SCREENSHOT != 0,
      accessibilityTool = if (Build.VERSION.SDK_INT >= 31) info.isAccessibilityTool else null,
      systemApp = service?.applicationInfo?.isSystemApp()
    )
  }

  override fun isSystemPackage(name: String): Boolean? = context.isSystemPackage(name)
}

internal fun ApplicationInfo.isSystemApp(): Boolean =
  flags and (ApplicationInfo.FLAG_SYSTEM or ApplicationInfo.FLAG_UPDATED_SYSTEM_APP) != 0

/** Null when [name] is not installed or not visible to this app. */
internal fun Context.isSystemPackage(name: String): Boolean? =
  runCatching { packageManager.getApplicationInfo(name, 0).isSystemApp() }.getOrNull()

/** Report-only heuristic: does a third-party accessibility service have the means to read or operate this app? */
internal class AccessibilityCheck(private val evidence: AccessibilityEvidence) {
  /**
   * A running service is risky when it is not the host app, trusted, a system app or a declared accessibility tool,
   * and it can read window content, perform gestures or take screenshots. The accessibility-tool flag is self-declared, so a
   * malicious service can set it. Password managers and automation apps legitimately match; list accepted ones in
   * [trusted].
   *
   * Services that are enabled in settings but missing from the manager list give `unavailable`, not `observed`.
   * The manager lists only services that are bound, and none while UiAutomation runs, so a service that is starting
   * or has crashed looks the same as one hidden by a hook.
   */
  fun controlRisk(trusted: Set<String>): IntegrityCheck = try {
    fun external(component: ComponentName) =
      component.packageName != evidence.hostPackage && component.packageName !in trusted
    val enabled = evidence.enabledComponents()
    val running = evidence.runningServices()
    val risky = running.filter {
      it.component != null && external(it.component) && it.accessibilityTool != true && it.systemApp != true &&
        (it.retrievesWindowContent || it.performsGestures || it.takesScreenshots)
    }
    val described = running.mapNotNull { it.component }.toSet()
    val undescribed = running.count { it.component == null } + enabled.count {
      external(it) && it !in described && evidence.isSystemPackage(it.packageName) != true
    }
    val (outcome, reason) = when {
      risky.isNotEmpty() -> IntegrityCheckOutcome.OBSERVED to "controlling_service"
      undescribed > 0 -> IntegrityCheckOutcome.UNAVAILABLE to "service_details_unreadable"
      else -> IntegrityCheckOutcome.NOT_DETECTED to "no_controlling_service"
    }
    IntegrityCheck(ID, outcome, reason, mapOf(
      "riskyCount" to risky.size,
      "gestureCount" to risky.count { it.performsGestures },
      "windowContentCount" to risky.count { it.retrievesWindowContent },
      "screenshotCount" to risky.count { it.takesScreenshots },
      "toolFlagReadable" to (Build.VERSION.SDK_INT >= 31),
      "undescribedCount" to undescribed
    ))
  } catch (_: Exception) {
    IntegrityCheck(ID, IntegrityCheckOutcome.ERROR, "services_unreadable")
  }

  companion object { const val ID = "android.accessibility.control_risk" }
}
