package com.mekari.mobile_hardening_kit

import android.accessibilityservice.AccessibilityServiceInfo
import android.content.ComponentName
import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageInfo
import android.content.pm.ResolveInfo
import android.content.pm.ServiceInfo
import android.provider.Settings
import android.view.accessibility.AccessibilityManager
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config
import org.robolectric.util.ReflectionHelpers
import org.robolectric.util.ReflectionHelpers.ClassParameter

private const val HOST = "com.example.app"
private const val OTHER = "com.other.helper"

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [33])
class AccessibilityCheckTest {
  private class Evidence(
    val running: List<AccessibilityServiceFacts> = emptyList(),
    val enabled: List<ComponentName> = running.mapNotNull { it.component },
    val system: Boolean? = null,
    val failing: Boolean = false
  ) : AccessibilityEvidence {
    override val hostPackage = HOST
    override fun enabledComponents() = enabled
    override fun runningServices() = if (failing) throw IllegalStateException("dead") else running
    override fun isSystemPackage(name: String) = system
  }

  private fun service(
    name: String? = OTHER, content: Boolean = true, gestures: Boolean = false, tool: Boolean? = false, system: Boolean? = false,
    screenshots: Boolean = false
  ) = AccessibilityServiceFacts(name?.let { ComponentName(it, "$it.Service") }, content, gestures, screenshots, tool, system)

  private fun check(evidence: AccessibilityEvidence, trusted: Set<String> = emptySet()) =
    AccessibilityCheck(evidence).controlRisk(trusted)

  private fun evidence(risky: Int, gestures: Int, content: Int, undescribed: Int, readable: Boolean = true, screenshots: Int = 0) = mapOf(
    "riskyCount" to risky, "gestureCount" to gestures, "windowContentCount" to content, "screenshotCount" to screenshots,
    "toolFlagReadable" to readable, "undescribedCount" to undescribed
  )

  @Test fun serviceThatOnlyTakesScreenshotsIsRisky() {
    val result = check(Evidence(listOf(service(content = false, screenshots = true))))
    assertEquals("controlling_service", result.reason)
    assertEquals(evidence(1, 0, 0, 0, screenshots = 1), result.evidence)
  }

  @Test fun controllingServicesAreCountedWithoutNames() {
    val result = check(Evidence(listOf(
      service(), service("com.other.second", content = true, gestures = true),
      service("com.other.third", content = false, gestures = true)
    )))
    assertEquals(IntegrityCheckOutcome.OBSERVED, result.outcome)
    assertEquals("controlling_service", result.reason)
    assertEquals(evidence(risky = 3, gestures = 2, content = 2, undescribed = 0), result.evidence)
    assertFalse(result.toString().contains("com.other"))
  }

  @Test fun harmlessTrustedSystemToolAndHostServicesAreNotRisky() {
    for (item in listOf(service(content = false), service(HOST), service(tool = true), service(system = true))) {
      val result = check(Evidence(listOf(item)))
      assertEquals(IntegrityCheckOutcome.NOT_DETECTED, result.outcome)
      assertEquals("no_controlling_service", result.reason)
      assertEquals(evidence(0, 0, 0, 0), result.evidence)
    }
    assertEquals("no_controlling_service", check(Evidence(listOf(service())), setOf(OTHER)).reason)
    assertEquals("no_controlling_service", check(Evidence()).reason)
  }

  @Test @Config(sdk = [30]) fun unknownToolFlagAndSystemStateDoNotHideAService() {
    val result = check(Evidence(listOf(service(tool = null, system = null))))
    assertEquals("controlling_service", result.reason)
    assertEquals(false, result.evidence["toolFlagReadable"])
  }

  @Test fun enabledServiceMissingFromTheManagerIsUnavailableNotAFinding() {
    val enabled = listOf(ComponentName(OTHER, "$OTHER.Service"))
    for (system in listOf(null, false)) {
      val result = check(Evidence(enabled = enabled, system = system))
      assertEquals(IntegrityCheckOutcome.UNAVAILABLE, result.outcome)
      assertEquals("service_details_unreadable", result.reason)
      assertEquals(evidence(0, 0, 0, 1), result.evidence)
    }
    assertEquals("no_controlling_service", check(Evidence(enabled = enabled, system = true)).reason)
    assertEquals("no_controlling_service", check(Evidence(enabled = enabled), setOf(OTHER)).reason)
    assertEquals("no_controlling_service", check(Evidence(enabled = listOf(ComponentName(HOST, "S")))).reason)
    val both = check(Evidence(listOf(service("com.other.second")), enabled = enabled))
    assertEquals("controlling_service", both.reason)
    assertEquals(1, both.evidence["undescribedCount"])
  }

  @Test fun unattributedServiceIsUndescribed() {
    val result = check(Evidence(listOf(service(name = null))))
    assertEquals("service_details_unreadable", result.reason)
    assertEquals(evidence(0, 0, 0, 1), result.evidence)
  }

  @Test fun unreadableServicesAreAnError() {
    val result = check(Evidence(failing = true))
    assertEquals(IntegrityCheckOutcome.ERROR, result.outcome)
    assertEquals("services_unreadable", result.reason)
  }

  private val context: Context = RuntimeEnvironment.getApplication()

  private fun serviceInfo(capabilities: Int, flags: Int = 0) = AccessibilityServiceInfo().also { info ->
    ReflectionHelpers.callInstanceMethod<Unit>(
      info, "setCapabilities", ClassParameter.from(Int::class.javaPrimitiveType, capabilities)
    )
    ReflectionHelpers.setField(info, "mResolveInfo", ResolveInfo().also {
      it.serviceInfo = ServiceInfo().also { service ->
        service.packageName = OTHER
        service.name = "$OTHER.Service"
        service.applicationInfo = ApplicationInfo().also { app -> app.flags = flags }
      }
    })
  }

  private fun platform(vararg services: AccessibilityServiceInfo): AndroidAccessibilityEvidence {
    shadowOf(context.getSystemService(AccessibilityManager::class.java))
      .setEnabledAccessibilityServiceList(services.toList())
    return AndroidAccessibilityEvidence(context)
  }

  @Test @Config(sdk = [24, 30, 33, 35]) fun platformServicesAreDescribed() {
    val evidence = platform(
      serviceInfo(AccessibilityServiceInfo.CAPABILITY_CAN_RETRIEVE_WINDOW_CONTENT),
      serviceInfo(AccessibilityServiceInfo.CAPABILITY_CAN_PERFORM_GESTURES, ApplicationInfo.FLAG_UPDATED_SYSTEM_APP),
      AccessibilityServiceInfo()
    )
    val tool = if (android.os.Build.VERSION.SDK_INT >= 31) false else null
    assertEquals(context.packageName, evidence.hostPackage)
    assertEquals(listOf(
      service(content = true, gestures = false, tool = tool, system = false),
      service(content = false, gestures = true, tool = tool, system = true),
      service(name = null, content = false, gestures = false, tool = tool, system = null)
    ), evidence.runningServices())
  }

  @Test fun platformEnabledComponentsIgnoreBlankAndMalformedEntries() {
    fun enabled(value: String?): List<ComponentName> {
      Settings.Secure.putString(context.contentResolver, Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES, value)
      return platform().enabledComponents()
    }
    assertEquals(emptyList<ComponentName>(), enabled(null))
    assertEquals(emptyList<ComponentName>(), enabled(""))
    val expected = ComponentName(OTHER, "$OTHER.Service")
    assertEquals(listOf(expected), enabled("::garbage:$OTHER/.Service:$OTHER/$OTHER.Service"))
  }

  @Test fun platformSystemStateIsUnknownForInvisiblePackages() {
    val packages = shadowOf(context.packageManager)
    for ((name, flags) in listOf("com.sys.one" to ApplicationInfo.FLAG_SYSTEM, "com.user.one" to 0)) {
      packages.installPackage(PackageInfo().also {
        it.packageName = name
        it.applicationInfo = ApplicationInfo().also { app -> app.packageName = name; app.flags = flags }
      })
    }
    val evidence = platform()
    assertTrue(evidence.isSystemPackage("com.sys.one")!!)
    assertFalse(evidence.isSystemPackage("com.user.one")!!)
    assertNull(evidence.isSystemPackage("com.absent.one"))
  }
}
