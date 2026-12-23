package com.mekari.mobile_hardening_kit

import android.content.Context
import android.content.pm.ActivityInfo
import android.content.pm.ApplicationInfo
import android.content.pm.ServiceInfo
import android.os.UserManager
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config

private const val PKG = "com.example.app"

private class FakeAppEnvironment(
  private val uid: Int = 10_123,
  private val dataDir: String? = "/data/user/${uid / 100_000}/$PKG",
  private val flags: Int = 0,
  private val owned: List<String>? = listOf(PKG),
  private val process: String? = PKG,
  private val appProcess: String = PKG,
  private val components: Set<String> = emptySet(),
  private val managed: Boolean? = false,
  private val maps: List<Mapping> = listOf(Mapping("r-xp", "/data/app/$PKG-1/lib/arm64/libapp.so")),
  private val libraries: Array<String>? = null,
  private val failing: Set<String> = emptySet()
) : AppEnvironment {
  override val packageName = PKG
  private fun <T> value(name: String, value: T): T =
    if (name in failing) throw SecurityException(name) else value
  override fun uid() = value("uid", uid)
  override fun applicationInfo() = value("applicationInfo", ApplicationInfo().also {
    it.dataDir = dataDir
    it.flags = flags
    it.processName = appProcess
    it.sharedLibraryFiles = libraries
  })
  override fun packagesForUid(uid: Int) = value("packages", owned)
  override fun processName() = value("process", process)
  override fun componentProcessNames() = value("components", components)
  override fun isManagedProfile() = value("managed", managed)
  override fun mappings() = value("maps", maps)
  override fun isSystemPackage(name: String): Boolean? = name == "com.vendor.system"
}

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [33])
class AppEnvironmentChecksTest {
  private fun virtualHost(environment: AppEnvironment) = AppEnvironmentChecks(environment).virtualHost()
  private fun profile(environment: AppEnvironment) = AppEnvironmentChecks(environment).secondaryProfile()

  @Test fun debuggableFlagDecidesTheOutcome() {
    val set = AppEnvironmentChecks(FakeAppEnvironment(flags = ApplicationInfo.FLAG_DEBUGGABLE)).debuggable()
    assertEquals(IntegrityCheckOutcome.OBSERVED, set.outcome)
    assertEquals("debuggable_flag_set", set.reason)
    val clear = AppEnvironmentChecks(FakeAppEnvironment(flags = ApplicationInfo.FLAG_SYSTEM)).debuggable()
    assertEquals(IntegrityCheckOutcome.NOT_DETECTED, clear.outcome)
    assertEquals("debuggable_flag_clear", clear.reason)
    val broken = AppEnvironmentChecks(FakeAppEnvironment(failing = setOf("applicationInfo"))).debuggable()
    assertEquals(IntegrityCheckOutcome.ERROR, broken.outcome)
    assertEquals("application_info_unreadable", broken.reason)
  }

  @Test fun legitimateDataDirectoriesDoNotFire() {
    val secondary = 10 * 100_000 + 10_123
    val cases = listOf(
      10_123 to "/data/user/0/$PKG",
      10_123 to "/data/data/$PKG",
      10_123 to "/data/user_de/0/$PKG",
      secondary to "/data/user/10/$PKG",
      secondary to "/data/data/$PKG",
      secondary to "/data/user_de/10/$PKG",
      10_123 to "/mnt/expand/57f8f4bc-abf4-655f-bf67-946fc0f9f25b/user/0/$PKG",
      secondary to "/mnt/expand/57f8f4bc-abf4-655f-bf67-946fc0f9f25b/user_de/10/$PKG"
    )
    for ((uid, dataDir) in cases) {
      val check = virtualHost(FakeAppEnvironment(uid = uid, dataDir = dataDir))
      assertEquals(dataDir, "sandbox_consistent", check.reason)
      assertEquals(IntegrityCheckOutcome.NOT_DETECTED, check.outcome)
      assertEquals(mapOf("indicators" to emptyList<String>()), check.evidence)
    }
  }

  @Test fun unexpectedDataDirectoryAloneIsAWeakIndicator() {
    for (dataDir in listOf(
      "/data/user/0/com.host/virtual/data/user/0/$PKG",
      "/data/user/10/$PKG",
      "/data/data/${PKG}x",
      "/mnt/expand/a/b/user/0/$PKG"
    )) {
      val check = virtualHost(FakeAppEnvironment(dataDir = dataDir))
      assertEquals(dataDir, "single_weak_indicator", check.reason)
      assertEquals(IntegrityCheckOutcome.NOT_DETECTED, check.outcome)
      assertEquals(listOf("data_dir"), check.evidence["indicators"])
    }
  }

  @Test fun twoOrMoreIndicatorsAreObservedWithoutLeakingValues() {
    val check = virtualHost(FakeAppEnvironment(
      dataDir = "/data/data/com.other.host/v/$PKG", owned = listOf("com.other.host"), process = "com.other.host:p0"
    ))
    assertEquals(IntegrityCheckOutcome.OBSERVED, check.outcome)
    assertEquals("sandbox_mismatch", check.reason)
    assertEquals(mapOf("indicators" to listOf("data_dir", "uid_ownership", "process_name")), check.evidence)
    val two = virtualHost(FakeAppEnvironment(owned = listOf("com.other.host"), process = "com.other.host"))
    assertEquals("sandbox_mismatch", two.reason)
  }

  @Test fun foreignCodeIsOneIndicatorAmongTheOthers() {
    val hostCode = listOf(Mapping("r-xp", "/data/app/~~a==/com.other.host-b==/lib/arm64/libhook.so"))
    val alone = virtualHost(FakeAppEnvironment(maps = hostCode))
    assertEquals(IntegrityCheckOutcome.NOT_DETECTED, alone.outcome)
    assertEquals("single_weak_indicator", alone.reason)
    assertEquals(listOf("foreign_code"), alone.evidence["indicators"])
    val hosted = virtualHost(FakeAppEnvironment(maps = hostCode, dataDir = "/data/data/com.other.host/v/$PKG"))
    assertEquals(IntegrityCheckOutcome.OBSERVED, hosted.outcome)
    assertEquals(mapOf("indicators" to listOf("data_dir", "foreign_code")), hosted.evidence)
    val library = arrayOf("/data/app/~~a==/com.other.host-b==/base.apk")
    assertEquals("sandbox_consistent", virtualHost(FakeAppEnvironment(maps = hostCode, libraries = library)).reason)
    val system = listOf(Mapping("r-xp", "/data/app/com.vendor.system-1/a.so"))
    assertEquals("sandbox_consistent", virtualHost(FakeAppEnvironment(maps = system)).reason)
  }

  @Test fun declaredProcessNamesAreLegitimate() {
    for (environment in listOf(
      FakeAppEnvironment(process = "$PKG:remote"),
      FakeAppEnvironment(process = "com.example.shared", appProcess = "com.example.shared"),
      FakeAppEnvironment(process = "com.example.worker", components = setOf("com.example.worker"))
    )) {
      assertEquals("sandbox_consistent", virtualHost(environment).reason)
    }
    val prefixOnly = virtualHost(FakeAppEnvironment(process = "${PKG}.clone"))
    assertEquals(listOf("process_name"), prefixOnly.evidence["indicators"])
  }

  @Test fun unreadableInputsAreNeverReportedAsClean() {
    for (environment in listOf(
      FakeAppEnvironment(dataDir = null),
      FakeAppEnvironment(owned = null),
      FakeAppEnvironment(owned = emptyList()),
      FakeAppEnvironment(process = null),
      FakeAppEnvironment(failing = setOf("packages")),
      FakeAppEnvironment(maps = emptyList()),
      FakeAppEnvironment(failing = setOf("maps")),
      FakeAppEnvironment(process = "com.other", failing = setOf("components"))
    )) {
      val check = virtualHost(environment)
      assertEquals(IntegrityCheckOutcome.UNAVAILABLE, check.outcome)
      assertEquals("sandbox_inputs_unreadable", check.reason)
      assertEquals(1, (check.evidence["unreadable"] as List<*>).size)
    }
    val oneFired = virtualHost(FakeAppEnvironment(owned = listOf("com.other"), process = null))
    assertEquals(IntegrityCheckOutcome.UNAVAILABLE, oneFired.outcome)
    assertEquals(listOf("uid_ownership"), oneFired.evidence["indicators"])
    val twoFired = virtualHost(FakeAppEnvironment(owned = listOf("com.other"), process = "com.other", dataDir = null))
    assertEquals(IntegrityCheckOutcome.OBSERVED, twoFired.outcome)
  }

  @Test fun profileOutcomesListTheirIndicators() {
    val primary = profile(FakeAppEnvironment())
    assertEquals(IntegrityCheckOutcome.NOT_DETECTED, primary.outcome)
    assertEquals("primary_profile", primary.reason)
    assertEquals(mapOf("indicators" to emptyList<String>(), "managedProfileReadable" to true), primary.evidence)

    val work = profile(FakeAppEnvironment(uid = 1_010_123, managed = true))
    assertEquals(IntegrityCheckOutcome.OBSERVED, work.outcome)
    assertEquals("non_primary_profile", work.reason)
    assertEquals(listOf("managed_profile", "secondary_user"), work.evidence["indicators"])

    val secondary = profile(FakeAppEnvironment(uid = 1_010_123, managed = null))
    assertEquals(listOf("secondary_user"), secondary.evidence["indicators"])
    assertEquals(false, secondary.evidence["managedProfileReadable"])

    val denied = profile(FakeAppEnvironment(failing = setOf("managed")))
    assertEquals("primary_profile", denied.reason)
    assertEquals(false, denied.evidence["managedProfileReadable"])

    val broken = profile(FakeAppEnvironment(failing = setOf("uid")))
    assertEquals(IntegrityCheckOutcome.ERROR, broken.outcome)
    assertEquals("profile_unreadable", broken.reason)
  }

  private val context: Context = RuntimeEnvironment.getApplication()
  private fun platform(files: FileAccess = SystemFiles) = AndroidAppEnvironment(context, files)

  @Test fun platformEnvironmentReadsTheRunningApp() {
    val environment = platform()
    assertEquals(context.packageName, environment.packageName)
    assertEquals(android.os.Process.myUid(), environment.uid())
    assertEquals(context.applicationInfo.dataDir, environment.applicationInfo().dataDir)
    shadowOf(context.packageManager).setPackagesForUid(environment.uid(), context.packageName)
    assertEquals(listOf(context.packageName), environment.packagesForUid(environment.uid()))
    assertNull(environment.packagesForUid(987_654))
    assertNull(environment.isSystemPackage("com.absent.one"))
    val maps = platform(FakeFiles(contents = mapOf("/proc/self/maps" to listOf("1-2 r-xp 0 0:0 1 /a.so")))).mappings()
    assertEquals("/a.so", maps.single().path)
  }

  @Test fun platformComponentProcessNamesComeFromTheManifest() {
    val info = shadowOf(context.packageManager).getInternalMutablePackageInfo(context.packageName)
    info.activities = arrayOf(ActivityInfo().also {
      it.name = "A"
      it.packageName = context.packageName
      it.processName = "com.example.activity"
      it.applicationInfo = context.applicationInfo
    })
    info.services = arrayOf(ServiceInfo().also {
      it.name = "S"
      it.packageName = context.packageName
      it.processName = "com.example.service"
      it.applicationInfo = context.applicationInfo
    })
    val names = platform().componentProcessNames()
    assertTrue(names.containsAll(listOf("com.example.activity", "com.example.service")))
  }

  @Test fun platformProcessNameUsesTheApplicationApiFromApi28() {
    val files = object : FileAccess {
      override fun exists(path: String) = false
      override fun readLines(path: String): List<String> = throw AssertionError("cmdline must not be read")
      override fun list(path: String): List<String> = emptyList()
    }
    platform(files).processName()
  }

  @Test @Config(sdk = [27]) fun platformProcessNameReadsCmdlineBelowApi28() {
    fun name(vararg lines: String) = platform(object : FileAccess {
      override fun exists(path: String) = false
      override fun readLines(path: String): List<String> =
        if (path == "/proc/self/cmdline") lines.toList() else emptyList()
      override fun list(path: String): List<String> = emptyList()
    }).processName()
    assertEquals("$PKG:remote", name("$PKG:remote\u0000\u0000\u0000"))
    assertNull(name("\u0000"))
    assertNull(name())
  }

  @Test fun platformManagedProfileIsReadFromApi30() {
    val users = context.getSystemService(UserManager::class.java)
    shadowOf(users).setManagedProfile(true)
    assertEquals(true, platform().isManagedProfile())
    shadowOf(users).setManagedProfile(false)
    assertNotNull(platform().isManagedProfile())
    assertFalse(platform().isManagedProfile()!!)
  }

  @Test @Config(sdk = [29]) fun platformManagedProfileIsUnknownBelowApi30() {
    assertNull(platform().isManagedProfile())
  }
}
