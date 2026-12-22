package com.mekari.mobile_hardening_kit

import android.Manifest
import android.app.Application
import android.content.Context
import android.location.Location
import android.location.LocationManager
import android.os.Build
import android.os.SystemClock
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config
import org.robolectric.util.ReflectionHelpers

private const val NOW = 3_600_000_000_000L
private const val FIVE_MINUTES = 300_000_000_000L

private fun fix(provider: String, mock: Boolean, age: Long = 0) = Location(provider).also {
  it.elapsedRealtimeNanos = NOW - age
  it.latitude = -6.2
  it.longitude = 106.8
  it.accuracy = 12.5f
  it.time = 1_700_000_000_000L
  if (mock) {
    if (Build.VERSION.SDK_INT >= 31) it.isMock = true
    else ReflectionHelpers.callInstanceMethod<Unit>(
      it, "setIsFromMockProvider",
      ReflectionHelpers.ClassParameter.from(Boolean::class.javaPrimitiveType!!, true)
    )
  }
}

private class FakeLocationEvidence(
  private val granted: Boolean = true,
  private val fixes: Map<String, () -> Location?> = emptyMap()
) : LocationEvidence {
  var reads = 0
  override fun elapsedRealtimeNanos() = NOW
  override fun permissionGranted() = granted
  override fun providers() = fixes.keys.toList()
  override fun lastKnownLocation(provider: String): Location? {
    reads++
    return fixes.getValue(provider)()
  }
}

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [33])
class LocationCheckTest {
  private val app: Application = RuntimeEnvironment.getApplication()

  private fun assess(evidence: LocationEvidence) = LocationCheck(evidence).assessLastKnown()

  @Test fun missingPermissionReadsNothing() {
    val evidence = FakeLocationEvidence(granted = false, fixes = mapOf("gps" to { fix("gps", true) }))
    val check = assess(evidence)
    assertEquals("android.location.mock", check.id)
    assertEquals(IntegrityCheckOutcome.UNAVAILABLE, check.outcome)
    assertEquals("location_permission_not_granted", check.reason)
    assertEquals(0, evidence.reads)
  }

  @Test fun noFixFromAnyProviderIsUnavailable() {
    for (fixes in listOf(emptyMap<String, () -> Location?>(), mapOf("gps" to { null }, "network" to { null }))) {
      val check = assess(FakeLocationEvidence(fixes = fixes))
      assertEquals(IntegrityCheckOutcome.UNAVAILABLE, check.outcome)
      assertEquals("no_last_known_location", check.reason)
    }
  }

  @Test fun deniedOrUnknownProvidersDoNotHideTheOthers() {
    val check = assess(FakeLocationEvidence(fixes = mapOf(
      "gps" to { throw SecurityException("fine required") },
      "gone" to { throw IllegalArgumentException("unknown provider") },
      "network" to { fix("network", true) },
      "passive" to { fix("passive", false) }
    )))
    assertEquals(IntegrityCheckOutcome.OBSERVED, check.outcome)
    assertEquals("mock_flag_set", check.reason)
    assertEquals(mapOf("checkedCount" to 2, "mockCount" to 1, "staleCount" to 0), check.evidence)
  }

  @Test fun staleFixesDoNotDecideTheOutcome() {
    val staleMock = { fix("passive", true, FIVE_MINUTES + 1) }
    val onlyStale = assess(FakeLocationEvidence(fixes = mapOf("passive" to staleMock)))
    assertEquals(IntegrityCheckOutcome.UNAVAILABLE, onlyStale.outcome)
    assertEquals("no_recent_location", onlyStale.reason)
    assertEquals(mapOf("staleCount" to 1), onlyStale.evidence)

    val future = assess(FakeLocationEvidence(fixes = mapOf("passive" to { fix("passive", true, -1) })))
    assertEquals("no_recent_location", future.reason)
    assertEquals(mapOf("staleCount" to 1), future.evidence)

    val withRecent = assess(FakeLocationEvidence(fixes = mapOf(
      "passive" to staleMock, "network" to { fix("network", false, FIVE_MINUTES) }
    )))
    assertEquals("mock_flag_clear", withRecent.reason)
    assertEquals(mapOf("checkedCount" to 1, "mockCount" to 0, "staleCount" to 1), withRecent.evidence)
  }

  @Test fun unexpectedFailureIsAnError() {
    val check = assess(FakeLocationEvidence(fixes = mapOf("gps" to { throw IllegalStateException("binder") })))
    assertEquals(IntegrityCheckOutcome.ERROR, check.outcome)
    assertEquals("location_unreadable", check.reason)
  }

  @Test fun genuineFixesAreNotDetectedAndEvidenceHasCountsOnly() {
    val check = assess(FakeLocationEvidence(fixes = mapOf("gps" to { fix("gps", false) })))
    assertEquals(IntegrityCheckOutcome.NOT_DETECTED, check.outcome)
    assertEquals("mock_flag_clear", check.reason)
    assertEquals(mapOf("checkedCount" to 1, "mockCount" to 0, "staleCount" to 0), check.evidence)
    val wire = check.toMap().toString()
    for (secret in listOf("-6.2", "106.8", "12.5", "1700000000000")) assertTrue(secret !in wire)
  }

  @Test fun hostSuppliedLocationNeedsNoPermission() {
    val kit = MobileHardeningKit(app)
    val mocked = kit.checkLocation(fix("fused", true))
    assertEquals("android.location.mock", mocked.id)
    assertEquals("mock_flag_set", mocked.reason)
    assertEquals(mapOf("checkedCount" to 1, "mockCount" to 1, "staleCount" to 0), mocked.evidence)
    assertEquals("mock_flag_clear", kit.checkLocation(fix("fused", false)).reason)
  }

  @Test @Config(sdk = [30]) fun mockFlagUsesTheProviderApiBelowApi31() {
    val check = LocationCheck(FakeLocationEvidence())
    assertEquals("mock_flag_set", check.assess(fix("gps", true)).reason)
    assertEquals("mock_flag_clear", check.assess(fix("gps", false)).reason)
  }

  @Test fun eitherLocationPermissionIsEnough() {
    val evidence = AndroidLocationEvidence(app)
    assertEquals(false, evidence.permissionGranted())
    for (permission in listOf(Manifest.permission.ACCESS_COARSE_LOCATION, Manifest.permission.ACCESS_FINE_LOCATION)) {
      shadowOf(app).grantPermissions(permission)
      assertEquals(true, evidence.permissionGranted())
      shadowOf(app).denyPermissions(permission)
    }
  }

  @Test fun coreReadsLastKnownFixesFromThePlatform() {
    val kit = MobileHardeningKit(app)
    assertEquals("location_permission_not_granted", kit.checkLocation().reason)
    shadowOf(app).grantPermissions(Manifest.permission.ACCESS_FINE_LOCATION)
    val manager = app.getSystemService(Context.LOCATION_SERVICE) as LocationManager
    shadowOf(manager).setProviderEnabled(LocationManager.GPS_PROVIDER, true)
    val current = fix(LocationManager.GPS_PROVIDER, true, NOW - SystemClock.elapsedRealtimeNanos())
    shadowOf(manager).simulateLocation(LocationManager.GPS_PROVIDER, current)
    assertEquals("mock_flag_set", kit.checkLocation().reason)
  }
}
