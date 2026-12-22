package com.mekari.mobile_hardening_kit

import android.Manifest
import android.annotation.SuppressLint
import android.content.Context
import android.content.pm.PackageManager
import android.location.Location
import android.location.LocationManager
import android.os.Build

/** Read-only access to fixes the platform already holds; replaceable in tests. */
internal interface LocationEvidence {
  fun permissionGranted(): Boolean
  fun providers(): List<String>
  fun lastKnownLocation(provider: String): Location?
}

internal class AndroidLocationEvidence(private val context: Context) : LocationEvidence {
  private fun manager(): LocationManager =
    checkNotNull(context.getSystemService(LocationManager::class.java)) { "location service unavailable" }

  override fun permissionGranted(): Boolean =
    listOf(Manifest.permission.ACCESS_FINE_LOCATION, Manifest.permission.ACCESS_COARSE_LOCATION)
      .any { context.checkSelfPermission(it) == PackageManager.PERMISSION_GRANTED }

  override fun providers(): List<String> = manager().allProviders

  // The host app owns location permissions; this library declares none and only reads after permissionGranted().
  @SuppressLint("MissingPermission")
  override fun lastKnownLocation(provider: String): Location? = manager().getLastKnownLocation(provider)
}

/**
 * Whether a location is marked as mock. Never requests permission, starts location updates, or returns
 * coordinates, accuracy or fix times. Heuristic: a tool with root access can hide the mock flag.
 */
internal class LocationCheck(private val evidence: LocationEvidence) {
  /** Assesses the last known fix of every provider. */
  fun assessLastKnown(): IntegrityCheck = try {
    if (!evidence.permissionGranted()) {
      IntegrityCheck(ID, IntegrityCheckOutcome.UNAVAILABLE, "location_permission_not_granted")
    } else {
      val fixes = evidence.providers().mapNotNull(::fix)
      if (fixes.isEmpty()) IntegrityCheck(ID, IntegrityCheckOutcome.UNAVAILABLE, "no_last_known_location")
      else result(fixes)
    }
  } catch (_: Exception) {
    IntegrityCheck(ID, IntegrityCheckOutcome.ERROR, "location_unreadable")
  }

  /** Assesses a location the host already obtained. */
  fun assess(location: Location): IntegrityCheck = result(listOf(location))

  private fun fix(provider: String): Location? = try {
    evidence.lastKnownLocation(provider)
  } catch (_: SecurityException) {
    null // For example a coarse-only grant reading a provider that needs fine location.
  } catch (_: IllegalArgumentException) {
    null
  }

  private fun result(fixes: List<Location>): IntegrityCheck {
    val mocked = fixes.count(::isMock)
    val counts = mapOf("checkedCount" to fixes.size, "mockCount" to mocked)
    return if (mocked > 0) IntegrityCheck(ID, IntegrityCheckOutcome.OBSERVED, "mock_flag_set", counts)
      else IntegrityCheck(ID, IntegrityCheckOutcome.NOT_DETECTED, "mock_flag_clear", counts)
  }

  @Suppress("DEPRECATION")
  private fun isMock(location: Location): Boolean =
    if (Build.VERSION.SDK_INT >= 31) location.isMock else location.isFromMockProvider

  private companion object {
    const val ID = "android.location.mock"
  }
}
