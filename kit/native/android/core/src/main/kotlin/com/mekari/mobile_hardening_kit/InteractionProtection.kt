package com.mekari.mobile_hardening_kit

import android.annotation.TargetApi
import android.app.Activity
import android.app.Application
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.view.View
import android.view.Window
import android.view.WindowManager

/**
 * Opt-in protection against overlays and injected input, requested through
 * [MobileHardeningKit.setInteractionProtection]. Every option is independent and off by default.
 */
data class InteractionProtection(
  /** Hide non-system overlay windows while the attached window is visible (Android 12+). */
  val hideOverlays: Boolean = false,
  /** Drop touches that arrive while another window fully covers the touched point. */
  val filterObscuredTouches: Boolean = false,
  /**
   * Hide the view nodes from accessibility services that are not declared accessibility tools (Android 14+).
   * Screenshots by a service are not blocked; combine it with [ScreenProtection.blockCapture].
   */
  val restrictAccessibility: Boolean = false
) {
  companion object {
    /** Every option disabled. */
    val OFF = InteractionProtection()
  }
}

/**
 * What the platform actually applied for an [InteractionProtection] request.
 * [unavailable] holds `<option>:<reason>` entries for requested options that could not be applied:
 * `hideOverlays:apiLevel`, `hideOverlays:permission` (the host manifest removed `HIDE_OVERLAY_WINDOWS`),
 * `restrictAccessibility:apiLevel`, and `<option>:noActivity`.
 */
data class InteractionProtectionState(
  /** The window asks the system to hide overlays. The app cannot see whether the system has done so. */
  val overlaysHidden: Boolean,
  val obscuredTouchesFiltered: Boolean,
  /** Also true when only `filterObscuredTouches` was requested on Android 14+, which implies the restriction. */
  val accessibilityRestricted: Boolean,
  val unavailable: List<String> = emptyList()
) {
  /** The channel schema shared with the Flutter plugin. */
  fun toMap(): Map<String, Any> = mapOf(
    "overlaysHidden" to overlaysHidden,
    "obscuredTouchesFiltered" to obscuredTouchesFiltered,
    "accessibilityRestricted" to accessibilityRestricted,
    "unavailable" to unavailable
  )
}

/** Applies an [InteractionProtection] to the attached window and undoes only its own changes. Main thread only. */
internal class InteractionProtector {
  private var protection = InteractionProtection.OFF
  private var activity: Activity? = null
  /** Whether this class, not the host, turned overlay hiding on. */
  private var hidOverlays = false
  /** The decor view on which this class turned touch filtering on. */
  private var filteredView: View? = null
  /** The decor view that this class marked sensitive, and the value to put back. */
  private var restrictedView: View? = null
  private var originalSensitivity = 0
  private val overlayRepeater = OverlayRequestRepeater(onHostWithdrew = { hidOverlays = true })

  fun set(protection: InteractionProtection): InteractionProtectionState {
    overlayRepeater.stop()
    this.protection = protection
    return apply()
  }

  fun attach(target: Activity) {
    if (activity !== target) detach()
    overlayRepeater.stop()
    activity = target
    apply()
  }

  fun detach() {
    overlayRepeater.stop()
    activity?.let(::restoreOverlays)
    restoreView()
    activity = null
  }

  private fun apply(): InteractionProtectionState {
    val target = activity ?: return InteractionProtectionState(
      overlaysHidden = false, obscuredTouchesFiltered = false, accessibilityRestricted = false,
      unavailable = listOfNotNull(
        "hideOverlays:noActivity".takeIf { protection.hideOverlays },
        "filterObscuredTouches:noActivity".takeIf { protection.filterObscuredTouches },
        "restrictAccessibility:noActivity".takeIf { protection.restrictAccessibility }
      )
    )
    val overlaysApi = Build.VERSION.SDK_INT >= 31
    val overlaysHidden = protection.hideOverlays && overlaysApi && hideOverlays(target)
    if (!protection.hideOverlays) restoreOverlays(target)
    if (overlaysHidden) overlayRepeater.start(target)
    restoreView()
    val accessibilityRestricted = applyToView(target)
    return InteractionProtectionState(
      overlaysHidden = overlaysHidden,
      obscuredTouchesFiltered = protection.filterObscuredTouches,
      accessibilityRestricted = accessibilityRestricted,
      unavailable = listOfNotNull(
        "hideOverlays:apiLevel".takeIf { protection.hideOverlays && !overlaysApi },
        "hideOverlays:permission".takeIf { protection.hideOverlays && overlaysApi && !overlaysHidden },
        "restrictAccessibility:apiLevel".takeIf { protection.restrictAccessibility && Build.VERSION.SDK_INT < 34 }
      )
    )
  }

  /**
   * Returns false when the host manifest removed the permission. The window has no public getter for this value, but
   * its attributes stay the same when the host had already hidden overlays.
   */
  @TargetApi(31)
  private fun hideOverlays(target: Activity): Boolean {
    try { if (target.window.changeHideOverlays(true)) hidOverlays = true } catch (_: SecurityException) { return false }
    return true
  }

  private fun restoreOverlays(target: Activity) {
    if (hidOverlays && Build.VERSION.SDK_INT >= 31) target.window.setHideOverlayWindows(false)
    hidOverlays = false
  }

  /** Returns whether the view ends up accessibility data sensitive. The decor view is created only when needed. */
  private fun applyToView(target: Activity): Boolean {
    if (!protection.filterObscuredTouches && !protection.restrictAccessibility) return false
    val view = target.window.decorView
    if (protection.filterObscuredTouches && !view.filterTouchesWhenObscured) {
      view.filterTouchesWhenObscured = true
      filteredView = view
    }
    if (Build.VERSION.SDK_INT < 34) return false
    // A view that is sensitive only because it filters touches stops being so when the host ends its filter.
    if (protection.restrictAccessibility && !withTouchFilter(view, false) { view.isAccessibilityDataSensitive }) {
      originalSensitivity = if (optedOut(view)) View.ACCESSIBILITY_DATA_SENSITIVE_NO
        else View.ACCESSIBILITY_DATA_SENSITIVE_AUTO
      view.setAccessibilityDataSensitive(View.ACCESSIBILITY_DATA_SENSITIVE_YES)
      restrictedView = view
    }
    return view.isAccessibilityDataSensitive
  }

  /**
   * Whether the host marked a view that is not sensitive as explicitly not sensitive. There is no getter, but a view
   * that filters obscured touches is sensitive in every other case.
   */
  @TargetApi(34)
  private fun optedOut(view: View): Boolean = withTouchFilter(view, true) { !view.isAccessibilityDataSensitive }

  private fun withTouchFilter(view: View, filter: Boolean, read: () -> Boolean): Boolean {
    val original = view.filterTouchesWhenObscured
    view.filterTouchesWhenObscured = filter
    return read().also { view.filterTouchesWhenObscured = original }
  }

  private fun restoreView() {
    if (Build.VERSION.SDK_INT >= 34) {
      // Not sensitive any more means that the host changed the value since; keep the host's choice.
      restrictedView?.takeIf { it.isAccessibilityDataSensitive }?.setAccessibilityDataSensitive(originalSensitivity)
    }
    restrictedView = null
    filteredView?.filterTouchesWhenObscured = false
    filteredView = null
  }
}

/** Returns whether the request changed: it stays the same when the window already had this value. */
@TargetApi(31)
private fun Window.changeHideOverlays(hide: Boolean): Boolean {
  val before = WindowManager.LayoutParams().apply { copyFrom(attributes) }
  setHideOverlayWindows(hide)
  return before.copyFrom(attributes) != 0
}

/**
 * Works around an Android 14 defect. When a window that hides overlays appears while the display is rotating, for
 * example because the rotation recreated the activity, some Android 14 releases leave the overlays visible and
 * ignore the same request afterwards. Withdrawing the request and making it again once the rotation is over hides
 * them. The platform does not report the end of a rotation, so this repeats at fixed delays after the window may
 * have appeared. Overlays can show for about one frame each time. Calls [onHostWithdrew] when the request was
 * already gone, so that the next one belongs to the kit. Main thread only.
 */
internal class OverlayRequestRepeater(private val onHostWithdrew: () -> Unit) : Application.ActivityLifecycleCallbacks {
  private val handler = Handler(Looper.getMainLooper())
  private var target: Activity? = null
  private var withdrawn = false
  private val withdraw = Runnable {
    if (request(false) == false) onHostWithdrew()
    withdrawn = true
    // The first change blocks later messages until its layout pass has run, so the two are never merged.
    handler.post(renew)
  }
  private val renew = Runnable(::renewIfWithdrawn)

  fun start(activity: Activity) {
    if (Build.VERSION.SDK_INT != 34) return
    target = activity
    activity.application.registerActivityLifecycleCallbacks(this)
    schedule()
  }

  /** Ends the repeats and leaves the request in place. */
  fun stop() {
    cancel()
    target?.application?.unregisterActivityLifecycleCallbacks(this)
    target = null
  }

  private fun schedule() {
    cancel()
    DELAYS_MS.forEach { handler.postDelayed(withdraw, it) }
  }

  private fun cancel() {
    handler.removeCallbacks(withdraw)
    handler.removeCallbacks(renew)
    renewIfWithdrawn()
  }

  private fun renewIfWithdrawn() {
    if (withdrawn) request(true)
    withdrawn = false
  }

  @TargetApi(31)
  private fun request(hide: Boolean): Boolean? = target?.window?.changeHideOverlays(hide)

  override fun onActivityResumed(activity: Activity) {
    if (activity === target) schedule()
  }

  override fun onActivityCreated(activity: Activity, savedInstanceState: Bundle?) = Unit
  override fun onActivityStarted(activity: Activity) = Unit
  override fun onActivityPaused(activity: Activity) = Unit
  override fun onActivityStopped(activity: Activity) = Unit
  override fun onActivitySaveInstanceState(activity: Activity, outState: Bundle) = Unit
  override fun onActivityDestroyed(activity: Activity) = Unit

  private companion object { val DELAYS_MS = listOf(1_000L, 3_000L) }
}
