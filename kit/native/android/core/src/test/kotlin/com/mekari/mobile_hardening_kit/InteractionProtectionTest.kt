package com.mekari.mobile_hardening_kit

import android.app.Activity
import android.content.Context
import android.os.Build
import android.os.Looper
import android.view.View
import android.view.Window
import android.view.WindowManager
import java.time.Duration
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config
import org.robolectric.shadows.ShadowSystemClock
import org.robolectric.util.ReflectionHelpers

private const val PERMISSION = "android.permission.HIDE_OVERLAY_WINDOWS"
private const val HIDE_OVERLAYS_FLAG = 0x00080000

/** Records every change of the overlay flag that reaches the window manager, in order. */
class OverlayRecordingActivity : Activity() {
  val changes = mutableListOf<Boolean>()
  private var last = false

  override fun onWindowAttributesChanged(params: WindowManager.LayoutParams) {
    super.onWindowAttributesChanged(params)
    val hidden = ReflectionHelpers.getField<Int>(params, "privateFlags") and HIDE_OVERLAYS_FLAG != 0
    if (hidden != last) changes += hidden
    last = hidden
  }
}

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class InteractionProtectionTest {
  private val context: Context = RuntimeEnvironment.getApplication()
  private val kit = MobileHardeningKit(context, FakeFiles())
  private val all = InteractionProtection(hideOverlays = true, filterObscuredTouches = true, restrictAccessibility = true)

  @Before fun grant() {
    shadowOf(RuntimeEnvironment.getApplication()).grantPermissions(PERMISSION)
  }

  private fun activity(): Activity = Robolectric.buildActivity(Activity::class.java).setup().get()
  private fun Activity.overlaysHidden() =
    ReflectionHelpers.getField<Int>(window.attributes, "privateFlags") and HIDE_OVERLAYS_FLAG != 0
  private fun state(hidden: Boolean, filtered: Boolean, restricted: Boolean, vararg unavailable: String) =
    InteractionProtectionState(hidden, filtered, restricted, unavailable.toList())

  @Test fun everyOptionIsAppliedAndRestored() {
    val activity = activity()
    val view = activity.window.decorView
    kit.attachActivity(activity)
    assertEquals(state(true, true, true), kit.setInteractionProtection(all))
    assertTrue(activity.overlaysHidden())
    assertTrue(view.filterTouchesWhenObscured)
    assertTrue(view.isAccessibilityDataSensitive)

    assertEquals(state(false, false, false), kit.setInteractionProtection(InteractionProtection.OFF))
    assertFalse(activity.overlaysHidden())
    assertFalse(view.filterTouchesWhenObscured)
    assertFalse(view.isAccessibilityDataSensitive)
  }

  @Test fun requestWithoutActivityIsAppliedOnAttachAndUndoneOnDetach() {
    assertEquals(
      state(
        false, false, false, "hideOverlays:noActivity", "filterObscuredTouches:noActivity", "restrictAccessibility:noActivity"
      ),
      kit.setInteractionProtection(all)
    )
    assertEquals(state(false, false, false), MobileHardeningKit(context).setInteractionProtection(InteractionProtection.OFF))
    val first = activity()
    kit.attachActivity(first)
    assertTrue(first.overlaysHidden() && first.window.decorView.filterTouchesWhenObscured)
    kit.detachActivity()
    assertFalse(first.overlaysHidden() || first.window.decorView.filterTouchesWhenObscured)
    assertFalse(first.window.decorView.isAccessibilityDataSensitive)

    val second = activity()
    kit.attachActivity(second)
    assertTrue(second.overlaysHidden())
    val third = activity()
    kit.attachActivity(third)
    kit.attachActivity(third)
    assertFalse("a replaced activity is restored", second.overlaysHidden() || second.window.decorView.filterTouchesWhenObscured)
    assertTrue(third.overlaysHidden() && third.window.decorView.isAccessibilityDataSensitive)
    kit.detachActivity()
    assertFalse(third.overlaysHidden() || third.window.decorView.isAccessibilityDataSensitive)
  }

  @Test fun filteringTouchesImpliesTheAccessibilityRestriction() {
    kit.attachActivity(activity())
    assertEquals(
      state(false, true, true), kit.setInteractionProtection(InteractionProtection(filterObscuredTouches = true))
    )
  }

  @Test fun optionsCanBeSwitchedIndependently() {
    val activity = activity()
    val view = activity.window.decorView
    kit.attachActivity(activity)
    kit.setInteractionProtection(all)
    assertEquals(
      state(false, false, true), kit.setInteractionProtection(InteractionProtection(restrictAccessibility = true))
    )
    assertFalse(view.filterTouchesWhenObscured)
    assertTrue(view.isAccessibilityDataSensitive)
    kit.setInteractionProtection(InteractionProtection.OFF)
    assertFalse(view.isAccessibilityDataSensitive)
  }

  @Test fun valuesSetByTheHostSurvive() {
    val activity = activity()
    val view = activity.window.decorView
    kit.attachActivity(activity)

    activity.window.setHideOverlayWindows(true)
    assertTrue(kit.setInteractionProtection(all).overlaysHidden)
    kit.setInteractionProtection(InteractionProtection.OFF)
    assertTrue(activity.overlaysHidden())
    kit.setInteractionProtection(all)
    kit.detachActivity()
    assertTrue(activity.overlaysHidden())
    kit.setInteractionProtection(InteractionProtection.OFF)
    kit.attachActivity(activity)

    view.filterTouchesWhenObscured = true
    kit.setInteractionProtection(all)
    kit.setInteractionProtection(InteractionProtection.OFF)
    assertTrue(view.filterTouchesWhenObscured)
    view.filterTouchesWhenObscured = false

    view.setAccessibilityDataSensitive(View.ACCESSIBILITY_DATA_SENSITIVE_YES)
    kit.setInteractionProtection(all)
    kit.detachActivity()
    assertTrue(view.isAccessibilityDataSensitive)
    assertFalse(view.filterTouchesWhenObscured)
  }

  @Test fun hostOptOutOfTheAccessibilityRestrictionIsReportedAndRestored() {
    val activity = activity()
    val view = activity.window.decorView
    view.setAccessibilityDataSensitive(View.ACCESSIBILITY_DATA_SENSITIVE_NO)
    kit.attachActivity(activity)
    assertEquals(
      state(false, true, false), kit.setInteractionProtection(InteractionProtection(filterObscuredTouches = true))
    )
    for (request in listOf(all, InteractionProtection(restrictAccessibility = true))) {
      assertTrue(kit.setInteractionProtection(request).accessibilityRestricted)
      kit.setInteractionProtection(InteractionProtection.OFF)
      assertFalse(view.filterTouchesWhenObscured)
      view.filterTouchesWhenObscured = true
      assertFalse("the explicit opt-out is back", view.isAccessibilityDataSensitive)
      view.filterTouchesWhenObscured = false
    }
  }

  @Test fun hostChangeWhileProtectedWins() {
    val activity = activity()
    val view = activity.window.decorView
    kit.attachActivity(activity)
    kit.setInteractionProtection(InteractionProtection(restrictAccessibility = true))
    view.setAccessibilityDataSensitive(View.ACCESSIBILITY_DATA_SENSITIVE_NO)
    kit.setInteractionProtection(InteractionProtection.OFF)
    view.filterTouchesWhenObscured = true
    assertFalse(view.isAccessibilityDataSensitive)
  }

  @Test fun removedPermissionIsReportedInsteadOfThrowing() {
    shadowOf(RuntimeEnvironment.getApplication()).denyPermissions(PERMISSION)
    val activity = activity()
    kit.attachActivity(activity)
    assertEquals(state(false, true, true, "hideOverlays:permission"), kit.setInteractionProtection(all))
    assertFalse(activity.overlaysHidden())
    assertEquals(state(false, false, false), kit.setInteractionProtection(InteractionProtection.OFF))
  }

  @Test @Config(sdk = [24, 30, 31, 33, 34]) fun unsupportedOptionsAreListed() {
    val sdk = Build.VERSION.SDK_INT
    val activity = activity()
    kit.attachActivity(activity)
    val expected = InteractionProtectionState(
      overlaysHidden = sdk >= 31, obscuredTouchesFiltered = true, accessibilityRestricted = sdk >= 34,
      unavailable = listOfNotNull(
        "hideOverlays:apiLevel".takeIf { sdk < 31 }, "restrictAccessibility:apiLevel".takeIf { sdk < 34 }
      )
    )
    assertEquals(expected, kit.setInteractionProtection(all))
    kit.detachActivity()
    assertFalse(activity.window.decorView.filterTouchesWhenObscured)
  }

  private val overlays = InteractionProtection(hideOverlays = true)
  private fun recording() = Robolectric.buildActivity(OverlayRecordingActivity::class.java).setup()
  private fun looper() = shadowOf(android.os.Looper.getMainLooper())

  /** Changes while [action] runs and during the following ten seconds. */
  private fun OverlayRecordingActivity.changesAfter(action: () -> Unit): List<Boolean> {
    changes.clear()
    action()
    looper().idleFor(Duration.ofSeconds(10))
    return changes.toList()
  }

  /** Runs only the first of the two steps of a repeat. */
  private fun runFirstStep() {
    looper().idleFor(Duration.ofMillis(999))
    ShadowSystemClock.advanceBy(Duration.ofMillis(1))
    looper().runOneTask()
  }

  @Test @Config(sdk = [34]) fun overlayRequestIsRepeatedWheneverTheWindowMayAppearOnApi34() {
    val controller = recording()
    val activity = controller.get()
    val twice = listOf(false, true, false, true)
    kit.setInteractionProtection(overlays)
    assertEquals("attach", listOf(true) + twice, activity.changesAfter { kit.attachActivity(activity) })
    assertEquals("resume", twice, activity.changesAfter { controller.pause().resume() })
    assertEquals("a new request", twice, activity.changesAfter { kit.setInteractionProtection(overlays) })
    val other = recording()
    assertEquals("another activity", emptyList<Boolean>(), activity.changesAfter { other.pause().resume() })
  }

  @Test @Config(sdk = [34]) fun theTwoStepsOfARepeatAreNotMerged() {
    val activity = recording().get()
    kit.attachActivity(activity)
    kit.setInteractionProtection(overlays)
    activity.changes.clear()
    runFirstStep()
    assertEquals(listOf(false), activity.changes)
    looper().runOneTask()
    assertEquals("the layout pass runs before the second step", listOf(false), activity.changes)
    looper().idle()
    assertEquals(listOf(false, true), activity.changes)
  }

  private val ends = listOf<() -> Unit>(
    { kit.setInteractionProtection(InteractionProtection.OFF) }, { kit.detachActivity() }
  )

  @Test @Config(sdk = [34]) fun turningOffOrDetachingEndsTheRepeats() {
    for (end in ends) {
      val controller = recording()
      val activity = controller.get()
      kit.attachActivity(activity)
      kit.setInteractionProtection(overlays)
      assertEquals(listOf(false), activity.changesAfter(end))
      assertEquals(emptyList<Boolean>(), activity.changesAfter { controller.pause().resume() })
    }
  }

  @Test @Config(sdk = [34]) fun interruptedRepeatLeavesTheRightOwnerInCharge() {
    for (end in ends) for (byHost in listOf(true, false)) {
      val activity = recording().get()
      if (byHost) activity.window.setHideOverlayWindows(true)
      kit.attachActivity(activity)
      kit.setInteractionProtection(overlays)
      runFirstStep()
      assertFalse("between the two steps", activity.overlaysHidden())
      end()
      assertEquals(byHost, activity.overlaysHidden())
      looper().idleFor(Duration.ofSeconds(10))
      assertEquals(byHost, activity.overlaysHidden())
    }
  }

  @Test @Config(sdk = [31, 33, 35]) fun otherVersionsRequestItOnce() {
    val controller = recording()
    val activity = controller.get()
    kit.setInteractionProtection(overlays)
    assertEquals(listOf(true), activity.changesAfter { kit.attachActivity(activity) })
    assertEquals(emptyList<Boolean>(), activity.changesAfter { controller.pause().resume() })
  }

  @Test @Config(sdk = [34]) fun nothingIsRepeatedWithoutTheOptionOrThePermission() {
    val activity = recording().get()
    val filter = InteractionProtection(filterObscuredTouches = true)
    kit.attachActivity(activity)
    assertEquals(emptyList<Boolean>(), activity.changesAfter { kit.setInteractionProtection(filter) })
    shadowOf(RuntimeEnvironment.getApplication()).denyPermissions(PERMISSION)
    assertEquals(emptyList<Boolean>(), activity.changesAfter {
      assertEquals(listOf("hideOverlays:permission"), kit.setInteractionProtection(overlays).unavailable)
    })
  }

  @Test fun unusedProtectionNeverCreatesTheDecorView() {
    val activity = Robolectric.buildActivity(Activity::class.java).get()
    val window: Window = activity.window
    assertNull(window.peekDecorView())
    kit.attachActivity(activity)
    kit.setInteractionProtection(InteractionProtection.OFF)
    kit.setInteractionProtection(InteractionProtection(hideOverlays = true))
    assertNull(window.peekDecorView())
    kit.setInteractionProtection(InteractionProtection(filterObscuredTouches = true))
    assertNotNull(window.peekDecorView())
  }

  @Test fun interactionAndScreenProtectionAreIndependent() {
    val activity = activity()
    kit.attachActivity(activity)
    kit.setInteractionProtection(all)
    kit.setScreenProtection(ScreenProtection(blockCapture = true))
    kit.setScreenProtection(ScreenProtection.OFF)
    assertTrue(activity.overlaysHidden() && activity.window.decorView.filterTouchesWhenObscured)
  }

  @Test fun stateMapUsesTheChannelSchema() {
    assertEquals(
      mapOf(
        "overlaysHidden" to true, "obscuredTouchesFiltered" to false, "accessibilityRestricted" to true,
        "unavailable" to listOf("hideOverlays:apiLevel")
      ),
      state(true, false, true, "hideOverlays:apiLevel").toMap()
    )
  }

  @Test @Config(sdk = [34, 35]) fun overlaysReturnAfterHostAndKitBothTurnedHidingOff() {
    val activity = activity()
    kit.attachActivity(activity)
    activity.window.setHideOverlayWindows(true)
    kit.setInteractionProtection(InteractionProtection(hideOverlays = true))
    activity.window.setHideOverlayWindows(false)
    shadowOf(Looper.getMainLooper()).idleFor(Duration.ofSeconds(10))
    kit.setInteractionProtection(InteractionProtection.OFF)
    assertFalse(activity.overlaysHidden())
  }

  @Test @Config(sdk = [34, 35]) fun accessibilityStaysRestrictedWhenTheHostEndsItsTouchFilter() {
    val activity = activity()
    val view = activity.window.decorView
    view.filterTouchesWhenObscured = true
    kit.attachActivity(activity)
    kit.setInteractionProtection(InteractionProtection(restrictAccessibility = true))
    assertTrue(view.filterTouchesWhenObscured)
    view.filterTouchesWhenObscured = false
    assertTrue(view.isAccessibilityDataSensitive)
    kit.setInteractionProtection(InteractionProtection.OFF)
    assertFalse(view.isAccessibilityDataSensitive)
  }

  @Test fun lateDetachOfThePreviousActivityKeepsTheNextOneProtected() {
    val first = activity()
    val second = activity()
    kit.setScreenProtection(ScreenProtection(blockCapture = true))
    kit.setInteractionProtection(InteractionProtection(filterObscuredTouches = true))
    kit.attachActivity(first)
    kit.attachActivity(second)
    fun protectedNow() = second.window.decorView.filterTouchesWhenObscured &&
      second.window.attributes.flags and WindowManager.LayoutParams.FLAG_SECURE != 0
    kit.detachActivity(first)
    assertTrue(protectedNow())
    kit.detachActivity(second)
    assertFalse(protectedNow())
  }
}
