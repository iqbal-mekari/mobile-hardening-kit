package com.mekari.mobile_hardening_kit

import android.app.Activity
import android.content.Context
import android.view.ViewTreeObserver
import java.util.concurrent.Executor
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.android.controller.ActivityController
import org.robolectric.annotation.Config
import org.robolectric.util.ReflectionHelpers

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [33])
class ReportFocusWaitTest {
  private class Timer(val delayMs: Long, val task: Runnable) { var cancelled = false }

  private val context: Context = RuntimeEnvironment.getApplication()
  private val timers = mutableListOf<Timer>()
  private val queued = mutableListOf<Runnable>()
  private val outcomes = mutableListOf<Result<IntegrityReport>>()
  private var reads = 0
  private var failure: Error? = null
  private var environments = 0
  private var released = 0

  private val files = object : FileAccess {
    override fun exists(path: String): Boolean {
      reads++
      failure?.let { throw it }
      return path == "/data/adb/magisk"
    }
    override fun readLines(path: String): List<String> = emptyList()
    override fun list(path: String): List<String> = emptyList()
  }
  private val evidence = object : PackageEvidence {
    override fun signingDigests() = emptySet<String>()
    override fun installerPackage(): String? = null
    override fun managerPackages() = emptySet<String>()
  }
  private val kit = MobileHardeningKit(
    context, files,
    monitorEnv = {
      environments++
      MonitorEnv(
        background = Executor { queued += it }, main = { it.run() },
        timer = { delay, task -> Timer(delay, task).let { timer -> timers += timer; { timer.cancelled = true } } },
        release = { released++ }
      )
    },
    packageEvidence = evidence
  )

  private fun unfocused(): ActivityController<Activity> =
    Robolectric.buildActivity(Activity::class.java).setup().windowFocusChanged(false).also {
      assertFalse(it.get().hasWindowFocus())
    }
  private fun focused() = unfocused().windowFocusChanged(true).also { assertTrue(it.get().hasWindowFocus()) }

  private fun report() = kit.report { outcomes += it }
  private fun runWorker() { while (queued.isNotEmpty()) queued.removeAt(0).run() }
  private fun expire() = timers.last().let { assertFalse(it.cancelled); it.task.run() }

  private fun listeners(activity: Activity): Int {
    val observer: ViewTreeObserver = activity.window.decorView.viewTreeObserver
    return ReflectionHelpers.getField<Collection<Any>?>(observer, "mOnWindowFocusListeners")
      ?.count { it.javaClass.name.startsWith("com.mekari.") } ?: 0
  }

  private fun assertWaiting() {
    assertTrue(outcomes.isEmpty() && queued.isEmpty())
    assertEquals("no check runs during the wait", 0, reads)
  }

  private fun assertNotActive(report: IntegrityReport) {
    assertEquals(10, report.checks.size)
    assertTrue(report.checks.filter { it.id.startsWith("android.") }.all {
      it.outcome == IntegrityCheckOutcome.UNAVAILABLE && it.reason == "app_not_active"
    })
    assertTrue("signals are still reported", report.signals.any { it.type == HardeningSignalType.ROOT })
  }

  private fun assertActive(report: IntegrityReport) = assertTrue(report.checks.none { it.reason == "app_not_active" })

  /** One completion, nothing left behind, and a second report works normally. */
  private fun assertEndedCleanly(vararg activities: Activity) {
    assertEquals("completed exactly once", 1, outcomes.size)
    assertTrue(timers.all { it.cancelled })
    activities.forEach { assertEquals(0, listeners(it)) }
    assertNull(ReflectionHelpers.getField<Any?>(kit, "focusWait"))
    assertEquals(environments, released)
    timers.toList().forEach { it.task.run() }
    runWorker()
    assertEquals("late timers do nothing", 1, outcomes.size)

    outcomes.clear()
    kit.attachActivity(focused().get())
    report()
    runWorker()
    assertActive(outcomes.single().getOrThrow())
  }

  @Test fun focusStartsTheChecksAtOnce() {
    val controller = unfocused()
    kit.attachActivity(controller.get())
    report()
    assertWaiting()
    assertEquals(listOf(2_000L), timers.map { it.delayMs })
    assertEquals(1, listeners(controller.get()))

    Thread.sleep(5)
    val beforeFocus = isoTimestamp()
    controller.windowFocusChanged(true)
    assertEquals("queued without a further delay", 1, queued.size)
    runWorker()
    val report = outcomes.single().getOrThrow()
    assertActive(report)
    assertTrue("observedAt is taken after the wait", report.observedAt >= beforeFocus)
    assertEndedCleanly(controller.get())
  }

  @Test fun reportRequestedInOnCreateWaitsForTheFirstFocus() {
    val controller = Robolectric.buildActivity(Activity::class.java).create()
    kit.attachActivity(controller.get())
    report()
    assertWaiting()
    controller.start().postCreate(null).resume().visible().windowFocusChanged(true)
    runWorker()
    assertActive(outcomes.single().getOrThrow())
    assertEndedCleanly(controller.get())
  }

  @Test fun focusedActivityIsNotDelayed() {
    kit.attachActivity(focused().get())
    report()
    assertTrue(timers.isEmpty())
    assertEquals(1, queued.size)
  }

  @Test fun noActivityAnswersAtOnce() {
    report()
    assertTrue(timers.isEmpty())
    runWorker()
    assertNotActive(outcomes.single().getOrThrow())
    assertEndedCleanly()
  }

  @Test fun limitEndsTheWaitWithSignals() {
    val controller = unfocused()
    kit.attachActivity(controller.get())
    report()
    assertWaiting()
    expire()
    runWorker()
    assertNotActive(outcomes.single().getOrThrow())
    assertEndedCleanly(controller.get())
  }

  @Test fun focusLostWhileRunningIsNotRetried() {
    val controller = unfocused()
    kit.attachActivity(controller.get())
    report()
    controller.windowFocusChanged(true)
    controller.windowFocusChanged(false)
    runWorker()
    assertNotActive(outcomes.single().getOrThrow())
    assertEquals(1, timers.size)
    assertEndedCleanly(controller.get())
  }

  @Test fun cancelEndsTheWaitAtOnce() {
    val controller = unfocused()
    kit.attachActivity(controller.get())
    report()
    kit.cancelReports()
    assertEquals("report_cancelled", outcomes.single().exceptionOrNull()?.message)
    controller.windowFocusChanged(true)
    assertTrue(queued.isEmpty())
    assertEquals(0, reads)
    assertEndedCleanly(controller.get())
  }

  @Test fun reportStartedFromACancelledCompletionKeepsItsSlot() {
    kit.attachActivity(unfocused().get())
    kit.report { kit.report { outcomes += it } }
    kit.cancelReports()
    var second: Result<IntegrityReport>? = null
    kit.report { second = it }
    assertEquals("report_busy", second?.exceptionOrNull()?.message)
    expire()
    runWorker()
    assertNotActive(outcomes.single().getOrThrow())
  }

  @Test fun detachingTheActivityEndsTheWait() {
    val controller = unfocused()
    kit.attachActivity(controller.get())
    report()
    kit.detachActivity()
    assertEquals(1, queued.size)
    runWorker()
    assertNotActive(outcomes.single().getOrThrow())
    assertEndedCleanly(controller.get())
  }

  @Test fun anotherActivityIsWaitedForWithinTheSameLimit() {
    val first = unfocused()
    val second = unfocused()
    kit.attachActivity(first.get())
    report()
    kit.attachActivity(second.get())
    kit.attachActivity(second.get())
    assertWaiting()
    assertEquals("the limit does not start again", 1, timers.size)
    assertEquals(listOf(0, 1), listOf(listeners(first.get()), listeners(second.get())))
    first.windowFocusChanged(true)
    assertWaiting()
    second.windowFocusChanged(true)
    runWorker()
    assertActive(outcomes.single().getOrThrow())
    assertEndedCleanly(first.get(), second.get())
  }

  @Test fun limitStillAppliesAfterTheActivityChanged() {
    val first = unfocused()
    val second = unfocused()
    kit.attachActivity(first.get())
    report()
    kit.attachActivity(second.get())
    expire()
    runWorker()
    assertNotActive(outcomes.single().getOrThrow())
    assertEndedCleanly(first.get(), second.get())
  }

  @Test fun attachingAFocusedActivityEndsTheWait() {
    val first = unfocused()
    val second = focused()
    kit.attachActivity(first.get())
    report()
    kit.attachActivity(second.get())
    runWorker()
    assertActive(outcomes.single().getOrThrow())
    assertEndedCleanly(first.get(), second.get())
  }

  @Test fun invalidInputAndBusyAnswerDuringAWait() {
    kit.attachActivity(unfocused().get())
    val immediate = mutableListOf<String?>()
    fun record(result: Result<IntegrityReport>) { immediate += result.exceptionOrNull()?.message }
    kit.report(challenge = "short", completion = ::record)
    kit.report(baseline = IntegrityBaseline(androidInstallerPackages = setOf("bad name")), completion = ::record)
    assertTrue(timers.isEmpty())
    report()
    kit.report(completion = ::record)
    kit.report(challenge = "short", completion = ::record)
    assertEquals(listOf("invalid_challenge", "invalid_baseline", "report_busy", "invalid_challenge"), immediate)
    assertWaiting()
  }

  @Test fun failingCheckAfterAWaitFreesTheSlot() {
    val controller = unfocused()
    kit.attachActivity(controller.get())
    report()
    controller.windowFocusChanged(true)
    failure = LinkageError("probe")
    runWorker()
    failure = null
    assertEquals("probe", outcomes.single().exceptionOrNull()?.message)
    assertEndedCleanly(controller.get())
  }

  @Test fun everyEndingDropsTheViewAndTheTimer() {
    val endings = listOf<(ActivityController<Activity>) -> Unit>(
      { it.windowFocusChanged(true) }, { expire() }, { kit.cancelReports() }, { kit.detachActivity() }
    )
    for (end in endings) {
      val controller = unfocused()
      kit.attachActivity(controller.get())
      report()
      val wait = ReflectionHelpers.getField<Any>(kit, "focusWait")
      assertEquals(controller.get().window.decorView, ReflectionHelpers.getField<Any?>(wait, "decorView"))
      end(controller)
      for (field in listOf("decorView", "cancelTimer")) assertNull(ReflectionHelpers.getField<Any?>(wait, field))
      assertEquals(0, listeners(controller.get()))
      runWorker()
    }
    assertEquals(endings.size, outcomes.size)
  }

  @Test fun waitThatEndsAtOnceLeavesNothingBehind() {
    val answers = mutableListOf(false)
    val kit = MobileHardeningKit(
      context, files, { MonitorEnv(Executor { it.run() }, { it.run() }, { _, _ -> ({ }) }) }, evidence,
      reportForeground = { answers.isEmpty() || answers.removeAt(0) }
    )
    kit.attachActivity(focused().get())
    kit.report { outcomes += it }
    assertActive(outcomes.single().getOrThrow())
    assertNull(ReflectionHelpers.getField<Any?>(kit, "focusWait"))
  }
}
