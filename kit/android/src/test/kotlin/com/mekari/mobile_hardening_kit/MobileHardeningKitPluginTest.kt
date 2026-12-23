package com.mekari.mobile_hardening_kit

import android.app.Activity
import android.hardware.display.DisplayManager
import android.os.Build
import android.os.Looper
import android.provider.Settings
import android.view.WindowManager
import io.flutter.embedding.engine.plugins.FlutterPlugin
import io.flutter.embedding.engine.plugins.activity.ActivityPluginBinding
import io.flutter.plugin.common.BinaryMessenger
import io.flutter.plugin.common.EventChannel
import io.flutter.plugin.common.MethodCall
import io.flutter.plugin.common.MethodChannel
import java.util.concurrent.Executor
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.mockito.Mockito.mock
import org.mockito.Mockito.verify
import org.mockito.Mockito.`when`
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config
import org.robolectric.annotation.Implementation
import org.robolectric.annotation.Implements
import org.robolectric.annotation.RealObject
import org.robolectric.shadow.api.Shadow
import org.robolectric.shadows.ShadowDisplayManager
import org.robolectric.util.ReflectionHelpers

private class RecordingResult : MethodChannel.Result {
  var success: Any? = null
  var succeeded = false
  var notImplemented = false
  var errorCode: String? = null
  var errorThread: Thread? = null
  var successThread: Thread? = null

  override fun success(result: Any?) {
    succeeded = true
    success = result
    successThread = Thread.currentThread()
  }

  override fun error(errorCode: String, errorMessage: String?, errorDetails: Any?) {
    this.errorCode = errorCode
    errorThread = Thread.currentThread()
  }

  override fun notImplemented() {
    notImplemented = true
  }
}

private class RecordingSink : EventChannel.EventSink {
  val events = mutableListOf<Any?>()

  override fun success(event: Any?) {
    events += event
  }

  override fun error(errorCode: String, errorMessage: String?, errorDetails: Any?) =
    throw AssertionError("unexpected error $errorCode")

  override fun endOfStream() = Unit
}

/** Robolectric does not model presentation categories; treat every display as a presentation candidate. */
@Implements(DisplayManager::class)
class PresentationDisplayManagerShadow : ShadowDisplayManager() {
  @RealObject
  private lateinit var manager: DisplayManager

  @Implementation
  @Suppress("UNUSED_PARAMETER", "DEPRECATION")
  fun getDisplays(category: String?): Array<android.view.Display> =
    Shadow.directlyOn(manager, DisplayManager::class.java).getDisplays(null)
}

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [33])
class MobileHardeningKitPluginTest {
  private val context = RuntimeEnvironment.getApplication()
  private val messenger = mock(BinaryMessenger::class.java)
  private val plugin = MobileHardeningKitPlugin()
  private var originalTags: Any? = null

  @Before
  fun setUp() {
    originalTags = ReflectionHelpers.getStaticField<Any?>(Build::class.java, "TAGS")
    ReflectionHelpers.setStaticField(Build::class.java, "TAGS", "release-keys")
    val binding = mock(FlutterPlugin.FlutterPluginBinding::class.java)
    `when`(binding.applicationContext).thenReturn(context)
    `when`(binding.binaryMessenger).thenReturn(messenger)
    plugin.onAttachedToEngine(binding)
  }

  @After
  fun tearDown() {
    ReflectionHelpers.setStaticField(Build::class.java, "TAGS", originalTags)
  }

  private fun call(method: String, arguments: Any? = null): RecordingResult =
    RecordingResult().also { plugin.onMethodCall(MethodCall(method, arguments), it) }

  /** `snapshot` runs on the plugin's worker and completes on the main looper; wait for it. */
  private fun callAsync(method: String, arguments: Any? = null): RecordingResult {
    val result = call(method, arguments)
    val deadline = System.nanoTime() + 10_000_000_000L
    while (!result.succeeded && result.errorCode == null && System.nanoTime() < deadline) {
      shadowOf(Looper.getMainLooper()).idle()
      Thread.sleep(5)
    }
    assertEquals("unexpected error ${result.errorCode}", null, result.errorCode)
    assertTrue("call did not complete", result.succeeded)
    return result
  }

  private fun attach(activity: Activity) {
    val binding = mock(ActivityPluginBinding::class.java)
    `when`(binding.activity).thenReturn(activity)
    plugin.onAttachedToActivity(binding)
  }

  private fun isSecure(activity: Activity) =
    (activity.window.attributes.flags and WindowManager.LayoutParams.FLAG_SECURE) != 0

  @Test
  fun snapshotWithoutArgumentsReturnsSchemaMaps() {
    ReflectionHelpers.setStaticField(Build::class.java, "TAGS", "test-keys")
    val result = callAsync("snapshot")
    val signal = (result.success as List<*>).single() as Map<*, *>
    assertEquals("root", signal["type"])
    assertTrue(signal["observedAt"] is String)
    assertEquals(mapOf("testKeys" to true, "techniques" to listOf("buildTags")), signal["metadata"])
  }

  @Test
  fun snapshotDecodesTrustedPackagesIgnoringNonStrings() {
    Settings.Secure.putString(
      context.contentResolver,
      Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES,
      "com.trusted/.S:com.other/.S"
    )
    val result = callAsync(
      "snapshot",
      mapOf("trustedAccessibilityPackages" to listOf("com.trusted", 5, null))
    )
    val signal = (result.success as List<*>).single() as Map<*, *>
    assertEquals("accessibilityUnrecognized", signal["type"])
    assertEquals(mapOf("serviceCount" to 1), signal["metadata"])
  }

  @Test
  fun snapshotForwardsExpectedCertificate() {
    val result = callAsync(
      "snapshot",
      mapOf("expectedSigningCertificateSha256" to "ab".repeat(32))
    )
    val signal = (result.success as List<*>).single() as Map<*, *>
    assertEquals("signatureMismatch", signal["type"])
  }

  @Test
  fun snapshotRunsOnABackgroundThreadAndCompletesOnTheMainThread() {
    val result = call("snapshot")
    assertFalse("the platform thread is not blocked by the scan", result.succeeded)
    val result2 = callAsync("snapshot")
    assertEquals(Looper.getMainLooper().thread, result2.successThread)
  }

  @Test
  fun snapshotFailuresAreReportedAsErrorsOnTheMainThread() {
    val failing = mock(MobileHardeningKit::class.java)
    `when`(failing.snapshot(HardeningConfig())).thenThrow(IllegalStateException("boom"))
    ReflectionHelpers.setField(plugin, "kit", failing)
    val result = call("snapshot")
    val deadline = System.nanoTime() + 10_000_000_000L
    while (result.errorCode == null && System.nanoTime() < deadline) {
      shadowOf(Looper.getMainLooper()).idle()
      Thread.sleep(5)
    }
    assertEquals("snapshot_failed", result.errorCode)
    assertEquals(Looper.getMainLooper().thread, result.errorThread)
  }

  @Test
  fun snapshotAfterEngineDetachIsRejectedCleanly() {
    plugin.onDetachedFromEngine(mock(FlutterPlugin.FlutterPluginBinding::class.java))
    assertEquals("unavailable", call("snapshot").errorCode)
    plugin.onDetachedFromEngine(mock(FlutterPlugin.FlutterPluginBinding::class.java))
    assertEquals("unavailable", call("snapshot").errorCode)
  }

  @Test
  fun snapshotAfterTheWorkerIsShutDownIsRejectedCleanly() {
    val worker = ReflectionHelpers.getField<java.util.concurrent.ExecutorService>(plugin, "worker")
    worker.shutdown()
    assertEquals("unavailable", call("snapshot").errorCode)
  }

  @Test
  fun screenProtectionMapsArgumentsAndReturnsTheState() {
    val activity = Robolectric.buildActivity(Activity::class.java).setup().get()
    attach(activity)

    val result = call(
      "setScreenProtection",
      mapOf("blockCapture" to true, "obscureWhileCaptured" to true, "obscureAppSwitcher" to true)
    )
    assertEquals(
      mapOf(
        "captureBlocked" to true, "obscuresWhileCaptured" to true,
        "obscuresAppSwitcher" to true, "unavailable" to emptyList<String>()
      ),
      result.success
    )
    assertTrue(isSecure(activity))

    val partial = call("setScreenProtection", mapOf("obscureAppSwitcher" to true))
    assertEquals(
      mapOf(
        "captureBlocked" to false, "obscuresWhileCaptured" to false,
        "obscuresAppSwitcher" to true, "unavailable" to emptyList<String>()
      ),
      partial.success
    )
    assertFalse(isSecure(activity))

    call("setScreenProtection", mapOf("blockCapture" to true))
    val missing = call("setScreenProtection", null)
    assertEquals(false, (missing.success as Map<*, *>)["captureBlocked"])
    assertFalse("missing arguments disable protection", isSecure(activity))
  }

  @Test
  fun screenProtectionWithoutActivityReportsNoActivity() {
    val result = call("setScreenProtection", mapOf("blockCapture" to true))
    assertEquals(listOf("blockCapture:noActivity"), (result.success as Map<*, *>)["unavailable"])
  }

  @Test
  fun theOldMethodNameIsNotImplemented() {
    assertTrue(call("setScreenProtectionEnabled", mapOf("enabled" to true)).notImplemented)
  }

  @Test
  fun unknownMethodsAreNotImplemented() {
    assertTrue(call("nope").notImplemented)
  }

  @Test
  @Config(shadows = [PresentationDisplayManagerShadow::class])
  fun eventStreamDeliversDisplayChangesUntilCancelled() {
    val sink = RecordingSink()
    plugin.onListen(null, sink)
    ShadowDisplayManager.addDisplay("w800dp-h480dp")
    shadowOf(Looper.getMainLooper()).idle()
    val event = sink.events.first() as Map<*, *>
    assertEquals("externalDisplay", event["type"])

    plugin.onCancel(null)
    val count = sink.events.size
    ShadowDisplayManager.addDisplay("w800dp-h480dp")
    shadowOf(Looper.getMainLooper()).idle()
    assertEquals(count, sink.events.size)
  }

  @Test
  fun activityLifecycleRestoresWindowFlagsAndReattaches() {
    val activity = Robolectric.buildActivity(Activity::class.java).setup().get()
    val binding = mock(ActivityPluginBinding::class.java)
    `when`(binding.activity).thenReturn(activity)
    plugin.onAttachedToActivity(binding)
    call("setScreenProtection", mapOf("blockCapture" to true))
    assertTrue(isSecure(activity))

    plugin.onDetachedFromActivityForConfigChanges()
    assertFalse("detach restores the original window state", isSecure(activity))

    plugin.onReattachedToActivityForConfigChanges(binding)
    assertTrue("protection preference survives a config change", isSecure(activity))

    plugin.onDetachedFromActivity()
    assertFalse(isSecure(activity))
  }

  @Test
  fun detachingFromEngineClearsChannelHandlers() {
    val binding = mock(FlutterPlugin.FlutterPluginBinding::class.java)
    plugin.onDetachedFromEngine(binding)
    verify(messenger).setMessageHandler("mobile_hardening_kit", null)
    verify(messenger).setMessageHandler("mobile_hardening_kit/events", null)
    verify(messenger).setMessageHandler("mobile_hardening_kit/integrity_events", null)
  }

  /** Monitor passes run on a background executor and post to the main looper; wait for them. */
  private fun awaitEvents(sink: RecordingSink, count: Int) {
    val deadline = System.nanoTime() + 10_000_000_000L
    while (sink.events.size < count && System.nanoTime() < deadline) {
      shadowOf(Looper.getMainLooper()).idle()
      Thread.sleep(10)
    }
    assertTrue("expected $count events, got ${sink.events.size}", sink.events.size >= count)
  }

  private fun types(sink: RecordingSink) = sink.events.map { (it as Map<*, *>)["type"] }

  @Test
  fun integrityStreamDeliversTheStartPassWithChangeAndTrigger() {
    ReflectionHelpers.setStaticField(Build::class.java, "TAGS", "test-keys")
    val sink = RecordingSink()
    plugin.integrityHandler.onListen(
      mapOf("intervalMs" to 60_000, "checkOnResume" to false), sink
    )
    awaitEvents(sink, 1)
    val event = sink.events.single() as Map<*, *>
    assertEquals("root", event["type"])
    val metadata = event["metadata"] as Map<*, *>
    assertEquals("detected", metadata["change"])
    assertEquals("start", metadata["trigger"])
    plugin.integrityHandler.onCancel(null)
  }

  @Test
  fun integrityStreamAppliesCertificateAndTrustedPackagesFromTheListenArguments() {
    Settings.Secure.putString(
      context.contentResolver, Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES,
      "com.trusted/.S:com.other/.S"
    )
    val sink = RecordingSink()
    plugin.integrityHandler.onListen(
      mapOf(
        "expectedSigningCertificateSha256" to "ab".repeat(32),
        "trustedAccessibilityPackages" to listOf("com.trusted", 5, null)
      ),
      sink
    )
    awaitEvents(sink, 2)
    assertEquals(listOf("accessibilityUnrecognized", "signatureMismatch"), types(sink).sortedBy { it.toString() })
    plugin.integrityHandler.onCancel(null)
  }

  @Test
  fun integrityStreamFallsBackToDefaultsForMissingOrInvalidArguments() {
    ReflectionHelpers.setStaticField(Build::class.java, "TAGS", "test-keys")
    for (arguments in listOf(
      null, "bad", mapOf("intervalMs" to "soon", "checkOnResume" to "yes",
        "expectedSigningCertificateSha256" to 7, "trustedAccessibilityPackages" to "x")
    )) {
      val sink = RecordingSink()
      plugin.integrityHandler.onListen(arguments, sink)
      awaitEvents(sink, 1)
      assertEquals(listOf("root"), types(sink))
      plugin.integrityHandler.onCancel(null)
    }
  }

  @Test
  fun checkIntegrityNowReturnsNullAndRunsAManualPassOnlyWhileMonitoring() {
    ReflectionHelpers.setStaticField(Build::class.java, "TAGS", "test-keys")
    val idle = call("checkIntegrityNow")
    assertTrue(idle.succeeded)
    assertEquals(null, idle.success)

    val sink = RecordingSink()
    plugin.integrityHandler.onListen(null, sink)
    awaitEvents(sink, 1)
    ReflectionHelpers.setStaticField(Build::class.java, "TAGS", "release-keys")
    val manual = call("checkIntegrityNow")
    assertTrue(manual.succeeded)
    awaitEvents(sink, 2)
    val cleared = (sink.events[1] as Map<*, *>)["metadata"] as Map<*, *>
    assertEquals("cleared", cleared["change"])
    assertEquals("manual", cleared["trigger"])
    plugin.integrityHandler.onCancel(null)
  }

  @Test
  fun cancelStopsIntegrityDelivery() {
    ReflectionHelpers.setStaticField(Build::class.java, "TAGS", "test-keys")
    val sink = RecordingSink()
    plugin.integrityHandler.onListen(null, sink)
    awaitEvents(sink, 1)
    plugin.integrityHandler.onCancel(null)
    ReflectionHelpers.setStaticField(Build::class.java, "TAGS", "release-keys")
    call("checkIntegrityNow")
    Thread.sleep(200)
    shadowOf(Looper.getMainLooper()).idle()
    assertEquals(1, sink.events.size)
  }

  @Test
  fun reportMethodSerializesCanonicalChecksWithoutStartingEitherStream() {
    val result = callAsync("report")
    @Suppress("UNCHECKED_CAST")
    val report = result.success as Map<String, Any>
    assertEquals("mhk/integrity-report@1", report["schema"])
    @Suppress("UNCHECKED_CAST")
    val checks = report["checks"] as List<Map<String, Any>>
    assertEquals(listOf(
      "android.signer.matches_expected", "android.install_source.matches_expected",
      "android.native_libraries.match_expected", "ios.bundled_images.match_expected",
      "android.debuggable", "android.app.virtual_host", "android.app.secondary_profile",
      "ios.signing_identity.matches_expected", "android.accessibility.control_risk", "android.signer.apk_consistent"
    ), checks.map { it["id"] })
    assertTrue(report["signals"] is List<*>)
    assertFalse(report.containsKey("challenge"))
    assertTrue(report["payload"] is String)
  }

  @Test
  fun reportEchoesTheChallengeAndHashesThePayload() {
    val challenge = "server-nonce_0123456789"
    val report = callAsync("report", mapOf("challenge" to challenge)).success as Map<*, *>
    assertEquals(challenge, report["challenge"])
    val payload = report["payload"] as String
    val json = org.json.JSONObject(payload)
    assertEquals(challenge, json.getString("challenge"))
    assertEquals(report["observedAt"], json.getString("observedAt"))
    assertFalse(json.has("payload") || json.has("payloadSha256"))
    val digest = java.security.MessageDigest.getInstance("SHA-256").digest(payload.toByteArray())
    assertEquals(java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(digest), report["payloadSha256"])
  }

  @Test
  fun engineDetachCancelsAReportThatWaitsForFocus() {
    val activity = Robolectric.buildActivity(Activity::class.java).setup().windowFocusChanged(false).get()
    attach(activity)
    val waiting = call("report")
    shadowOf(Looper.getMainLooper()).idle()
    assertFalse(waiting.succeeded)
    assertEquals("report_busy", call("report").errorCode)
    plugin.onDetachedFromEngine(mock(FlutterPlugin.FlutterPluginBinding::class.java))
    assertEquals("report_cancelled", waiting.errorCode)
    shadowOf(Looper.getMainLooper()).idleFor(java.time.Duration.ofSeconds(5))
    assertFalse("answered once", waiting.succeeded)
  }

  @Test
  fun activityDetachAnswersAReportThatWaitsForFocus() {
    val activity = Robolectric.buildActivity(Activity::class.java).setup().windowFocusChanged(false).get()
    attach(activity)
    val waiting = call("report")
    plugin.onDetachedFromActivityForConfigChanges()
    val deadline = System.nanoTime() + 10_000_000_000L
    while (!waiting.succeeded && System.nanoTime() < deadline) {
      shadowOf(Looper.getMainLooper()).idle()
      Thread.sleep(5)
    }
    val checks = (waiting.success as Map<*, *>)["checks"] as List<*>
    assertEquals("app_not_active", (checks.first() as Map<*, *>)["reason"])
    assertTrue(callAsync("report").succeeded)
  }

  @Test
  fun invalidChallengeHasItsOwnErrorAndDoesNotBlockTheNextReport() {
    for (challenge in listOf("short", "a".repeat(129), "a".repeat(16) + "=", 7, listOf("a".repeat(16)))) {
      assertEquals("invalid_challenge", call("report", mapOf("challenge" to challenge)).errorCode)
    }
    assertTrue(callAsync("report", mapOf("challenge" to null)).succeeded)
  }

  @Test
  @Config(sdk = [34])
  fun interactionProtectionMapsArgumentsAndActivityLifecycle() {
    shadowOf(context).grantPermissions("android.permission.HIDE_OVERLAY_WINDOWS")
    val all = mapOf("hideOverlays" to true, "filterObscuredTouches" to true, "restrictAccessibility" to true)
    fun state(applied: Boolean, vararg unavailable: String) = mapOf(
      "overlaysHidden" to applied, "obscuredTouchesFiltered" to applied, "accessibilityRestricted" to applied,
      "unavailable" to unavailable.toList()
    )
    assertEquals(
      state(false, "hideOverlays:noActivity", "filterObscuredTouches:noActivity", "restrictAccessibility:noActivity"),
      call("setInteractionProtection", all).success
    )
    val activity = Robolectric.buildActivity(Activity::class.java).setup().get()
    attach(activity)
    assertTrue(activity.window.decorView.filterTouchesWhenObscured)
    assertEquals(state(true), call("setInteractionProtection", all).success)
    plugin.onDetachedFromActivity()
    assertFalse(activity.window.decorView.filterTouchesWhenObscured)
    attach(activity)
    assertEquals(state(false), call("setInteractionProtection").success)
    assertFalse(activity.window.decorView.filterTouchesWhenObscured)
  }

  @Test
  fun checkLocationReturnsOneCheckMapOffTheMainThread() {
    val pending = call("checkLocation")
    assertFalse("the platform thread is not blocked", pending.succeeded)
    val result = callAsync("checkLocation")
    assertEquals(
      mapOf(
        "id" to "android.location.mock", "outcome" to "unavailable",
        "reason" to "location_permission_not_granted", "evidence" to emptyMap<String, Any>()
      ),
      result.success
    )
    assertEquals(Looper.getMainLooper().thread, result.successThread)
  }

  @Test
  fun checkLocationFailuresAndDetachUseErrors() {
    val failing = mock(MobileHardeningKit::class.java)
    `when`(failing.checkLocation()).thenThrow(IllegalStateException("boom"))
    ReflectionHelpers.setField(plugin, "kit", failing)
    val result = call("checkLocation")
    val deadline = System.nanoTime() + 10_000_000_000L
    while (result.errorCode == null && System.nanoTime() < deadline) {
      shadowOf(Looper.getMainLooper()).idle()
      Thread.sleep(5)
    }
    assertEquals("location_failed", result.errorCode)
    ReflectionHelpers.getField<java.util.concurrent.ExecutorService>(plugin, "worker").shutdown()
    assertEquals("unavailable", call("checkLocation").errorCode)
  }

  @Test
  fun reportRejectsMalformedBaselineWithDedicatedError() {
    val result = call("report", mapOf("baseline" to mapOf("androidInstallerPackages" to "not-a-list")))
    assertEquals("invalid_baseline", result.errorCode)
  }

  @Test
  fun reportRejectsMalformedArgumentsAndBaselineFields() {
    val invalidArguments = listOf(
      "not a map",
      mapOf("trustedAccessibilityPackages" to listOf("com.example", 7)),
      mapOf("baseline" to "not a map"),
      mapOf("baseline" to mapOf("unknownField" to emptyList<String>())),
      mapOf("baseline" to mapOf("androidInstallerPackages" to listOf("com.example", 7))),
      mapOf("baseline" to mapOf("iosBundledImages" to "not a list")),
      mapOf("baseline" to mapOf("iosTeamIdentifiers" to "not a list")),
      mapOf("baseline" to mapOf("iosTeamIdentifiers" to listOf(7))),
      mapOf("baseline" to mapOf("androidNativeLibraryDigests" to "not a map")),
      mapOf("baseline" to mapOf("androidNativeLibraryDigests" to mapOf(7 to "digest"))),
      mapOf("baseline" to mapOf("androidNativeLibraryDigests" to mapOf("lib/x/libapp.so" to 7)))
    )
    for (arguments in invalidArguments) {
      assertEquals("invalid_baseline", call("report", arguments).errorCode)
    }
  }

  @Test
  fun reportAcceptsAllSupportedBaselineFields() {
    val result = callAsync(
      "report",
      mapOf(
        "expectedSigningCertificateSha256" to "ab".repeat(32),
        "trustedAccessibilityPackages" to listOf("com.example.trusted"),
        "baseline" to mapOf(
          "androidInstallerPackages" to listOf("com.example.store"),
          "androidNativeLibraryDigests" to mapOf("lib/arm64-v8a/libapp.so" to "cd".repeat(32)),
          "iosBundledImages" to listOf("Frameworks/example.framework/example"),
          "iosTeamIdentifiers" to listOf("ABCDE12345")
        )
      )
    )
    assertEquals("mhk/integrity-report@1", (result.success as Map<*, *>)["schema"])
  }

  @Test
  fun realReportCallWhileBothStreamsAreActiveDoesNotOwnTheirRegistrations() {
    ReflectionHelpers.setStaticField(Build::class.java, "TAGS", "test-keys")
    val screenSink = RecordingSink()
    val integritySink = RecordingSink()
    plugin.onListen(null, screenSink)
    plugin.integrityHandler.onListen(null, integritySink)
    awaitEvents(integritySink, 1)

    val report = callAsync("report")
    assertTrue(report.succeeded)
    val screenCount = screenSink.events.size
    val integrityCount = integritySink.events.size
    plugin.onCancel(null)
    plugin.integrityHandler.onCancel(null)
    ReflectionHelpers.setStaticField(Build::class.java, "TAGS", "release-keys")
    call("checkIntegrityNow")
    Thread.sleep(200)
    shadowOf(Looper.getMainLooper()).idle()
    assertEquals(screenCount, screenSink.events.size)
    assertEquals(integrityCount, integritySink.events.size)
  }

  @Test
  fun reportBusyAndEngineDetachUseDedicatedCancellationErrors() {
    var queued: Runnable? = null
    val env = MonitorEnv(Executor { queued = it }, { it.run() }, { _, _ -> ({ }) }, {})
    val evidence = object : PackageEvidence {
      override fun signingDigests() = emptySet<String>()
      override fun installerPackage(): String? = null
      override fun managerPackages() = emptySet<String>()
    }
    val testKit = MobileHardeningKit(
      context, SystemFiles, { env }, evidence,
      reportForeground = { true }
    )
    ReflectionHelpers.setField(plugin, "kit", testKit)
    val first = call("report")
    val second = call("report")
    assertEquals("report_busy", second.errorCode)
    assertEquals(null, first.errorCode)
    plugin.onDetachedFromEngine(mock(FlutterPlugin.FlutterPluginBinding::class.java))
    assertEquals("report_cancelled", first.errorCode)
    assertTrue(queued != null)
  }

  @Test
  fun reportMapsKnownAndUnknownFailuresToMethodChannelErrors() {
    val failures = listOf(
      "report_busy" to "report_busy",
      "report_cancelled" to "report_cancelled",
      "invalid_baseline" to "invalid_baseline",
      "invalid_challenge" to "invalid_challenge",
      "unexpected" to "report_failed"
    )
    for ((message, expectedCode) in failures) {
      val failing = mock(MobileHardeningKit::class.java) { invocation ->
        val callback = invocation.getArgument<(Result<IntegrityReport>) -> Unit>(invocation.arguments.lastIndex)
        callback(Result.failure(IllegalStateException(message)))
        null
      }
      ReflectionHelpers.setField(plugin, "kit", failing)
      assertEquals(expectedCode, call("report").errorCode)
    }
  }

  @Test
  fun cancelledReportIgnoresLateDeliveryAndAllowsAnotherReport() {
    var completion: ((Result<IntegrityReport>) -> Unit)? = null
    val delayed = mock(MobileHardeningKit::class.java) { invocation ->
      if (invocation.method.name == "report") {
        completion = invocation.getArgument(invocation.arguments.lastIndex)
        null
      } else {
        org.mockito.Answers.RETURNS_DEFAULTS.answer(invocation)
      }
    }
    ReflectionHelpers.setField(plugin, "kit", delayed)
    val cancelled = call("report")
    plugin.onDetachedFromEngine(mock(FlutterPlugin.FlutterPluginBinding::class.java))
    assertEquals("report_cancelled", cancelled.errorCode)
    completion?.invoke(Result.failure(IllegalStateException("late")))
    assertEquals("report_cancelled", cancelled.errorCode)
  }

  @Test
  fun engineDetachStopsMonitoring() {
    ReflectionHelpers.setStaticField(Build::class.java, "TAGS", "test-keys")
    val sink = RecordingSink()
    plugin.integrityHandler.onListen(null, sink)
    awaitEvents(sink, 1)
    plugin.onDetachedFromEngine(mock(FlutterPlugin.FlutterPluginBinding::class.java))
    Thread.sleep(200)
    shadowOf(Looper.getMainLooper()).idle()
    assertEquals(1, sink.events.size)
  }
}
