package com.mekari.mobile_hardening_kit

import android.os.Handler
import android.os.Looper
import io.flutter.embedding.engine.plugins.FlutterPlugin
import io.flutter.embedding.engine.plugins.activity.ActivityAware
import io.flutter.embedding.engine.plugins.activity.ActivityPluginBinding
import io.flutter.plugin.common.EventChannel
import io.flutter.plugin.common.MethodCall
import io.flutter.plugin.common.MethodChannel
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.RejectedExecutionException

/** Flutter adapter: maps channel calls and activity lifecycle onto [MobileHardeningKit]. */
class MobileHardeningKitPlugin : FlutterPlugin, MethodChannel.MethodCallHandler,
    EventChannel.StreamHandler, ActivityAware {
  private lateinit var kit: MobileHardeningKit
  private lateinit var methods: MethodChannel
  private lateinit var events: EventChannel
  private lateinit var integrityEvents: EventChannel

  /** Runs `snapshot` and `checkLocation`, which do blocking system reads, off the platform thread. */
  private var worker: ExecutorService? = null
  private val mainHandler = Handler(Looper.getMainLooper())
  private var pendingReportResult: MethodChannel.Result? = null

  /** Integrity-monitor stream; separate from the screen-events handler (the plugin itself). */
  internal val integrityHandler = object : EventChannel.StreamHandler {
    override fun onListen(arguments: Any?, eventSink: EventChannel.EventSink) {
      val args = arguments as? Map<*, *>
      val interval = (args?.get("intervalMs") as? Number)?.toLong() ?: DEFAULT_INTERVAL_MS
      kit.startMonitoring(
        IntegrityMonitorConfig(
          intervalMs = interval,
          checkOnResume = args?.get("checkOnResume") as? Boolean ?: true
        ),
        { eventSink.success(it.toMap()) },
        HardeningConfig(
          args?.get("expectedSigningCertificateSha256") as? String,
          (args?.get("trustedAccessibilityPackages") as? List<*>)
            ?.mapNotNull { it as? String }?.toSet().orEmpty()
        )
      )
    }

    override fun onCancel(arguments: Any?) = kit.stopMonitoring()
  }

  override fun onAttachedToEngine(binding: FlutterPlugin.FlutterPluginBinding) {
    kit = MobileHardeningKit(binding.applicationContext)
    worker = Executors.newSingleThreadExecutor { task ->
      Thread(task, "mhk-snapshot").apply { isDaemon = true }
    }
    methods = MethodChannel(binding.binaryMessenger, "mobile_hardening_kit")
    events = EventChannel(binding.binaryMessenger, "mobile_hardening_kit/events")
    integrityEvents = EventChannel(binding.binaryMessenger, "mobile_hardening_kit/integrity_events")
    methods.setMethodCallHandler(this)
    events.setStreamHandler(this)
    integrityEvents.setStreamHandler(integrityHandler)
  }

  override fun onMethodCall(call: MethodCall, result: MethodChannel.Result) {
    when (call.method) {
      "snapshot" -> {
        val config = HardeningConfig(
          call.argument<String>("expectedSigningCertificateSha256"),
          call.argument<List<*>>("trustedAccessibilityPackages")
            ?.mapNotNull { it as? String }?.toSet().orEmpty()
        )
        runOffMainThread(result) { kit.snapshot(config).map(HardeningSignal::toMap) }
      }
      "report" -> {
        try {
          val args = when (val arguments = call.arguments) {
            null -> emptyMap<Any, Any>()
            is Map<*, *> -> arguments
            else -> throw IllegalArgumentException("invalid_baseline")
          }
          val config = HardeningConfig(
            args["expectedSigningCertificateSha256"] as? String,
            (args["trustedAccessibilityPackages"] as? List<*>)?.map {
              it as? String ?: throw IllegalArgumentException("invalid_baseline")
            }?.toSet().orEmpty()
          )
          val raw = if (args.containsKey("baseline")) args["baseline"] else emptyMap<Any, Any>()
          val map = raw as? Map<*, *> ?: throw IllegalArgumentException("invalid_baseline")
          if (map.keys.any {
              it != "androidInstallerPackages" && it != "androidNativeLibraryDigests" && it != "iosBundledImages" &&
                it != "iosTeamIdentifiers"
            }) throw IllegalArgumentException("invalid_baseline")
          fun strings(key: String): Set<String> {
            if (!map.containsKey(key)) return emptySet()
            val list = map[key] as? List<*> ?: throw IllegalArgumentException("invalid_baseline")
            return list.map { it as? String ?: throw IllegalArgumentException("invalid_baseline") }.toSet()
          }
          val digestsRaw = if (map.containsKey("androidNativeLibraryDigests")) {
            map["androidNativeLibraryDigests"]
          } else emptyMap<Any, Any>()
          val digestsMap = digestsRaw as? Map<*, *> ?: throw IllegalArgumentException("invalid_baseline")
          val digests = digestsMap.entries.associate {
            (it.key as? String ?: throw IllegalArgumentException("invalid_baseline")) to
              (it.value as? String ?: throw IllegalArgumentException("invalid_baseline"))
          }
          val baseline = IntegrityBaseline(
            strings("androidInstallerPackages"), digests, strings("iosBundledImages"), strings("iosTeamIdentifiers")
          )
          val challenge = args["challenge"]
          if (challenge != null && challenge !is String) {
            result.error("invalid_challenge", "The challenge must be a string.", null)
            return
          }
          if (pendingReportResult != null) {
            result.error("report_busy", "An integrity report is already running.", null)
            return
          }
          pendingReportResult = result
          kit.report(config, baseline, challenge) { outcome ->
            if (pendingReportResult !== result) return@report
            pendingReportResult = null
            outcome.fold(
              { result.success(it.toMap()) },
              { error -> result.error(
                when (error.message) { "report_busy" -> "report_busy"; "report_cancelled" -> "report_cancelled"; "invalid_baseline" -> "invalid_baseline"; "invalid_challenge" -> "invalid_challenge"; else -> "report_failed" },
                error.message, null
              ) }
            )
          }
        } catch (error: Exception) {
          result.error("invalid_baseline", error.message ?: "Invalid integrity baseline.", null)
        }
      }
      "setScreenProtection" -> result.success(
        kit.setScreenProtection(
          ScreenProtection(
            blockCapture = call.argument<Boolean>("blockCapture") ?: false,
            obscureWhileCaptured = call.argument<Boolean>("obscureWhileCaptured") ?: false,
            obscureAppSwitcher = call.argument<Boolean>("obscureAppSwitcher") ?: false
          )
        ).toMap()
      )
      "setInteractionProtection" -> result.success(
        kit.setInteractionProtection(
          InteractionProtection(
            hideOverlays = call.argument<Boolean>("hideOverlays") ?: false,
            filterObscuredTouches = call.argument<Boolean>("filterObscuredTouches") ?: false,
            restrictAccessibility = call.argument<Boolean>("restrictAccessibility") ?: false
          )
        ).toMap()
      )
      "checkLocation" -> runOffMainThread(result, "location_failed") { kit.checkLocation().toMap() }
      "checkIntegrityNow" -> {
        kit.checkIntegrityNow()
        result.success(null)
      }
      else -> result.notImplemented()
    }
  }

  /** Runs [block] on the plugin's worker thread and completes [result] on the main thread. */
  private fun runOffMainThread(
    result: MethodChannel.Result,
    errorCode: String = "snapshot_failed",
    block: () -> Any?
  ) {
    val executor = worker
    if (executor == null) {
      result.error("unavailable", "Plugin is detached from the engine.", null)
      return
    }
    try {
      executor.execute {
        val outcome = runCatching(block)
        mainHandler.post {
          outcome.fold(
            { result.success(it) },
            { result.error(errorCode, it.message, null) }
          )
        }
      }
    } catch (e: RejectedExecutionException) {
      result.error("unavailable", "Plugin is detached from the engine.", null)
    }
  }

  override fun onListen(arguments: Any?, eventSink: EventChannel.EventSink) {
    kit.startObserving { eventSink.success(it.toMap()) }
  }

  override fun onCancel(arguments: Any?) = kit.stopObserving()

  override fun onAttachedToActivity(binding: ActivityPluginBinding) = kit.attachActivity(binding.activity)
  override fun onDetachedFromActivityForConfigChanges() = kit.detachActivity()
  override fun onReattachedToActivityForConfigChanges(binding: ActivityPluginBinding) =
    kit.attachActivity(binding.activity)
  override fun onDetachedFromActivity() = kit.detachActivity()

  override fun onDetachedFromEngine(binding: FlutterPlugin.FlutterPluginBinding) {
    pendingReportResult?.error("report_cancelled", "Plugin detached from engine.", null)
    pendingReportResult = null
    kit.cancelReports()
    kit.detachActivity()
    kit.stopObserving()
    kit.stopMonitoring()
    worker?.shutdown()
    worker = null
    methods.setMethodCallHandler(null)
    events.setStreamHandler(null)
    integrityEvents.setStreamHandler(null)
  }

  private companion object {
    const val DEFAULT_INTERVAL_MS = 30_000L
  }
}
