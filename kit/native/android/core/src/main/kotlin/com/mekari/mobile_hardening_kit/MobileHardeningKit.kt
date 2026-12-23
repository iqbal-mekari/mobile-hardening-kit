package com.mekari.mobile_hardening_kit

import android.annotation.SuppressLint
import android.annotation.TargetApi
import android.app.Activity
import android.content.Context
import android.hardware.display.DisplayManager
import android.location.Location
import android.os.Build
import android.os.Debug
import android.provider.Settings
import android.view.WindowManager
import java.io.File

/**
 * Client-side integrity and display observations. Reports only; never blocks a flow.
 * Signals are heuristic and are not a security boundary.
 *
 * Call from the main thread. Lifecycle: [attachActivity] / [detachActivity] follow the
 * host activity; [startObserving] / [stopObserving] follow the event consumer.
 */
class MobileHardeningKit internal constructor(
  context: Context,
  private val files: FileAccess,
  private val monitorEnv: () -> MonitorEnv = MonitorEnv.Companion::system,
  private val packageEvidence: PackageEvidence = AndroidPackageEvidence(context),
  private val artifactAccess: (Context) -> InstalledArtifactAccess = ::ApkInstalledArtifactAccess,
  private val reportForeground: (() -> Boolean)? = null,
  appEnvironment: AppEnvironment = AndroidAppEnvironment(context.applicationContext, files),
  locationEvidence: LocationEvidence = AndroidLocationEvidence(context.applicationContext),
  accessibilityEvidence: AccessibilityEvidence = AndroidAccessibilityEvidence(context.applicationContext)
) : DisplayManager.DisplayListener {
  constructor(context: Context) : this(context, SystemFiles)

  private val context: Context = context.applicationContext
  private val environmentChecks = AppEnvironmentChecks(appEnvironment)
  private val locationCheck = LocationCheck(locationEvidence)
  private val accessibilityCheck = AccessibilityCheck(accessibilityEvidence)
  private val apkSignerCheck = ApkSignerCheck(packageEvidence, appEnvironment, files::exists)
  private val interactionProtector = InteractionProtector()
  private val displayManager =
    this.context.getSystemService(Context.DISPLAY_SERVICE) as DisplayManager
  private var activity: Activity? = null
  private var listener: HardeningSignalListener? = null
  private var monitor: IntegrityMonitor? = null
  private var protection = ScreenProtection.OFF
  /** Whether this class, not the host, set FLAG_SECURE on the attached window. */
  private var addedSecureFlag = false
  private var recentsOverridden = false
  private var recordingVisible = false
  /** Presentation displays when observing started or at the last event, whichever is later. */
  private var deliveredDisplayCount = 0
  private var screenshotCallback: Any? = null
  private var recordingCallback: Any? = null
  private var recordingWindowManager: WindowManager? = null
  private val reportsInFlight = java.util.concurrent.atomic.AtomicBoolean(false)
  private data class PendingReport(
    val completion: (Result<IntegrityReport>) -> Unit,
    val delivered: java.util.concurrent.atomic.AtomicBoolean,
    val release: () -> Unit
  )
  private val pendingReports = java.util.concurrent.ConcurrentHashMap<java.util.concurrent.Future<*>, PendingReport>()
  /** Set while a report waits for window focus; its checks have not started. */
  private var focusWait: FocusWait? = null

  /**
   * Explicit, pull-only report. UI-dependent foreground state is captured before queuing worker probes. Call from
   * the main thread.
   *
   * If the attached activity has no window focus yet, as during app start, the report waits up to 2 seconds for it
   * and starts as soon as it arrives. The main thread is not blocked. Without focus in that time, without an
   * activity, or when focus is gone at the end, every Android check is `unavailable` with the reason
   * `app_not_active`; the signals are still reported. A report that waits counts as running, so another call fails
   * with `report_busy`.
   *
   * [challenge] is an optional server nonce of 16 to 128 base64url characters. It is copied into the report and
   * covered by [IntegrityReport.payloadSha256]. An invalid one fails with `IllegalArgumentException("invalid_challenge")`.
   */
  fun report(config: HardeningConfig = HardeningConfig(), baseline: IntegrityBaseline = IntegrityBaseline(),
    challenge: String? = null, completion: (Result<IntegrityReport>) -> Unit) {
    if (challenge != null && !IntegrityReport.isValidChallenge(challenge)) {
      completion(Result.failure(IllegalArgumentException("invalid_challenge"))); return
    }
    val expected = try { baseline.validated() } catch (e: Exception) {
      completion(Result.failure(IllegalArgumentException("invalid_baseline", e))); return
    }
    if (!reportsInFlight.compareAndSet(false, true)) {
      completion(Result.failure(IllegalStateException("report_busy"))); return
    }
    val env = monitorEnv()
    val target = activity
    if (target == null || isReportForeground()) return runReport(config, expected, challenge, env, completion)
    val wait = FocusWait(env.timer) { cancelled ->
      focusWait = null
      if (cancelled) {
        env.release()
        reportsInFlight.set(false)
        completion(Result.failure(IllegalStateException("report_cancelled")))
      } else runReport(config, expected, challenge, env, completion)
    }
    focusWait = wait // Before the start, which can end the wait at once.
    wait.start(target)
  }

  private fun runReport(config: HardeningConfig, expected: IntegrityBaseline, challenge: String?, env: MonitorEnv,
    completion: (Result<IntegrityReport>) -> Unit) {
    val observedAt = isoTimestamp()
    val foreground = isReportForeground()
    val taskRef = java.util.concurrent.atomic.AtomicReference<java.util.concurrent.Future<*>?>()
    val delivered = java.util.concurrent.atomic.AtomicBoolean(false)
    val deliver: (Result<IntegrityReport>) -> Unit = { outcome ->
      env.main(Runnable {
        val future = taskRef.get()
        val pending = future?.let(pendingReports::remove)
        if (delivered.compareAndSet(false, true)) {
          pending?.release?.invoke() ?: env.release()
          reportsInFlight.set(false)
          val finalOutcome = if (outcome.isSuccess && foreground && !isReportForeground()) {
            Result.success(outcome.getOrThrow().copy(checks = unavailableForegroundChecks()))
          } else outcome
          completion(finalOutcome)
        }
      })
    }
    val task = java.util.concurrent.FutureTask<Unit> {
      try {
        val signals = snapshot(config)
        val checks = if (!foreground) unavailableForegroundChecks() else buildList {
          add(signerCheck(config))
          add(installerCheck(expected))
          add(libraryCheck(expected))
          add(iosOnly("ios.bundled_images.match_expected"))
          add(environmentChecks.debuggable())
          add(environmentChecks.virtualHost())
          add(environmentChecks.secondaryProfile())
          add(iosOnly("ios.signing_identity.matches_expected"))
          add(accessibilityCheck.controlRisk(config.trustedAccessibilityPackages))
          add(apkSignerCheck.assess())
        }
        deliver(Result.success(IntegrityReport(observedAt, signals, checks, challenge)))
      } catch (e: Throwable) {
        // FutureTask swallows whatever escapes, also an Error; the caller would then wait forever.
        deliver(Result.failure(if (Thread.currentThread().isInterrupted) IllegalStateException("report_cancelled", e) else e))
      }
    }
    taskRef.set(task)
    pendingReports[task] = PendingReport(completion, delivered, env.release)
    try { env.background.execute(task) } catch (e: Throwable) { deliver(Result.failure(e)) }
  }

  internal fun cancelReports() {
    // A waiting report is the only one, and its completion may already start the next.
    focusWait?.let { return it.end(cancelled = true) }
    pendingReports.entries.toList().forEach { (future, pending) ->
      future.cancel(true)
      if (pending.delivered.compareAndSet(false, true)) {
        pendingReports.remove(future)
        pending.release()
        pending.completion(Result.failure(IllegalStateException("report_cancelled")))
      }
    }
    reportsInFlight.set(false)
  }
  private fun isReportForeground(): Boolean = reportForeground?.invoke() ?: (activity?.hasWindowFocus() == true)

  private fun unavailableForegroundChecks() = listOf(
    IntegrityCheck("android.signer.matches_expected", IntegrityCheckOutcome.UNAVAILABLE, "app_not_active"),
    IntegrityCheck("android.install_source.matches_expected", IntegrityCheckOutcome.UNAVAILABLE, "app_not_active"),
    IntegrityCheck("android.native_libraries.match_expected", IntegrityCheckOutcome.UNAVAILABLE, "app_not_active"),
    iosOnly("ios.bundled_images.match_expected"),
    IntegrityCheck(AppEnvironmentChecks.DEBUGGABLE_ID, IntegrityCheckOutcome.UNAVAILABLE, "app_not_active"),
    IntegrityCheck(AppEnvironmentChecks.VIRTUAL_HOST_ID, IntegrityCheckOutcome.UNAVAILABLE, "app_not_active"),
    IntegrityCheck(AppEnvironmentChecks.SECONDARY_PROFILE_ID, IntegrityCheckOutcome.UNAVAILABLE, "app_not_active"),
    iosOnly("ios.signing_identity.matches_expected"),
    IntegrityCheck(AccessibilityCheck.ID, IntegrityCheckOutcome.UNAVAILABLE, "app_not_active"),
    IntegrityCheck(ApkSignerCheck.ID, IntegrityCheckOutcome.UNAVAILABLE, "app_not_active")
  )

  private fun iosOnly(id: String) = IntegrityCheck(id, IntegrityCheckOutcome.UNSUPPORTED, "platform")

  /**
   * Opt-in: whether a last known fix from the past five minutes is marked as mock. Call it right after the app
   * obtains a location; older fixes give `unavailable`. Never called by [snapshot], [report]
   * or the monitor. Never requests permission, starts location updates, or returns coordinates; `unavailable`
   * without a location permission granted to the host app. Safe to call off the main thread.
   */
  fun checkLocation(): IntegrityCheck = locationCheck.assessLastKnown()

  /** Same check for a [location] the host already obtained. */
  fun checkLocation(location: Location): IntegrityCheck = locationCheck.assess(location)

  private fun signerCheck(config: HardeningConfig): IntegrityCheck {
    val id = "android.signer.matches_expected"
    val wanted = config.expectedSigningCertificateSha256 ?: return IntegrityCheck(id, IntegrityCheckOutcome.NOT_CONFIGURED, "expected_signer_absent")
    if (!Regex("[0-9a-fA-F]{64}").matches(wanted.replace(":", ""))) return IntegrityCheck(id, IntegrityCheckOutcome.ERROR, "expected_signer_invalid")
    return try {
      val found = packageEvidence.signingDigests()
      when {
        found.isEmpty() -> IntegrityCheck(id, IntegrityCheckOutcome.ERROR, "signer_unreadable")
        found.all { it.equals(wanted.replace(":", ""), true) } -> IntegrityCheck(id, IntegrityCheckOutcome.NOT_DETECTED, "all_current_signers_match", mapOf("checkedCount" to found.size))
        else -> IntegrityCheck(id, IntegrityCheckOutcome.OBSERVED, "unexpected_signer", mapOf("checkedCount" to found.size))
      }
    } catch (_: Exception) { IntegrityCheck(id, IntegrityCheckOutcome.ERROR, "signer_unreadable") }
  }

  private fun installerCheck(expected: IntegrityBaseline): IntegrityCheck {
    val id = "android.install_source.matches_expected"
    if (expected.androidInstallerPackages.isEmpty()) return IntegrityCheck(id, IntegrityCheckOutcome.NOT_CONFIGURED, "installer_baseline_absent")
    if (android.os.Build.VERSION.SDK_INT < 30) return IntegrityCheck(id, IntegrityCheckOutcome.UNSUPPORTED, "api_level")
    return try {
      when (val installer = packageEvidence.installerPackage()) {
        null -> IntegrityCheck(id, IntegrityCheckOutcome.UNAVAILABLE, "installer_not_attributed")
        in expected.androidInstallerPackages -> IntegrityCheck(id, IntegrityCheckOutcome.NOT_DETECTED, "installer_matches_baseline")
        else -> IntegrityCheck(id, IntegrityCheckOutcome.OBSERVED, "installer_outside_baseline")
      }
    } catch (_: Exception) { IntegrityCheck(id, IntegrityCheckOutcome.ERROR, "installer_unreadable") }
  }

  private fun libraryCheck(expected: IntegrityBaseline): IntegrityCheck {
    val id = "android.native_libraries.match_expected"
    if (expected.androidNativeLibraryDigests.isEmpty()) return IntegrityCheck(id, IntegrityCheckOutcome.NOT_CONFIGURED, "library_baseline_absent")
    return try {
      val a = artifactAccess(context).assess(expected.androidNativeLibraryDigests)
      IntegrityCheck(id, a.outcome, a.reason, mapOf("checkedCount" to a.checked, "mismatchCount" to a.mismatches,
        "unavailableCount" to a.unavailable, "entries" to a.entries))
    } catch (e: InterruptedException) { throw e }
    catch (_: Exception) { IntegrityCheck(id, IntegrityCheckOutcome.ERROR, "library_read_error") }
  }

  /** Returns observations in detection order, at most one per type. Unsupported checks are omitted. */
  fun snapshot(config: HardeningConfig = HardeningConfig()): List<HardeningSignal> = collect(config) {}

  /** [unreadable] receives each technique whose source could not be read. */
  private fun collect(config: HardeningConfig, unreadable: (String) -> Unit): List<HardeningSignal> {
    val signals = mutableListOf<HardeningSignal>()
    fun add(type: String, vararg details: Pair<String, Any>) {
      signals.add(signal(type, details.toMap()))
    }

    rootSignal(unreadable)?.let(signals::add)
    signals += runtimeSignals(unreadable)

    val expectedCertificate = config.expectedSigningCertificateSha256
    if (expectedCertificate != null) {
      val installed = signingCertificateSha256s()
      val expected = expectedCertificate.replace(":", "")
      // Every reported signer must match; an extra forged certificate must not pass.
      if (installed.isEmpty() || !installed.all { it.equals(expected, true) }) {
        add(HardeningSignalType.SIGNATURE_MISMATCH, "certificateAvailable" to installed.isNotEmpty())
      }
    }

    val emulatorIndicators = listOf(
      Build.FINGERPRINT.startsWith("generic"), Build.FINGERPRINT.lowercase().contains("emulator"),
      Build.MODEL.contains("Emulator", true), Build.MODEL.contains("Android SDK built for", true),
      Build.HARDWARE.contains("goldfish", true), Build.HARDWARE.contains("ranchu", true),
      Build.PRODUCT.contains("sdk", true), Build.MANUFACTURER.contains("Genymotion", true)
    ).count { it }
    if (emulatorIndicators >= 2) add(HardeningSignalType.EMULATOR, "indicatorCount" to emulatorIndicators)

    val enabledServices = Settings.Secure.getString(context.contentResolver, Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES)
      ?.split(':').orEmpty().filter(String::isNotBlank)
    val externalPackages = enabledServices.map { it.substringBefore('/') }.filter { it != context.packageName }.distinct()
    val unknownPackages = externalPackages.filterNot(config.trustedAccessibilityPackages::contains)
    if (unknownPackages.isNotEmpty()) {
      add(HardeningSignalType.ACCESSIBILITY_UNRECOGNIZED, "serviceCount" to unknownPackages.size)
    }
    val devMode = Settings.Global.getInt(context.contentResolver, Settings.Global.DEVELOPMENT_SETTINGS_ENABLED, 0) == 1
    val adbEnabled = Settings.Global.getInt(context.contentResolver, Settings.Global.ADB_ENABLED, 0) == 1
    if (devMode || adbEnabled) add(HardeningSignalType.DEV_MODE_ENABLED, "developerOptions" to devMode, "usbDebugging" to adbEnabled)

    val externalDisplays = presentationDisplayCount()
    if (externalDisplays > 0) add(HardeningSignalType.EXTERNAL_DISPLAY, "displayCount" to externalDisplays)
    return signals
  }

  /**
   * Applies [protection] to the attached activity window and reports what was actually applied.
   * Opt-in; [ScreenProtection.OFF] restores the window. Call from the main thread.
   *
   * Android mapping:
   * FLAG_SECURE that the host set is kept, whether it was set before or after attach. The platform cannot tell who
   * set a flag, so if the host sets it while an option here already has, it is cleared when that option is turned off
   * or, for `obscureWhileCaptured`, when the recording ends; set it again afterwards.
   *
   * - Effective FLAG_SECURE = `blockCapture` || the host made the window secure ||
   *   (`obscureWhileCaptured` && a screen recording is visible, Android 15+).
   * - `obscureAppSwitcher`: Android 13+ uses `setRecentsScreenshotEnabled(false)`. Below 13 it is reported
   *   applied only when `blockCapture` is on (FLAG_SECURE already hides Recents), else `obscureAppSwitcher:apiLevel`.
   *   That setting has no getter: turning the option off enables the Recents screenshot even if the host had
   *   disabled it before.
   * - `obscureWhileCaptured`: Android 15+ uses the screen-recording callback. Below 15 it is reported applied
   *   only when `blockCapture` is on (FLAG_SECURE covers every recording), else `obscureWhileCaptured:apiLevel`.
   * - No attached activity: requested options are reported as `<option>:noActivity` and re-applied by [attachActivity].
   */
  fun setScreenProtection(protection: ScreenProtection): ScreenProtectionState {
    this.protection = protection
    return applyScreenProtection()
  }

  /**
   * Applies [protection] to the attached activity window and reports what was actually applied. Opt-in;
   * [InteractionProtection.OFF] and [detachActivity] put back the values from before the request. Without an
   * activity the request is applied by [attachActivity]. Call from the main thread.
   *
   * If the host sets a value that an option here has already set, turning the option off clears it, because the
   * platform cannot tell who set it.
   *
   * - `hideOverlays`: Android 12+; `hideOverlays:permission` when the host manifest removes the merged permission.
   *   `overlaysHidden` means that the window asks for it; the app cannot see whether the system complies. On some
   *   Android 14 releases an overlay stays visible for a few seconds after a rotation that recreates the activity.
   *   Add `filterObscuredTouches` to drop taps under it.
   * - `filterObscuredTouches`: only touches at a fully covered point are dropped, not partially obscured windows.
   * - `restrictAccessibility`: Android 14+; blocks injected gestures from Android 16. Services decide themselves
   *   whether they declare to be accessibility tools, so a malicious one can still pass. Password managers and
   *   automation apps lose access to the window. Screenshots by a service are not blocked; combine it with
   *   [ScreenProtection.blockCapture].
   *
   * Dialogs and other separate windows are not covered. Independent of [setScreenProtection].
   */
  fun setInteractionProtection(protection: InteractionProtection): InteractionProtectionState =
    interactionProtector.set(protection)

  /** Binds the host activity for window protection and capture callbacks. */
  fun attachActivity(target: Activity) {
    if (activity != null && activity !== target) unbindActivity()
    activity = target
    focusWait?.watch(target)
    applyScreenProtection()
    interactionProtector.attach(target)
    if (listener != null) registerScreenshotCallback(target)
    monitor?.onAttach(target)
  }

  /** Unbinds the activity and undoes this library's changes to FLAG_SECURE, Recents and interaction protection. */
  fun detachActivity() {
    unbindActivity()
    focusWait?.end()
  }

  /**
   * Same as [detachActivity], but does nothing if another activity has been attached since. Call it in `onDestroy`
   * when activities share one instance: Android destroys the previous activity after the next one has started.
   */
  fun detachActivity(target: Activity) {
    if (activity === target) detachActivity()
  }

  private fun unbindActivity() {
    interactionProtector.detach()
    monitor?.onDetach()
    unregisterScreenshotCallback()
    unregisterRecordingCallback()
    activity?.let { target ->
      if (recentsOverridden) setRecentsScreenshotEnabled(target, true)
      setSecure(target, false)
    }
    recentsOverridden = false
    activity = null
  }

  /**
   * Starts delivering external-display changes, screenshot events (Android 14+) and screen-recording
   * state (Android 15+) to [target]. Only changes are delivered for displays; [snapshot] reports one that is
   * already connected.
   */
  fun startObserving(target: HardeningSignalListener) {
    listener = target
    displayManager.registerDisplayListener(this, null)
    deliveredDisplayCount = presentationDisplayCount()
    activity?.let(::registerScreenshotCallback)
    // A fresh registration already emits its initial state; replay only for an existing one.
    val recordingAlreadyRegistered = recordingCallback != null
    syncRecordingCallback()
    if (recordingAlreadyRegistered && recordingVisible) emitRecordingState()
  }

  /**
   * Starts the runtime integrity monitor: re-checks on an interval and on resume and delivers only new,
   * changed or cleared findings to [listener] on the main thread. Replaces a running monitor. Independent of
   * [startObserving]. Call from the main thread.
   *
   * A pass that fails is skipped: earlier findings stay as they were, no event is sent for it, and later passes
   * continue. Only a log warning shows it. A finding also stays while the files behind its check cannot be read.
   */
  fun startMonitoring(
    config: IntegrityMonitorConfig,
    listener: HardeningSignalListener,
    hardeningConfig: HardeningConfig = HardeningConfig()
  ) {
    stopMonitoring()
    val unreadable = mutableSetOf<String>()
    monitor = IntegrityMonitor(config, monitorEnv(), listener, unreadable) { tier ->
      unreadable.clear()
      if (tier == IntegrityTier.FULL) collect(hardeningConfig, unreadable::add) else runtimeSignals(unreadable::add)
    }.also { it.start(activity) }
  }

  /** Stops the monitor and drops its state. Safe to call when not monitoring. */
  fun stopMonitoring() {
    monitor?.stop()
    monitor = null
  }

  /** Runs one full monitor pass now (trigger `manual`). No-op when not monitoring. */
  fun checkIntegrityNow() {
    monitor?.checkNow()
  }

  /** Stops event delivery. Safe to call when not observing. */
  fun stopObserving() {
    listener = null
    displayManager.unregisterDisplayListener(this)
    unregisterScreenshotCallback()
    syncRecordingCallback()
  }

  /** The runtime-attach tier (instrumentation, debugger); the monitor runs it alone on its interval. */
  internal fun runtimeSignals(unreadable: (String) -> Unit = {}): List<HardeningSignal> =
    listOfNotNull(instrumentationSignal(unreadable), debuggerSignal(unreadable))

  private fun rootSignal(unreadable: (String) -> Unit): HardeningSignal? {
    val artifacts = ROOT_PATHS.filter(files::exists)
    val testKeys = Build.TAGS?.contains("test-keys") == true
    val managerPackages = runCatching { packageEvidence.managerPackages() }.getOrDefault(emptySet())
    val hasMagiskManager = "com.topjohnwu.magisk" in managerPackages
    val hasAnyManager = managerPackages.isNotEmpty()
    val mounts = mountMarkers()
    if (mounts == null) unreadable("mountinfo")
    val markers = mounts.orEmpty()
    val techniques = listOfNotNull(
      "paths".takeIf { artifacts.isNotEmpty() },
      "buildTags".takeIf { testKeys },
      "managerPackage".takeIf { hasAnyManager },
      "mountinfo".takeIf { markers.isNotEmpty() }
    )
    if (techniques.isEmpty()) return null
    val details = mutableMapOf<String, Any>()
    if (artifacts.isNotEmpty()) details["artifacts"] = artifacts.take(8)
    if (testKeys) details["testKeys"] = true
    if (hasMagiskManager) details["managerPackage"] = MAGISK_PACKAGE
    if (hasAnyManager) details["managerPackageCount"] = managerPackages.size.coerceAtMost(3)
    if (markers.isNotEmpty()) details["mountMarkers"] = markers
    details["techniques"] = techniques
    return signal(HardeningSignalType.ROOT, details)
  }

  /** Marker keywords found in the root, mount-point, filesystem-type and source fields of `/proc/self/mountinfo`; null if unreadable. */
  private fun mountMarkers(): List<String>? {
    val rows = (runCatching { files.readLines("/proc/self/mountinfo") }.getOrNull() ?: return null).map { row ->
      val fields = row.trim().lowercase().split(WHITESPACE)
      val separator = fields.indexOf("-")
      fields.drop(3).take(2) + if (separator >= 0) fields.drop(separator + 1).take(2) else emptyList()
    }
    return MOUNT_MARKERS.filter { marker -> rows.any { fields -> fields.any { it.contains(marker) } } }.take(8)
  }

  private fun threadNames(): List<String> = runCatching {
    files.list("/proc/self/task").mapNotNull { tid ->
      runCatching { files.readLines("/proc/self/task/$tid/comm").firstOrNull()?.trim() }.getOrNull()
    }
  }.getOrDefault(emptyList()).distinct()

  private fun instrumentationSignal(unreadable: (String) -> Unit): HardeningSignal? {
    val readMappings = runCatching { files.mappings() }.getOrNull()
    if (readMappings == null) listOf("maps", "memfdExec", "artSegments").forEach(unreadable)
    val mappings = readMappings.orEmpty()
    val mapPaths = mappings.map { it.path.substringAfterLast('/') }.filter { name ->
      HOOK_TERMS.any(name.lowercase()::contains)
    }.distinct()
    val memfdPaths = mappings.filter {
      it.perms.endsWith("xp") && it.path.startsWith("/memfd:") && it.path != "/memfd:jit-cache"
    }.map { it.path.substringAfterLast('/') }.distinct()
    val anonRwx = mappings.count { it.perms == "rwxp" && it.path.isEmpty() }
    val artSegments = mappings.count { it.perms == "r-xp" && it.path.endsWith("/libart.so") }
    val threads = threadNames()
    val threadPrimary = threads.any(FRIDA_THREADS::contains)
    val threadArtifacts = if (threadPrimary) {
      threads.filter { it in FRIDA_THREADS || it in GLIB_THREADS }.map { "thread:$it" }
    } else emptyList()
    val port = if (Build.VERSION.SDK_INT <= 28) listeningFridaPort() else null

    val techniques = listOfNotNull(
      "maps".takeIf { mapPaths.isNotEmpty() },
      "threadName".takeIf { threadPrimary },
      "memfdExec".takeIf { memfdPaths.isNotEmpty() },
      "artSegments".takeIf { artSegments > 1 },
      "port".takeIf { port != null }
    )
    if (techniques.isEmpty()) return null
    return signal(
      HardeningSignalType.INSTRUMENTATION,
      mapOf(
        "artifacts" to (mapPaths + memfdPaths + threadArtifacts).distinct().map {
          // Half a surrogate pair is not valid text and would not survive the platform channel.
          it.take(MAX_ARTIFACT_LENGTH).dropLastWhile(Char::isHighSurrogate)
        }.take(8),
        "tracerPort" to (port ?: 0),
        "anonRwxCount" to anonRwx,
        "artTextSegments" to artSegments,
        "techniques" to techniques + listOfNotNull("anonRwx".takeIf { anonRwx > 0 })
      )
    )
  }

  private fun debuggerSignal(unreadable: (String) -> Unit): HardeningSignal? {
    val connected = Debug.isDebuggerConnected()
    val jdwp = connected || Debug.waitingForDebugger()
    val traced = runCatching {
      files.readLines("/proc/self/status").first { it.startsWith("TracerPid:") }
        .substringAfter(':').trim().toLong() != 0L
    }.getOrNull()
    if (traced == null) unreadable("tracerPid")
    if (!jdwp && traced != true) return null
    return signal(
      HardeningSignalType.DEBUGGER_ATTACH,
      mapOf(
        "debuggerConnected" to connected,
        "tracerPid" to (traced == true),
        "techniques" to listOfNotNull("jdwp".takeIf { jdwp }, "tracerPid".takeIf { traced == true })
      )
    )
  }

  private fun listeningFridaPort(): Int? = runCatching {
    files.readLines("/proc/net/tcp").drop(1).firstNotNullOfOrNull { row ->
      val columns = row.trim().split(WHITESPACE)
      if (columns.size > 3 && columns[1].substringAfter(':', "").toIntOrNull(16) in listOf(27042, 27043) &&
        columns[3] == "0A") columns[1].substringAfter(':').toInt(16) else null
    }
  }.getOrNull()

  private fun signingCertificateSha256s(): List<String> =
    runCatching { packageEvidence.signingDigests().toList() }.getOrDefault(emptyList())

  private fun signal(type: String, metadata: Map<String, Any>) =
    HardeningSignal(type, isoTimestamp(), metadata)

  private fun applyScreenProtection(): ScreenProtectionState {
    val target = activity
    if (target == null) {
      return ScreenProtectionState(
        captureBlocked = false,
        obscuresWhileCaptured = false,
        obscuresAppSwitcher = false,
        unavailable = listOfNotNull(
          "blockCapture:noActivity".takeIf { protection.blockCapture },
          "obscureWhileCaptured:noActivity".takeIf { protection.obscureWhileCaptured },
          "obscureAppSwitcher:noActivity".takeIf { protection.obscureAppSwitcher }
        )
      )
    }
    syncRecordingCallback()
    applyWindowFlag()

    val recentsApi = Build.VERSION.SDK_INT >= 33
    if (recentsApi && (protection.obscureAppSwitcher || recentsOverridden)) {
      setRecentsScreenshotEnabled(target, !protection.obscureAppSwitcher)
      recentsOverridden = protection.obscureAppSwitcher
    }
    val switcherApplied = protection.obscureAppSwitcher && (recentsApi || protection.blockCapture)
    val whileCapturedApplied =
      protection.obscureWhileCaptured && (Build.VERSION.SDK_INT >= 35 || protection.blockCapture)
    return ScreenProtectionState(
      captureBlocked = protection.blockCapture,
      obscuresWhileCaptured = whileCapturedApplied,
      obscuresAppSwitcher = switcherApplied,
      unavailable = listOfNotNull(
        "obscureWhileCaptured:apiLevel".takeIf { protection.obscureWhileCaptured && !whileCapturedApplied },
        "obscureAppSwitcher:apiLevel".takeIf { protection.obscureAppSwitcher && !switcherApplied }
      )
    )
  }

  private fun applyWindowFlag() {
    val target = activity ?: return
    val whileRecording = protection.obscureWhileCaptured && recordingVisible
    setSecure(target, protection.blockCapture || whileRecording)
  }

  /** Adds FLAG_SECURE only when it is missing, and clears it only when this class added it. */
  private fun setSecure(target: Activity, secure: Boolean) {
    val flag = WindowManager.LayoutParams.FLAG_SECURE
    if (secure && target.window.attributes.flags and flag == 0) {
      target.window.addFlags(flag)
      addedSecureFlag = true
    } else if (!secure && addedSecureFlag) {
      target.window.clearFlags(flag)
      addedSecureFlag = false
    }
  }

  @TargetApi(33)
  private fun setRecentsScreenshotEnabled(target: Activity, enabled: Boolean) =
    target.setRecentsScreenshotEnabled(enabled)

  /** One shared registration serves both observation (listener) and protection (obscureWhileCaptured). */
  private fun syncRecordingCallback() {
    val target = activity
    if (Build.VERSION.SDK_INT >= 35 && target != null && (listener != null || protection.obscureWhileCaptured)) {
      registerRecordingCallback(target)
    } else {
      unregisterRecordingCallback()
    }
  }

  @TargetApi(35)
  private fun registerRecordingCallback(target: Activity) {
    if (recordingCallback != null) return
    val callback = java.util.function.Consumer<Int> { state -> onRecordingState(state) }
    val manager = target.windowManager
    recordingWindowManager = manager
    recordingCallback = callback
    onRecordingState(manager.addScreenRecordingCallback(target.mainExecutor, callback))
  }

  @TargetApi(35)
  @Suppress("UNCHECKED_CAST")
  private fun unregisterRecordingCallback() {
    val callback = recordingCallback as? java.util.function.Consumer<Int> ?: return
    recordingWindowManager?.removeScreenRecordingCallback(callback)
    recordingCallback = null
    recordingWindowManager = null
    recordingVisible = false
    applyWindowFlag()
  }

  @TargetApi(35) // Only reachable through the API 35 callback registration.
  private fun onRecordingState(state: Int) {
    val visible = state == WindowManager.SCREEN_RECORDING_STATE_VISIBLE
    if (visible == recordingVisible) return
    recordingVisible = visible
    applyWindowFlag()
    emitRecordingState()
  }

  private fun emitRecordingState() {
    listener?.onSignal(
      signal(
        HardeningSignalType.SCREEN_CAPTURE_ACTIVE,
        mapOf("active" to recordingVisible, "source" to "screenRecordingCallback")
      )
    )
  }

  private fun registerScreenshotCallback(target: Activity) {
    if (Build.VERSION.SDK_INT < 34 || listener == null || screenshotCallback != null) return
    val callback = Activity.ScreenCaptureCallback {
      listener?.onSignal(signal(HardeningSignalType.SCREENSHOT_TAKEN, mapOf("source" to "systemCallback")))
    }
    target.registerScreenCaptureCallback(target.mainExecutor, callback)
    screenshotCallback = callback
  }

  private fun unregisterScreenshotCallback() {
    if (Build.VERSION.SDK_INT < 34) return // Never registered below API 34.
    val callback = screenshotCallback as? Activity.ScreenCaptureCallback ?: return
    activity?.unregisterScreenCaptureCallback(callback)
    screenshotCallback = null
  }

  private fun presentationDisplayCount(): Int = displayManager
    .getDisplays(DisplayManager.DISPLAY_CATEGORY_PRESENTATION)
    .count { it.displayId != 0 }

  /** The platform also calls back for the built-in display, for example on rotation; only a new count is a change. */
  private fun emitExternalDisplayChange() {
    val count = presentationDisplayCount()
    if (count == deliveredDisplayCount) return
    deliveredDisplayCount = count
    listener?.onSignal(
      signal(HardeningSignalType.EXTERNAL_DISPLAY, mapOf("connected" to (count > 0), "displayCount" to count))
    )
  }

  private companion object {
    const val MAGISK_PACKAGE = "com.topjohnwu.magisk"
    val ROOT_PATHS = listOf(
      "/system/app/Superuser.apk", "/sbin/su", "/system/bin/su", "/system/xbin/su",
      "/data/local/xbin/su", "/data/local/bin/su", "/system/sd/xbin/su",
      "/system/bin/.ext/.su", "/system/usr/we-need-root/su-backup", "/system/xbin/daemonsu",
      "/data/adb/magisk", "/sbin/.magisk", "/data/adb/ksu", "/data/adb/ap"
    )
    val WHITESPACE = Regex("\\s+")
    val MOUNT_MARKERS = listOf("magisk", "zygisk", "/adb/modules")
    /** Matched against the lowercase file name only, so package names like `com.tgifridays.app` never hit. */
    val HOOK_TERMS = listOf(
      "frida-agent", "frida-gadget", "libfrida", "libxposed", "xposedbridge", "lsposed", "libsubstrate", "libhooker"
    )
    const val MAX_ARTIFACT_LENGTH = 120
    val FRIDA_THREADS = setOf("gum-js-loop", "pool-frida")
    val GLIB_THREADS = setOf("gmain", "gdbus")
  }

  override fun onDisplayAdded(displayId: Int) = emitExternalDisplayChange()
  override fun onDisplayRemoved(displayId: Int) = emitExternalDisplayChange()
  override fun onDisplayChanged(displayId: Int) = emitExternalDisplayChange()
}

/** Filesystem reads used by detectors; replaceable in tests. */
internal interface FileAccess {
  fun exists(path: String): Boolean
  fun readLines(path: String): List<String>
  fun list(path: String): List<String>
}

internal object SystemFiles : FileAccess {
  override fun exists(path: String): Boolean = File(path).exists()
  override fun readLines(path: String): List<String> = File(path).readLines()
  override fun list(path: String): List<String> = File(path).list()?.toList().orEmpty()
}
