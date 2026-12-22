package com.mekari.mobile_hardening_kit.sample.lab

import android.app.Activity
import android.os.Bundle
import android.view.ViewGroup
import android.widget.Button
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import com.mekari.mobile_hardening_kit.HardeningConfig
import com.mekari.mobile_hardening_kit.HardeningSignal
import com.mekari.mobile_hardening_kit.IntegrityBaseline
import com.mekari.mobile_hardening_kit.IntegrityMonitorConfig
import com.mekari.mobile_hardening_kit.IntegrityReport
import com.mekari.mobile_hardening_kit.MobileHardeningKit
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.security.MessageDigest
import java.util.Date
import java.util.Locale
import java.util.TimeZone
import java.text.SimpleDateFormat

class LabActivity : Activity() {
  private lateinit var kit: MobileHardeningKit
  private lateinit var status: TextView
  private lateinit var sessionText: TextView
  private lateinit var output: TextView
  private var sessionId: String? = null
  private var artifactHash: String? = null
  private var sequence = 0L
  private var monitoring = false
  private var finished = false
  private var observationGeneration = 0L
  private var integrityMonitoring = false
  private var screenObserving = false
  private var lastAction = "ready"
  private var lastReport = "No collector report yet."
  private val maxFileBytes = 2 * 1024 * 1024L
  private val maxLines = 4096
  private val maxLineBytes = 256 * 1024
  private lateinit var exportView: TextView
  private var exportStatus = "Export: not written"
  private var resumed = false
  private data class QueuedCommand(val value: JSONObject, val expiresAt: Long)
  private val pendingCommands = ArrayDeque<QueuedCommand>()
  private val commandExpiry = Runnable { expireCommands() }
  private val mainHandler = android.os.Handler(android.os.Looper.getMainLooper())
  private val monitorTimeout = Runnable { if (monitoring && !finished) stopMonitoring("15 second bound") }

  override fun onCreate(savedInstanceState: Bundle?) {
    super.onCreate(savedInstanceState)
    kit = MobileHardeningKit(applicationContext)
    buildUi()
    process(intent)
  }

  override fun onNewIntent(intent: android.content.Intent) {
    super.onNewIntent(intent)
    setIntent(intent)
    process(intent)
  }

  override fun onResume() {
    super.onResume()
    resumed = true
    if (::kit.isInitialized) kit.attachActivity(this)
    drainCommands()
  }
  override fun onPause() {
    resumed = false
    if (::kit.isInitialized) kit.detachActivity()
    super.onPause()
  }
  override fun onWindowFocusChanged(hasFocus: Boolean) {
    super.onWindowFocusChanged(hasFocus)
    if (hasFocus) drainCommands()
  }

  private fun process(intent: android.content.Intent?) {
    if (intent == null || !intent.hasExtra(EXTRA_COMMAND) || finished) return
    val raw = intent.getStringExtra(EXTRA_COMMAND) ?: return reject("invalid command")
    if (raw.toByteArray(Charsets.UTF_8).size > MAX_COMMAND_BYTES) return reject("command too large")
    val cmd = try { JSONObject(raw) } catch (_: Exception) { return reject("malformed JSON") }
    if (cmd.optString("schema") != "bulwark/lab-command@1") return reject("unsupported schema")
    val nonce = cmd.optString("session_id")
    val hash = cmd.optString("artifact_sha256")
    val action = cmd.optString("command")
    if (!SESSION.matches(nonce) || !SHA256.matches(hash) || action !in COMMANDS) return reject("invalid command fields")
    val current = sessionId
    if (current == null) {
      sessionId = nonce
      artifactHash = hash
      sequence = 0
      sessionText.text = "Session: $nonce\nArtifact SHA-256: $hash"
    } else if (current != nonce || artifactHash != hash) return reject("session mismatch")
    if (finished) return
    if (action in FOREGROUND_COMMANDS && !(resumed && hasWindowFocus())) {
      if (pendingCommands.size >= MAX_PENDING_COMMANDS) return reject("foreground command queue full")
      pendingCommands.addLast(QueuedCommand(cmd, android.os.SystemClock.elapsedRealtime() + COMMAND_TIMEOUT_MS))
      accepted()
      lastAction = "command queued until resumed and window-focused"
      refresh()
      mainHandler.removeCallbacks(commandExpiry)
      mainHandler.postDelayed(commandExpiry, COMMAND_TIMEOUT_MS)
      return
    }
    execute(cmd, action)
  }

  private fun execute(cmd: JSONObject, action: String) {
    when (action) {
      "snapshot" -> snapshot(cmd)
      "report" -> report(cmd)
      "startMonitoring" -> startMonitoring(cmd)
      "stopMonitoring" -> stopMonitoring("host command")
      "finish" -> finishSession()
    }
  }

  private fun drainCommands() {
    if (!resumed || !hasWindowFocus() || pendingCommands.isEmpty() || finished) return
    val now = android.os.SystemClock.elapsedRealtime()
    while (pendingCommands.isNotEmpty()) {
      val pending = pendingCommands.removeFirst()
      if (pending.expiresAt <= now) {
        control("error", errorJson("foreground_timeout", "command expired before foreground readiness"))
      } else {
        val command = pending.value
        execute(command, command.optString("command"))
      }
    }
    mainHandler.removeCallbacks(commandExpiry)
  }

  private fun expireCommands() {
    val now = android.os.SystemClock.elapsedRealtime()
    while (pendingCommands.isNotEmpty() && pendingCommands.first().expiresAt <= now) {
      pendingCommands.removeFirst()
      control("error", errorJson("foreground_timeout", "command expired before foreground readiness"))
    }
    if (pendingCommands.isNotEmpty()) {
      mainHandler.postDelayed(commandExpiry,
        (pendingCommands.first().expiresAt - now).coerceAtLeast(1))
    }
  }

  private fun snapshot(cmd: JSONObject) {
    lastAction = "snapshot running"
    refresh()
    try {
      val signals = kit.snapshot(config(cmd))
      lastReport = JSONObject().put("signals", signalArray(signals)).toString(2)
      appendEvidence("snapshot", "actual_kit_snapshot", signalArray(signals), JSONArray())
      lastAction = "snapshot complete"
      refresh()
    } catch (e: Exception) { fail("snapshot", e) }
  }

  private fun report(cmd: JSONObject) {
    lastAction = "report running"
    refresh()
    try {
      kit.report(config(cmd), baseline(cmd)) { result ->
        if (sessionId != cmd.optString("session_id") || finished) return@report
        result.fold({ report ->
          val signals = signalArray(report.signals)
          val checks = JSONArray()
          report.checks.forEach { checks.put(JSONObject(it.toMap())) }
          lastReport = JSONObject().put("signals", signals).put("checks", checks).toString(2)
          appendEvidence("report", "actual_kit_report", signals, checks)
          lastAction = "report complete"
          refresh()
        }, { fail("report", it) })
      }
    } catch (e: Exception) { fail("report", e) }
  }
  private fun startMonitoring(cmd: JSONObject) {
    mainHandler.removeCallbacks(monitorTimeout)
    stopSubscriptions()
    val generation = ++observationGeneration
    monitoring = true
    lastAction = "monitoring started"
    refresh()
    try {
      integrityMonitoring = true
      kit.startMonitoring(IntegrityMonitorConfig(intervalMs = 5_000, checkOnResume = true), { signal ->
        if (!isCurrentObservation(generation, cmd)) return@startMonitoring
        recordObservedSignal("integrityEvents", generation, cmd, signal)
      }, config(cmd))
      screenObserving = true
      kit.startObserving { signal ->
        if (!isCurrentObservation(generation, cmd)) return@startObserving
        recordObservedSignal("screenEvents", generation, cmd, signal)
      }
      mainHandler.postDelayed(monitorTimeout, 15_000)
      control("monitoring_started")
    } catch (e: Exception) {
      fail("startMonitoring", e)
    }
  }

  private fun isCurrentObservation(generation: Long, cmd: JSONObject): Boolean =
    monitoring && !finished && observationGeneration == generation &&
      sessionId == cmd.optString("session_id") &&
      artifactHash == cmd.optString("artifact_sha256")

  private fun recordObservedSignal(
    action: String,
    generation: Long,
    cmd: JSONObject,
    signal: HardeningSignal
  ) {
    if (!isCurrentObservation(generation, cmd)) return
    val signals = JSONArray().put(signalJson(signal))
    lastReport = signals.toString(2)
    appendEvidence(action, "actual_kit_event", signals, JSONArray())
    lastAction = "$action event"
    refresh()
  }

  private fun stopSubscriptions() {
    mainHandler.removeCallbacks(monitorTimeout)
    observationGeneration++
    monitoring = false
    val stopIntegrity = integrityMonitoring
    val stopScreen = screenObserving
    integrityMonitoring = false
    screenObserving = false
    var failure: Throwable? = null
    try {
      if (stopIntegrity) kit.stopMonitoring()
    } catch (error: Throwable) {
      failure = error
    }
    try {
      if (stopScreen) kit.stopObserving()
    } catch (error: Throwable) {
      val previous = failure
      if (previous == null) failure = error else previous.addSuppressed(error)
    }
    failure?.let { throw it }
  }

  private fun stopMonitoring(reason: String) {
    mainHandler.removeCallbacks(monitorTimeout)
    stopSubscriptions()
    lastAction = "monitoring stopped: $reason"
    if (!finished) control("monitoring_stopped")
    refresh()
  }

  private fun finishSession() {
    pendingCommands.clear()
    mainHandler.removeCallbacks(commandExpiry)
    mainHandler.removeCallbacks(monitorTimeout)
    stopSubscriptions()
    finished = true
    lastAction = "session finished"
    control("finished")
    refresh()
  }


  private fun accepted() { control("accepted") }

  private fun fail(action: String, error: Throwable) {
    try {
      stopSubscriptions()
    } finally {
      lastAction = "$action failed: ${safe(error.message ?: error.javaClass.simpleName)}"
      control("error", errorJson("collector_error", error.message ?: "collector failed"))
      refresh()
    }
  }

  private fun reject(message: String) {
    lastAction = "command rejected: $message"
    refresh()
  }

  private fun config(cmd: JSONObject): HardeningConfig {
    val expected = cmd.opt("expected_signature_sha256")
    require(expected == null || expected is String && SHA256.matches(expected)) { "invalid expected signature" }
    return HardeningConfig(expectedSigningCertificateSha256 = expected,
      trustedAccessibilityPackages = boundedStrings(cmd.optJSONArray("trusted_accessibility_packages"), 16, 256).toSet())
  }
  private fun baseline(cmd: JSONObject): IntegrityBaseline {
    val raw = cmd.optJSONObject("baseline") ?: return IntegrityBaseline()
    val installers = boundedStrings(raw.optJSONArray("androidInstallerPackages"), 16, 256).toSet()
    val digests = mutableMapOf<String, String>()
    val libs = raw.optJSONObject("androidNativeLibraryDigests")
    if (libs != null) {
      require(libs.length() <= 16) { "baseline too large" }
      val keys = libs.keys()
      while (keys.hasNext()) {
        val key = keys.next()
        val value = libs.optString(key)
        require(key.length <= 128 && value.length <= 80) { "baseline value too large" }
        digests[key] = value
      }
    }
    return IntegrityBaseline(installers, digests)
  }

  private fun boundedStrings(array: JSONArray?, count: Int, length: Int): List<String> {
    if (array == null) return emptyList()
    require(array.length() <= count) { "too many values" }
    return (0 until array.length()).map { index ->
      val value = array.get(index)
      require(value is String && value.length in 1..length) { "invalid string list" }
      value
    }
  }

  private fun appendEvidence(action: String, source: String, signals: JSONArray, checks: JSONArray) {
    appendRow(JSONObject().put("schema", "bulwark/lab-evidence@1")
      .put("session_id", sessionId).put("sequence", ++sequence).put("artifact_sha256", artifactHash)
      .put("action", action).put("source", source).put("signals", signals).put("checks", checks)
      .put("observed_at", now()).put("restoration", "not_required"))
  }

  private fun control(phase: String, error: JSONObject? = null) {
    val row = JSONObject().put("schema", "bulwark/lab-control@1").put("session_id", sessionId)
      .put("sequence", ++sequence).put("artifact_sha256", artifactHash).put("observed_at", now())
      .put("phase", phase)
    if (error != null) row.put("error", error)
    appendRow(row)
  }

  @Synchronized private fun appendRow(row: JSONObject) {
    val id = sessionId ?: return
    try {
      val bytes = (row.toString() + "\n").toByteArray(Charsets.UTF_8)
      if (bytes.size > maxLineBytes) throw IllegalStateException("JSONL row exceeds limit")
      val dir = File(filesDir, "mhk-lab")
      if (!dir.exists() && !dir.mkdirs()) throw IllegalStateException("cannot create export directory")
      val file = File(dir, "$id.jsonl")
      val existing = if (file.exists()) file.length() else 0L
      val lines = if (existing == 0L) 0 else file.bufferedReader().use { it.lineSequence().count() }
      if (lines >= maxLines || existing + bytes.size > maxFileBytes) throw IllegalStateException("export limit reached")
      file.appendBytes(bytes)
      exportStatus = "Export: ${file.absolutePath}"
    } catch (e: Exception) {
      exportStatus = "Export error: ${safe(e.message ?: "write failed")}"
    }
  }

  private fun signalArray(signals: List<HardeningSignal>) = JSONArray().also { array -> signals.forEach { array.put(signalJson(it)) } }
  private fun signalJson(signal: HardeningSignal) = JSONObject(signal.toMap())
  private fun errorJson(kind: String, message: String) = JSONObject().put("kind", safe(kind)).put("message", safe(message))
  private fun safe(value: String) = value.replace(Regex("[\\r\\n\\u0000-\\u001f]"), " ").take(240)
  private fun now() = SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss.SSS'Z'", Locale.US).apply { timeZone = TimeZone.getTimeZone("UTC") }.format(Date())

  private fun refresh() {
    if (!::status.isInitialized) return
    status.text = "LAB ONLY — observations are heuristic, not proof of integrity.\nApplication ID: $packageName\nAction/status: $lastAction\nMonitoring: ${if (monitoring) "foreground, active" else "off"}\n$exportStatus"
    output.text = lastReport
  }

  private fun buildUi() {
    val pad = (16 * resources.displayMetrics.density).toInt()
    status = TextView(this)
    sessionText = TextView(this).apply { text = "No command session armed. Launch with --es mhk_lab_command JSON." }
    output = TextView(this)
    exportView = TextView(this)
    val content = LinearLayout(this).apply {
      orientation = LinearLayout.VERTICAL
      setPadding(pad, pad, pad, pad)
      addView(TextView(this@LabActivity).apply { text = "OWNED INTEGRITY LAB"; textSize = 24f })
      addView(status)
      addView(sessionText)
      addView(TextView(this@LabActivity).apply { text = "Last actual collector result"; textSize = 18f })
      addView(output)
      addView(exportView)
      addView(Button(this@LabActivity).apply { text = "Snapshot"; setOnClickListener { localSnapshot() } })
      addView(Button(this@LabActivity).apply { text = "Report"; setOnClickListener { localReport() } })
      addView(Button(this@LabActivity).apply { text = "Start monitoring"; setOnClickListener { sessionId?.let { startMonitoring(JSONObject().put("session_id", it).put("artifact_sha256", artifactHash)) } ?: run { lastAction = "host session required"; refresh() } } })
      addView(Button(this@LabActivity).apply { text = "Stop monitoring"; setOnClickListener { stopMonitoring("operator") } })
    }
    setContentView(ScrollView(this).apply { addView(content, ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT) })
    refresh()
  }

  private fun localSnapshot() {
    val id = sessionId ?: run { lastAction = "host session required"; refresh(); return }
    snapshot(JSONObject().put("session_id", id))
  }
  private fun localReport() {
    val id = sessionId ?: run { lastAction = "host session required"; refresh(); return }
    report(JSONObject().put("session_id", id))
  }

  override fun onDestroy() {
    mainHandler.removeCallbacks(monitorTimeout)
    mainHandler.removeCallbacks(commandExpiry)
    try {
      if (::kit.isInitialized) stopSubscriptions()
    } finally {
      super.onDestroy()
    }
  }

  companion object {
    private const val EXTRA_COMMAND = "mhk_lab_command"
    private const val MAX_COMMAND_BYTES = 192 * 1024
    private val SESSION = Regex("[0-9a-f]{32}")
    private val SHA256 = Regex("[0-9a-f]{64}")
    private val COMMANDS = setOf("snapshot", "report", "startMonitoring", "stopMonitoring", "finish")
    private const val COMMAND_TIMEOUT_MS = 15_000L
    private const val MAX_PENDING_COMMANDS = 8
    private val FOREGROUND_COMMANDS = setOf("snapshot", "report", "startMonitoring")
  }
}
