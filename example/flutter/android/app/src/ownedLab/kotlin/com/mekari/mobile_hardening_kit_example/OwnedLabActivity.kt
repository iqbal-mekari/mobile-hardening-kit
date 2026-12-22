package com.mekari.mobile_hardening_kit_example

import android.content.Intent
import io.flutter.embedding.android.FlutterActivity
import io.flutter.embedding.engine.FlutterEngine
import io.flutter.plugin.common.MethodChannel
import org.json.JSONObject
import java.io.File
import java.util.ArrayDeque

/** Host-command and evidence bridge isolated to the ownedLab product flavor. */
class OwnedLabActivity : FlutterActivity() {
    private var channel: MethodChannel? = null
    private val queuedCommands = ArrayDeque<String>()
    private var ready = false
    private var foreground = false

    override fun configureFlutterEngine(flutterEngine: FlutterEngine) {
        super.configureFlutterEngine(flutterEngine)
        channel = MethodChannel(flutterEngine.dartExecutor.binaryMessenger, CHANNEL).also { bridge ->
            bridge.setMethodCallHandler { call, result ->
                when (call.method) {
                    "ready" -> {
                        ready = true
                        result.success(null)
                        deliverQueued()
                    }
                    "appendEvidence" -> appendEvidence(call.arguments, result)
                    else -> result.notImplemented()
                }
            }
        }
        acceptCommand(intent)
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        acceptCommand(intent)
    }

    override fun onResume() {
        super.onResume()
        foreground = true
        deliverQueued()
    }

    override fun onPause() {
        foreground = false
        super.onPause()
    }

    private fun acceptCommand(source: Intent?) {
        val command = source?.getStringExtra(COMMAND_EXTRA) ?: return
        if (command.toByteArray(Charsets.UTF_8).size > MAX_COMMAND_BYTES) return
        if (queuedCommands.size == MAX_QUEUED_COMMANDS) queuedCommands.removeFirst()
        queuedCommands.addLast(command)
        deliverQueued()
    }

    private fun deliverQueued() {
        val bridge = channel ?: return
        if (!ready || !foreground) return
        while (queuedCommands.isNotEmpty()) {
            bridge.invokeMethod("command", queuedCommands.removeFirst())
        }
    }

    private fun appendEvidence(arguments: Any?, result: MethodChannel.Result) {
        val line = arguments as? String
        if (line == null || line.isEmpty() || line.toByteArray(Charsets.UTF_8).size > MAX_LINE_BYTES) {
            result.error("invalid_evidence", "Evidence must be a bounded JSON string.", null)
            return
        }
        try {
            val session = JSONObject(line).optString("session_id")
            if (!SESSION_PATTERN.matches(session)) {
                result.error("invalid_evidence", "Evidence has an invalid session identifier.", null)
                return
            }
            val directory = File(filesDir, "mhk-lab")
            if (!directory.exists() && !directory.mkdirs()) {
                result.error("evidence_write_failed", "Unable to create the evidence directory.", null)
                return
            }
            val destination = File(directory, "$session.jsonl")
            val bytes = line.toByteArray(Charsets.UTF_8).size
            if (destination.exists() && destination.length() + bytes + 1 > MAX_FILE_BYTES) {
                result.error("evidence_limit", "The evidence file has reached its size limit.", null)
                return
            }
            if (destination.exists() && destination.readLines(Charsets.UTF_8).size >= MAX_LINES) {
                result.error("evidence_limit", "The evidence file has reached its line limit.", null)
                return
            }
            destination.appendText("$line\n", Charsets.UTF_8)
            result.success(destination.absolutePath)
        } catch (_: Exception) {
            result.error("invalid_evidence", "Evidence must be valid JSON.", null)
        }
    }

    override fun onDestroy() {
        ready = false
        queuedCommands.clear()
        channel?.setMethodCallHandler(null)
        channel = null
        super.onDestroy()
    }

    private companion object {
        const val CHANNEL = "mhk/bulwark_lab"
        const val COMMAND_EXTRA = "mhk_lab_command"
        const val MAX_COMMAND_BYTES = 192 * 1024
        const val MAX_LINE_BYTES = 256 * 1024
        const val MAX_FILE_BYTES = 2 * 1024 * 1024
        const val MAX_LINES = 4096
        const val MAX_QUEUED_COMMANDS = 8
        val SESSION_PATTERN = Regex("[0-9a-f]{32}")
    }
}
