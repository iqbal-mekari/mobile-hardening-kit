package com.mekari.mobile_hardening_kit

import android.app.Activity
import android.view.View
import android.view.ViewTreeObserver

/**
 * Waits once for the window of an activity to get focus, for at most [LIMIT_MS], without blocking a thread. Calls
 * [onEnd] exactly once and then holds no listener, timer or view. Main thread only.
 */
internal class FocusWait(
  private val timer: (Long, Runnable) -> () -> Unit,
  private val onEnd: (cancelled: Boolean) -> Unit
) : ViewTreeObserver.OnWindowFocusChangeListener {
  private var ended = false
  private var cancelTimer: (() -> Unit)? = null
  private var decorView: View? = null

  fun start(target: Activity) {
    cancelTimer = timer(LIMIT_MS) { end() }
    watch(target)
  }

  /** Waits for [target] from now on. The limit keeps running. */
  fun watch(target: Activity) {
    unwatch()
    if (target.hasWindowFocus()) return end()
    decorView = target.window.decorView.also { it.viewTreeObserver.addOnWindowFocusChangeListener(this) }
  }

  override fun onWindowFocusChanged(hasFocus: Boolean) {
    if (hasFocus) end()
  }

  fun end(cancelled: Boolean = false) {
    if (ended) return
    ended = true
    cancelTimer?.invoke()
    cancelTimer = null
    unwatch()
    onEnd(cancelled)
  }

  private fun unwatch() {
    // The observer changes when the view is attached to its window, so it is read again here.
    decorView?.viewTreeObserver?.removeOnWindowFocusChangeListener(this)
    decorView = null
  }

  private companion object { const val LIMIT_MS = 2_000L }
}
