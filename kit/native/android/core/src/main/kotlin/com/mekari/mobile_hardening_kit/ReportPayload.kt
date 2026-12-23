package com.mekari.mobile_hardening_kit

import android.util.Base64
import java.security.MessageDigest

/**
 * Encodes report maps as JSON in map order. Unpaired surrogates are escaped, so the result always has one
 * unambiguous UTF-8 form to hash.
 */
internal fun toJson(value: Any?): String = StringBuilder().also { it.appendJson(value) }.toString()

private fun StringBuilder.appendJson(value: Any?) {
  when (value) {
    is Map<*, *> -> {
      append('{')
      value.entries.forEachIndexed { index, (key, item) ->
        if (index > 0) append(',')
        appendQuoted(key.toString())
        append(':')
        appendJson(item)
      }
      append('}')
    }
    is Iterable<*> -> {
      append('[')
      value.forEachIndexed { index, item ->
        if (index > 0) append(',')
        appendJson(item)
      }
      append(']')
    }
    null, is Boolean, is Number -> append(value)
    else -> appendQuoted(value.toString())
  }
}

private fun StringBuilder.appendQuoted(text: String) {
  append('"')
  text.forEachIndexed { index, char ->
    val unpaired = (char.isHighSurrogate() && text.getOrNull(index + 1)?.isLowSurrogate() != true) ||
      (char.isLowSurrogate() && text.getOrNull(index - 1)?.isHighSurrogate() != true)
    when {
      char == '"' || char == '\\' -> append('\\').append(char)
      char < ' ' || unpaired -> append("\\u").append(char.code.toString(16).padStart(4, '0'))
      else -> append(char)
    }
  }
  append('"')
}

/** Unpadded base64url SHA-256 of the UTF-8 bytes of [text]. */
internal fun sha256Base64Url(text: String): String = Base64.encodeToString(
  MessageDigest.getInstance("SHA-256").digest(text.toByteArray(Charsets.UTF_8)),
  Base64.URL_SAFE or Base64.NO_PADDING or Base64.NO_WRAP
)
