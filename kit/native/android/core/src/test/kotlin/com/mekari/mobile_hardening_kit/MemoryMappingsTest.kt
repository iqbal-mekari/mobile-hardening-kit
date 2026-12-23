package com.mekari.mobile_hardening_kit

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class MemoryMappingsTest {
  private val app = "com.example.app"

  private fun foreign(
    vararg rows: Pair<String, String>, libraries: List<String> = emptyList(), system: (String) -> Boolean? = { null }
  ) = hasForeignCode(rows.map { Mapping(it.first, it.second) }, app, libraries, system)

  @Test fun rowsAreParsedWithSpacesDeletedSuffixesAndGarbage() {
    val files = FakeFiles(contents = mapOf("/proc/self/maps" to listOf(
      "7000-8000 r-xp 00000000 fd:00 12   /data/app/a b/lib.so (deleted)", "8000-9000 rw-p 00000000 00:00 0", "junk", ""
    )))
    assertEquals(listOf("r-xp" to "/data/app/a b/lib.so", "rw-p" to ""), files.mappings().map { it.perms to it.path })
  }

  @Test fun installOwnerCoversEveryPathLayout() {
    for (path in listOf(
      "/data/app/$app-1/base.apk", "/data/app/$app/base.apk", "/data/app/~~a-b_c==/$app-x-y_z==/base.apk",
      "/data/app/$app-1/oat/arm64/base.odex", "/mnt/expand/57f8f4bc-abf4/app/~~a==/$app-b==/lib/arm64/liba.so"
    )) assertEquals(path, app, installOwner(path))
    for (path in listOf("", "/system/app/A/A.apk", "/data/data/$app/base.apk", "/data/app/base.apk", "/data/app/~~a==/x")) {
      assertNull(path, installOwner(path))
    }
  }

  @Test fun codeOfAnotherPackageIsForeign() {
    for (row in listOf(
      "r-xp" to "/data/app/~~a==/com.other.host-b==/lib/arm64/libhook.so",
      "r-xp" to "/data/app/~~a==/com.other.host-b==/base.apk",
      "r--p" to "/data/app/~~a==/com.other.host-b==/oat/arm64/base.odex",
      "rw-p" to "/data/app/com.other.host-1/oat/arm64/base.vdex",
      "r-xp" to "/data/user/0/com.other.host/virtual/data/app/$app/lib/liba.so",
      "r--p" to "/data/data/com.other.host/files/payload.dex",
      "r-xp" to "/data/user_de/10/com.other.host/a.so"
    )) assertTrue(row.toString(), foreign(row))
  }

  @Test fun ordinaryMappingsAreNotForeign() {
    assertFalse(foreign(
      "r-xp" to "/data/app/~~a==/$app-b==/lib/arm64/libapp.so",
      "r--p" to "/data/user/0/$app/code_cache/a.dex",
      "r-xp" to "/system/lib64/libart.so",
      "r-xp" to "/data/dalvik-cache/arm64/system@framework@boot.oat",
      "r--s" to "/data/resource-cache/com.other.host-b==@base.apk@idmap",
      "r--s" to "/data/misc/shared_relro/a.jar",
      "r-xp" to "", "r-xp" to "[anon:dalvik-jit-code-cache]", "r" to "/data/app/com.other.host-1/a.so"
    ))
  }

  @Test fun anotherAppsResourcesAreNotCode() {
    assertFalse(foreign(
      "r--s" to "/data/app/~~a==/com.other.chat-b==/base.apk", "r--s" to "/data/app/com.other.chat-1/split_config.en.apk",
      "r--s" to "/data/user/0/com.other.chat/files/font.ttf"
    ))
  }

  @Test fun dexRunStraightFromAnotherAppsApkIsForeign() {
    val apk = "/data/app/~~a==/com.other.host-b==/base.apk"
    for (row in listOf(
      "r--p" to apk,
      "r--p" to "[anon:dalvik-classes.dex extracted in memory from $apk]",
      "r--p" to "[anon:dalvik-classes2.dex extracted in memory from $apk!classes2.dex]",
      "r--p" to "/dev/ashmem/dalvik-classes.dex extracted in memory from /data/app/com.other.host-1/base.apk",
      "r--p" to "[anon:dalvik-classes.dex extracted in memory from /data/user/0/com.other.host/files/guest.apk]"
    )) assertTrue(row.toString(), foreign(row))
  }

  @Test fun extractedDexRowsAreReadFromTheMapsFile() {
    val files = FakeFiles(contents = mapOf("/proc/self/maps" to listOf(
      "7000-8000 r--p 00000000 00:00 0    [anon:dalvik-classes.dex extracted in memory from /data/app/com.other.host-1/base.apk]"
    )))
    assertTrue(hasForeignCode(files.mappings(), app, emptyList()) { null })
  }

  @Test fun extractedDexOfTheAppItselfOrASharedProviderIsNotForeign() {
    for (path in listOf(
      "/data/app/~~a==/$app-b==/base.apk", "/data/user/0/$app/cache/plugin.apk", "/system/app/Other/Other.apk",
      "/data/app/~~a==/com.google.android.gms-b==/base.apk", "/data/app/~~a==/com.google.android.webview-b==/base.apk"
    )) {
      assertFalse(path, foreign("r--p" to path))
      assertFalse(path, foreign("r--p" to "[anon:dalvik-classes.dex extracted in memory from $path]"))
    }
    assertFalse(foreign("r--p" to "[anon:dalvik-Anonymous-DexFile@0x1]"))
  }

  @Test fun sharedCodeProvidersAreIgnored() {
    for (name in listOf(
      "com.google.android.webview", "com.android.chrome", "com.google.android.trichromelibrary_647805138",
      "com.google.android.gms", "com.google.ar.core", "com.vendor.WebView", "org.chromium.shell", "com.vendor.gpudriver.x1",
      "com.huawei.hwid"
    )) {
      assertFalse(name, foreign("r-xp" to "/data/app/~~a==/$name-b==/base.apk"))
      assertFalse(name, foreign("r--p" to "/data/user_de/0/$name/app_chimera/m/1/a.odex"))
    }
  }

  @Test fun declaredLibrariesAndSystemPackagesAreIgnored() {
    val row = "r-xp" to "/data/app/~~a==/com.other.lib-b==/lib/arm64/a.so"
    assertFalse(foreign(row, libraries = listOf("/system/framework/x.jar", "/data/app/~~a==/com.other.lib-b==/base.apk")))
    assertFalse(foreign(row, system = { it == "com.other.lib" }))
    assertTrue(foreign(row, system = { false }))
  }
}
