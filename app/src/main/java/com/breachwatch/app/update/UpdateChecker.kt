package com.breachwatch.app.update

import android.app.DownloadManager
import android.content.Context
import android.net.Uri
import android.os.Environment
import androidx.core.content.pm.PackageInfoCompat
import com.breachwatch.app.Config
import org.json.JSONObject
import java.net.HttpURLConnection
import java.net.URL

data class AppUpdateInfo(
    val versionCode: Long,
    val versionName: String,
    val apkUrl: String,
    val changelog: String = ""
)

object UpdateChecker {
    private const val PREFS = "breach_watch_prefs"
    private const val KEY_LAST_CHECK = "last_update_check_ms"

    fun shouldAutoCheck(context: Context): Boolean {
        val last = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).getLong(KEY_LAST_CHECK, 0L)
        return System.currentTimeMillis() - last >= Config.AUTO_CHECK_INTERVAL_MS
    }

    fun checkForUpdate(context: Context): AppUpdateInfo? {
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            .edit().putLong(KEY_LAST_CHECK, System.currentTimeMillis()).apply()

        val currentCode = try {
            val info = context.packageManager.getPackageInfo(context.packageName, 0)
            PackageInfoCompat.getLongVersionCode(info)
        } catch (_: Exception) {
            1L
        }

        val remote = fetchVersionJson() ?: fetchGitHubReleaseFallback() ?: return null
        return if (remote.versionCode > currentCode) remote else null
    }

    private fun fetchVersionJson(): AppUpdateInfo? {
        return try {
            val conn = (URL("${Config.VERSION_JSON_URL}?t=${System.currentTimeMillis()}").openConnection() as HttpURLConnection).apply {
                connectTimeout = 10000
                readTimeout = 10000
            }
            if (conn.responseCode != 200) return null
            val obj = JSONObject(conn.inputStream.bufferedReader().use { it.readText() })
            // New field names (latestVersionCode / latestVersion /
            // downloadUrl / changelog) with fallback to the original
            // versionCode / versionName / apkUrl names, so older
            // version.json files keep working.
            AppUpdateInfo(
                versionCode = obj.optLong(
                    "latestVersionCode", obj.optLong("versionCode", 0L)
                ),
                versionName = obj.optString(
                    "latestVersion", obj.optString("versionName", "")
                ),
                apkUrl = obj.optString(
                    "downloadUrl", obj.optString("apkUrl", "")
                ),
                changelog = obj.optString("changelog", "")
            )
        } catch (_: Exception) {
            null
        }
    }

    private fun fetchGitHubReleaseFallback(): AppUpdateInfo? {
        return try {
            val conn = (URL(Config.RELEASES_API_URL).openConnection() as HttpURLConnection).apply {
                connectTimeout = 10000
                readTimeout = 10000
                setRequestProperty("Accept", "application/vnd.github+json")
            }
            if (conn.responseCode != 200) return null
            val obj = JSONObject(conn.inputStream.bufferedReader().use { it.readText() })
            val body = obj.optString("body")
            val codeMatch = Regex("""versionCode:\s*(\d+)""").find(body) ?: return null
            val nameMatch = Regex("""versionName:\s*([\w.\-]+)""").find(body)
            val assets = obj.optJSONArray("assets")
            val apkUrl = if (assets != null && assets.length() > 0) {
                assets.getJSONObject(0).getString("browser_download_url")
            } else return null

            AppUpdateInfo(
                versionCode = codeMatch.groupValues[1].toLong(),
                versionName = nameMatch?.groupValues?.get(1) ?: obj.optString("tag_name", "latest"),
                apkUrl = apkUrl
            )
        } catch (_: Exception) {
            null
        }
    }

    fun startApkDownload(context: Context, apkUrl: String): Long {
        val dm = context.getSystemService(Context.DOWNLOAD_SERVICE) as DownloadManager
        val req = DownloadManager.Request(Uri.parse(apkUrl))
            .setTitle("Breach Watch Update")
            .setDescription("Downloading latest APK...")
            .setNotificationVisibility(DownloadManager.Request.VISIBILITY_VISIBLE_NOTIFY_COMPLETED)
            .setDestinationInExternalFilesDir(context, Environment.DIRECTORY_DOWNLOADS, "breach-watch-update.apk")
        return dm.enqueue(req)
    }
}
