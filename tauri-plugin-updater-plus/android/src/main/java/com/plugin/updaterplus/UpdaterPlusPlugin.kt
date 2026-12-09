package com.plugin.updaterplus

import android.app.Activity
import android.app.PendingIntent
import android.content.Intent
import android.content.pm.PackageInstaller
import android.net.Uri
import android.os.Build
import android.provider.Settings
import androidx.activity.result.ActivityResult
import app.tauri.annotation.ActivityCallback
import app.tauri.annotation.Command
import app.tauri.annotation.InvokeArg
import app.tauri.annotation.TauriPlugin
import app.tauri.plugin.Invoke
import app.tauri.plugin.JSObject
import app.tauri.plugin.Plugin
import java.io.File
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean

@InvokeArg
class InstallApkArgs {
    lateinit var path: String
}

@TauriPlugin
class UpdaterPlusPlugin(private val activity: Activity) : Plugin(activity) {
    private val installExecutor = Executors.newSingleThreadExecutor { runnable ->
        Thread(runnable, "updater-plus-install-apk").apply { isDaemon = true }
    }

    @Volatile
    private var pendingApkFile: File? = null

    @Command
    fun getBaseApkPath(invoke: Invoke) {
        val result = JSObject()
        result.put("path", activity.applicationInfo?.sourceDir)
        invoke.resolve(result)
    }

    @Command
    fun installApk(invoke: Invoke) {
        val args = try {
            invoke.parseArgs(InstallApkArgs::class.java)
        } catch (error: Exception) {
            invoke.reject("Invalid APK install arguments: ${error.message}")
            return
        }

        installExecutor.execute {
            val source = File(args.path)
            if (!source.isFile || !source.canRead()) {
                activity.runOnUiThread {
                    invoke.reject("APK file not found or unreadable: ${args.path}")
                }
                return@execute
            }

            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O &&
                !activity.packageManager.canRequestPackageInstalls()
            ) {
                pendingApkFile = source
                activity.runOnUiThread {
                    try {
                        val intent = Intent(
                            Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES,
                            Uri.parse("package:${activity.packageName}"),
                        )
                        startActivityForResult(invoke, intent, "onUnknownSourcesResult")
                    } catch (error: Exception) {
                        pendingApkFile = null
                        invoke.reject("Failed to open unknown app sources settings: ${error.message}")
                    }
                }
                return@execute
            }

            commitApkSession(source, invoke)
        }
    }

    @ActivityCallback
    fun onUnknownSourcesResult(invoke: Invoke, result: ActivityResult) {
        val _ignored = result
        val apkFile = pendingApkFile
        pendingApkFile = null
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O &&
            !activity.packageManager.canRequestPackageInstalls()
        ) {
            invoke.reject("Permission to install unknown apps was not granted")
            return
        }
        if (apkFile == null) {
            invoke.reject("Pending APK update file is no longer available")
            return
        }

        installExecutor.execute {
            if (!apkFile.isFile || !apkFile.canRead()) {
                activity.runOnUiThread {
                    invoke.reject("Pending APK update file is no longer available")
                }
                return@execute
            }
            commitApkSession(apkFile, invoke)
        }
    }

    private fun commitApkSession(source: File, invoke: Invoke) {
        val appContext = activity.applicationContext
        val packageInstaller = appContext.packageManager.packageInstaller
        val settled = AtomicBoolean(false)
        var sessionId = -1
        var session: PackageInstaller.Session? = null

        try {
            val apkSize = source.length()
            if (apkSize <= 0L) {
                throw IllegalStateException("APK file is empty: ${source.absolutePath}")
            }

            val params = PackageInstaller.SessionParams(
                PackageInstaller.SessionParams.MODE_FULL_INSTALL,
            ).apply {
                setSize(apkSize)
                setAppPackageName(appContext.packageName)
            }

            sessionId = packageInstaller.createSession(params)
            val openedSession = packageInstaller.openSession(sessionId)
            session = openedSession
            streamApkToSession(openedSession, source, apkSize)

            val callbackIntent = Intent(appContext, UpdaterPlusInstallReceiver::class.java).apply {
                action = "${appContext.packageName}.updaterplus.INSTALL_COMMIT"
                putExtra(PackageInstaller.EXTRA_SESSION_ID, sessionId)
            }
            val pendingFlags = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_MUTABLE
            } else {
                PendingIntent.FLAG_UPDATE_CURRENT
            }
            val pendingIntent = PendingIntent.getBroadcast(
                appContext,
                sessionId,
                callbackIntent,
                pendingFlags,
            )

            UpdaterPlusInstallReceiver.registerCallback(sessionId) { status, errorMessage ->
                if (!settled.compareAndSet(false, true)) {
                    return@registerCallback
                }
                activity.runOnUiThread {
                    when (status) {
                        PackageInstaller.STATUS_PENDING_USER_ACTION,
                        PackageInstaller.STATUS_SUCCESS,
                        -> invoke.resolve(JSObject())

                        else -> invoke.reject(
                            errorMessage
                                ?: "Failed to launch Android APK installer (status $status)",
                        )
                    }
                }
            }

            openedSession.commit(pendingIntent.intentSender)
            runCatching { openedSession.close() }
            session = null
        } catch (error: Exception) {
            if (sessionId != -1) {
                UpdaterPlusInstallReceiver.removeCallback(sessionId)
            }
            val failedSession = session
            if (failedSession != null) {
                runCatching { failedSession.abandon() }
                runCatching { failedSession.close() }
            } else if (sessionId != -1) {
                runCatching { packageInstaller.abandonSession(sessionId) }
            }
            if (settled.compareAndSet(false, true)) {
                activity.runOnUiThread {
                    invoke.reject("Failed to commit Android PackageInstaller session: ${error.message}")
                }
            }
        }
    }

    private fun streamApkToSession(
        session: PackageInstaller.Session,
        source: File,
        apkSize: Long,
    ) {
        var totalWritten = 0L
        source.inputStream().use { input ->
            session.openWrite("base.apk", 0L, apkSize).use { output ->
                val buffer = ByteArray(STREAM_BUFFER_BYTES)
                while (true) {
                    val read = input.read(buffer)
                    if (read <= 0) {
                        break
                    }
                    output.write(buffer, 0, read)
                    totalWritten += read
                }
                if (totalWritten != apkSize) {
                    throw IllegalStateException(
                        "APK byte count changed while streaming: expected $apkSize, wrote $totalWritten",
                    )
                }
                session.fsync(output)
            }
        }
    }

    companion object {
        private const val STREAM_BUFFER_BYTES = 64 * 1024
    }
}
