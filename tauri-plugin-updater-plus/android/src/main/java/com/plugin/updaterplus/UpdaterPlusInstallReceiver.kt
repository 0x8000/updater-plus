package com.plugin.updaterplus

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.pm.PackageInstaller
import android.os.Build
import java.util.concurrent.ConcurrentHashMap

class UpdaterPlusInstallReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        val sessionId = intent.getIntExtra(PackageInstaller.EXTRA_SESSION_ID, -1)
        val status = intent.getIntExtra(
            PackageInstaller.EXTRA_STATUS,
            PackageInstaller.STATUS_FAILURE,
        )
        val message = intent.getStringExtra(PackageInstaller.EXTRA_STATUS_MESSAGE)

        when (status) {
            PackageInstaller.STATUS_PENDING_USER_ACTION -> {
                val confirmIntent: Intent? =
                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                        intent.getParcelableExtra(Intent.EXTRA_INTENT, Intent::class.java)
                    } else {
                        @Suppress("DEPRECATION")
                        intent.getParcelableExtra(Intent.EXTRA_INTENT)
                    }
                if (confirmIntent == null) {
                    deliver(
                        sessionId,
                        PackageInstaller.STATUS_FAILURE,
                        "Android PackageInstaller did not provide a confirmation intent",
                    )
                    return
                }
                confirmIntent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                try {
                    context.startActivity(confirmIntent)
                    deliver(sessionId, status, null)
                } catch (error: Exception) {
                    deliver(
                        sessionId,
                        PackageInstaller.STATUS_FAILURE,
                        "Failed to open Android package confirmation dialog: ${error.message}",
                    )
                }
            }

            PackageInstaller.STATUS_SUCCESS -> {
                deliver(sessionId, status, null)
            }

            else -> {
                deliver(
                    sessionId,
                    status,
                    message ?: "Android PackageInstaller failed with status $status",
                )
            }
        }
    }

    companion object {
        private val callbacks = ConcurrentHashMap<Int, (Int, String?) -> Unit>()

        internal fun registerCallback(sessionId: Int, callback: (Int, String?) -> Unit) {
            callbacks[sessionId] = callback
        }

        internal fun removeCallback(sessionId: Int) {
            callbacks.remove(sessionId)
        }

        private fun deliver(sessionId: Int, status: Int, errorMessage: String?) {
            val callback = callbacks.remove(sessionId) ?: return
            callback(status, errorMessage)
        }
    }
}
