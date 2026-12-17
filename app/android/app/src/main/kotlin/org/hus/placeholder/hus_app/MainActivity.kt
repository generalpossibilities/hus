package org.hus.placeholder.hus_app

import android.app.Activity
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import java.security.MessageDigest
import io.flutter.embedding.android.FlutterActivity
import io.flutter.embedding.engine.FlutterEngine
import io.flutter.plugin.common.MethodChannel

/**
 * Another app starts HUS with `startActivityForResult` and the action
 * [ACTION_SIGNUP] (extras: registry, and signal or account). Dart reads the
 * request over the "org.hus/caller" channel, with the caller as Android
 * reports it (its package and signing certificates: a registry bound to an
 * app serves only that one), and
 * finishes with the sign-up body (RESULT_OK) or an error reason
 * (RESULT_CANCELED).
 */
class MainActivity : FlutterActivity() {
    // singleTop: a request arriving while HUS is on top comes here; keep it
    // as the current intent so "request" doesn't answer with the old one.
    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
    }

    override fun configureFlutterEngine(flutterEngine: FlutterEngine) {
        super.configureFlutterEngine(flutterEngine)
        MethodChannel(flutterEngine.dartExecutor.binaryMessenger, "org.hus/caller")
            .setMethodCallHandler { call, result ->
                when (call.method) {
                    "request" -> {
                        val i = intent
                        if (i?.action == ACTION_SIGNUP) {
                            // Field by field: nothing from the caller's
                            // extras can stand in for what Android reports.
                            // callingPackage is set only for a result.
                            val caller = callingPackage
                            result.success(
                                mapOf(
                                    "registry" to i.getStringExtra("registry"),
                                    "signal" to i.getStringExtra("signal"),
                                    "account" to i.getStringExtra("account"),
                                    "caller" to caller,
                                    "caller_certs" to (caller?.let { certDigests(it) } ?: emptyList()),
                                )
                            )
                        } else {
                            result.success(null)
                        }
                    }
                    "finish" -> {
                        val args = call.arguments as? Map<*, *> ?: emptyMap<Any, Any>()
                        val data = Intent()
                        (args["body"] as? ByteArray)?.let { data.putExtra("body", it) }
                        (args["nullifier"] as? String)?.let { data.putExtra("nullifier", it) }
                        (args["error"] as? String)?.let { data.putExtra("error", it) }
                        val ok = args["ok"] == true
                        setResult(if (ok) Activity.RESULT_OK else Activity.RESULT_CANCELED, data)
                        result.success(null)
                        finish()
                    }
                    else -> result.notImplemented()
                }
            }
    }

    /**
     * SHA-256 of each certificate in [pkg]'s signing lineage (oldest first),
     * or nothing if it can't be read or has several signers: the registry's
     * binding names one certificate, so an app with several isn't matched.
     * Android 11+ always shows HUS "any app that launches an activity in your
     * app using the startActivityForResult() method" (developer.android.com,
     * package-visibility/automatic), so the lookup needs no <queries>. If it
     * ever fails, the list is empty and the caller is refused (fails closed).
     */
    private fun certDigests(pkg: String): List<ByteArray> {
        val sha256 = { b: ByteArray -> MessageDigest.getInstance("SHA-256").digest(b) }
        return try {
            if (Build.VERSION.SDK_INT >= 28) {
                val info = packageManager
                    .getPackageInfo(pkg, PackageManager.GET_SIGNING_CERTIFICATES)
                    .signingInfo ?: return emptyList()
                if (info.hasMultipleSigners()) emptyList()
                else info.signingCertificateHistory.map { sha256(it.toByteArray()) }
            } else {
                @Suppress("DEPRECATION")
                val sigs = packageManager
                    .getPackageInfo(pkg, PackageManager.GET_SIGNATURES)
                    .signatures
                if (sigs != null && sigs.size == 1) listOf(sha256(sigs[0].toByteArray())) else emptyList()
            }
        } catch (e: PackageManager.NameNotFoundException) {
            emptyList()
        }
    }

    companion object {
        /** Placeholder namespace until the app's real id is chosen. */
        const val ACTION_SIGNUP = "org.hus.action.SIGNUP"
    }
}
