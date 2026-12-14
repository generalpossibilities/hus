package org.hus.placeholder.hus_app

import android.app.Activity
import android.content.Intent
import io.flutter.embedding.android.FlutterActivity
import io.flutter.embedding.engine.FlutterEngine
import io.flutter.plugin.common.MethodChannel

/**
 * Another app starts HUS with `startActivityForResult` and the action
 * [ACTION_SIGNUP] (extras: registry, signal, optional reader). Dart reads
 * the request over the "org.hus/caller" channel and finishes with the
 * sign-up body (RESULT_OK) or an error reason (RESULT_CANCELED).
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
                            result.success(
                                mapOf(
                                    "registry" to i.getStringExtra("registry"),
                                    "signal" to i.getStringExtra("signal"),
                                    "reader" to i.getStringExtra("reader"),
                                    // Set only when started for a result.
                                    "caller" to callingPackage,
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

    companion object {
        /** Placeholder namespace until the app's real id is chosen. */
        const val ACTION_SIGNUP = "org.hus.action.SIGNUP"
    }
}
