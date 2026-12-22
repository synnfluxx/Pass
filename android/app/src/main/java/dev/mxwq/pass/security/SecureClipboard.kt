package dev.mxwq.pass.security

import android.content.ClipData
import android.content.ClipDescription
import android.content.ClipboardManager
import android.content.Context
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.PersistableBundle

class SecureClipboard(context: Context) {
    private val clipboard = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
    private val handler = Handler(Looper.getMainLooper())
    private var clearRunnable: Runnable? = null
    private var lastCopiedValue: String? = null

    fun copy(label: String, text: String, sensitive: Boolean, clearAfterSeconds: Int) {
        val clip = ClipData.newPlainText(label, text)
        if (sensitive) {
            val extras = PersistableBundle().apply {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                    putBoolean(ClipDescription.EXTRA_IS_SENSITIVE, true)
                } else {
                    putBoolean("android.content.extra.IS_SENSITIVE", true)
                }
            }
            clip.description.extras = extras
        }
        clipboard.setPrimaryClip(clip)

        clearRunnable?.let { handler.removeCallbacks(it) }
        clearRunnable = null

        if (sensitive && clearAfterSeconds > 0) {
            lastCopiedValue = text
            val r = Runnable { clearIfOwned() }
            clearRunnable = r
            handler.postDelayed(r, clearAfterSeconds * 1000L)
        } else {
            lastCopiedValue = null
        }
    }

    fun clearIfOwned() {
        clearRunnable?.let { handler.removeCallbacks(it) }
        clearRunnable = null
        val owned = lastCopiedValue ?: return
        lastCopiedValue = null
        try {
            val current = clipboard.primaryClip?.getItemAt(0)?.text?.toString()
            if (current == owned) {
                clipboard.clearPrimaryClip()
            }
        } catch (_: Exception) {
        }
    }
}
