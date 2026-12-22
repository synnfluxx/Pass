package dev.mxwq.pass.credentials

import android.app.PendingIntent
import android.content.Intent
import android.os.CancellationSignal
import android.os.OutcomeReceiver
import android.os.SystemClock
import androidx.annotation.RequiresApi
import androidx.credentials.exceptions.ClearCredentialException
import androidx.credentials.exceptions.CreateCredentialException
import androidx.credentials.exceptions.GetCredentialException
import androidx.credentials.provider.*
import java.util.UUID

internal enum class Operation(val create: Boolean, val passkey: Boolean) {
    SAVE(true, false), REGISTER(true, true), PASSWORD(false, false), SIGN(false, true)
}

@RequiresApi(34)
class PassCredentialProviderService : CredentialProviderService() {
    private fun pending(operation: Operation): PendingIntent {
        val intent = Intent(this, CredentialActivity::class.java).apply {
            action = operation.name
            identifier = UUID.randomUUID().toString()
            putExtra("issuedAt", SystemClock.elapsedRealtime())
        }
        // Credential Manager fills in the final request only after the user selects Pass.
        return PendingIntent.getActivity(this, 0, intent, PendingIntent.FLAG_MUTABLE or PendingIntent.FLAG_ONE_SHOT)
    }

    override fun onBeginGetCredentialRequest(
        request: BeginGetCredentialRequest,
        cancellationSignal: CancellationSignal,
        callback: OutcomeReceiver<BeginGetCredentialResponse, GetCredentialException>
    ) {
        val result = BeginGetCredentialResponse.Builder()
        for (option in request.beginGetCredentialOptions) {
            if (cancellationSignal.isCanceled) return
            val entry = when (option) {
                is BeginGetPasswordOption -> PasswordCredentialEntry.Builder(
                    this, "Pass", pending(Operation.PASSWORD), option
                ).build()
                is BeginGetPublicKeyCredentialOption -> PublicKeyCredentialEntry.Builder(
                    this, "Pass", pending(Operation.SIGN), option
                ).build()
                else -> continue
            }
            result.addCredentialEntry(entry)
        }
        if (!cancellationSignal.isCanceled) callback.onResult(result.build())
    }

    override fun onBeginCreateCredentialRequest(
        request: BeginCreateCredentialRequest,
        cancellationSignal: CancellationSignal,
        callback: OutcomeReceiver<BeginCreateCredentialResponse, CreateCredentialException>
    ) {
        val result = BeginCreateCredentialResponse.Builder()
        val operation = when (request) {
            is BeginCreatePasswordCredentialRequest -> Operation.SAVE
            is BeginCreatePublicKeyCredentialRequest -> Operation.REGISTER
            else -> null
        }
        if (operation != null) {
            result.addCreateEntry(CreateEntry.Builder("Pass", pending(operation)).build())
        }
        if (!cancellationSignal.isCanceled) callback.onResult(result.build())
    }

    override fun onClearCredentialStateRequest(
        request: ProviderClearCredentialStateRequest,
        cancellationSignal: CancellationSignal,
        callback: OutcomeReceiver<Void?, ClearCredentialException>
    ) {
        if (!cancellationSignal.isCanceled) callback.onResult(null)
    }
}
