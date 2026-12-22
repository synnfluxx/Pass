package dev.mxwq.pass

import android.app.Application
import androidx.lifecycle.DefaultLifecycleObserver
import androidx.lifecycle.LifecycleOwner
import androidx.lifecycle.ProcessLifecycleOwner
import dev.mxwq.pass.data.VaultRepository

class PassApplication : Application() {
    lateinit var repository: VaultRepository
        private set

    override fun onCreate() {
        super.onCreate()
        repository = VaultRepository(applicationContext)

        ProcessLifecycleOwner.get().lifecycle.addObserver(object : DefaultLifecycleObserver {
            override fun onStart(owner: LifecycleOwner) {
                repository.onAppForegrounded()
            }

            override fun onStop(owner: LifecycleOwner) {
                repository.onAppBackgrounded()
            }
        })
    }
}
