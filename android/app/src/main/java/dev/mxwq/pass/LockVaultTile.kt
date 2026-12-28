package dev.mxwq.pass

import android.service.quicksettings.Tile
import android.service.quicksettings.TileService

class LockVaultTile : TileService() {
    override fun onStartListening() {
        super.onStartListening()
        qsTile?.apply {
            label = getString(R.string.lock_tile)
            state = Tile.STATE_INACTIVE
            updateTile()
        }
    }

    override fun onClick() {
        super.onClick()
        (application as PassApplication).repository.lock()
    }
}
