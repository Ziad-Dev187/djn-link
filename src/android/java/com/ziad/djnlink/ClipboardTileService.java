package com.ziad.djnlink;

import android.content.Intent;
import android.os.Build;
import android.service.quicksettings.Tile;
import android.service.quicksettings.TileService;

/**
 * Quick-settings tile: send clipboard to the paired PC.
 * Android 10+ only lets the focused app read the clipboard, so the tile
 * opens a transparent activity that reads it while focused, sends, and
 * closes — we say that plainly instead of promising background magic.
 */
public class ClipboardTileService extends TileService {
    @Override public void onStartListening() {
        super.onStartListening();
        Tile tile = getQsTile();
        if (tile != null) {
 // Paired only: the send path refuses guest sessions, so
 // showing ACTIVE for a guest was a lie on the lockscreen.
            boolean connected = LinkService.instance != null
                    && LinkService.instance.isPairedSession();
            tile.setState(connected ? Tile.STATE_ACTIVE : Tile.STATE_INACTIVE);
            if (Build.VERSION.SDK_INT >= 29) {
                tile.setSubtitle(connected ? "ابعت الحافظة للكمبيوتر" : "مش متصل");
            }
            tile.updateTile();
        }
    }

    @Override public void onClick() {
        super.onClick();
 // Locked phone: anyone holding it could otherwise send the
 // clipboard to the PC from the QS panel without unlocking.
 // Require unlock first; the send then proceeds as tapped.
        if (isLocked()) {
            unlockAndRun(this::launchSend);
            return;
        }
        launchSend();
    }

    private void launchSend() {
        if (isLocked()) return; // re-check after unlockAndRun callback
        Intent i = new Intent(this, ClipboardSendActivity.class)
                .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
        if (Build.VERSION.SDK_INT >= 34) {
            startActivityAndCollapse(
                    android.app.PendingIntent.getActivity(this, 0, i,
                            android.app.PendingIntent.FLAG_UPDATE_CURRENT
                                    | android.app.PendingIntent.FLAG_IMMUTABLE));
        } else {
            startActivityAndCollapse(i);
        }
        onStartListening(); // refresh tile state after the tap
    }
}
