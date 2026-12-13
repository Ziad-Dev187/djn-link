package com.ziad.djnlink;

import android.content.ComponentName;
import android.content.Context;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageManager;
import android.media.AudioManager;
import android.media.MediaMetadata;
import android.media.session.MediaController;
import android.media.session.MediaSessionManager;
import android.media.session.PlaybackState;
import android.os.Handler;
import android.os.Looper;
import android.os.SystemClock;

import org.json.JSONObject;

import java.util.List;

/**
 * Phone now-playing + media control .
 *
 * Reading other apps' media sessions requires the same notification
 * access grant as notification mirroring (Android ties the two together);
 * without it {@link #refresh()} honestly reports "unavailable" and no
 * fake state is ever sent. Volume/mute go through AudioManager and work
 * regardless.
 */
final class MediaHub {
    interface Sink { boolean onMediaState(JSONObject state); }

    static final class NowPlaying {
        String title = "", artist = "", app = "";
        boolean playing;
        long positionMs, durationMs;
        boolean available;
    }

    private final Context ctx;
    private final Store store;
    private final Sink sink;
    private final Handler main = new Handler(Looper.getMainLooper());
    private MediaSessionManager manager;
    private boolean sessionsListenerAdded = false;
    private volatile MediaController controller;
    private long lastVolumeAt = 0, lastTransportAt = 0;
    private String lastSentSig = "";
    volatile NowPlaying current = new NowPlaying();

    private final MediaSessionManager.OnActiveSessionsChangedListener sessionsListener =
            controllers -> bindController(pickController(controllers));

    private final MediaController.Callback controllerCallback = new MediaController.Callback() {
        @Override public void onPlaybackStateChanged(PlaybackState state) { publish(); }
        @Override public void onMetadataChanged(MediaMetadata metadata) { publish(); }
        @Override public void onSessionDestroyed() { refresh(); }
    };

    MediaHub(Context ctx, Store store, Sink sink) {
        this.ctx = ctx.getApplicationContext();
        this.store = store;
        this.sink = sink;
    }

    private ComponentName listenerComponent() {
        return new ComponentName(ctx, NotificationMirrorService.class);
    }

    /** (Re)bind to active sessions. Safe to call often; no-op without the
     *  notification-access grant (getActiveSessions throws SecurityException). */
    synchronized void refresh() {
        if (!store.mediaSyncEnabled()) {
            unbind();
            current = new NowPlaying();
            return;
        }
        try {
            if (manager == null) {
                manager = (MediaSessionManager)
                        ctx.getSystemService(Context.MEDIA_SESSION_SERVICE);
                if (manager == null) return;
            }
            if (!sessionsListenerAdded) {
 // Throws SecurityException until notification access is
 // granted; retried on the next refresh() after the grant.
                manager.addOnActiveSessionsChangedListener(sessionsListener,
                        listenerComponent(), main);
                sessionsListenerAdded = true;
            }
            List<MediaController> sessions = manager.getActiveSessions(listenerComponent());
            bindController(pickController(sessions));
        } catch (SecurityException e) {
 // Notification access not granted: media state is unavailable.
            current = new NowPlaying();
        } catch (Exception ignored) {
            current = new NowPlaying();
        }
    }

    synchronized void stop() { // sync vs publish/bind races
        try {
            if (manager != null) {
                manager.removeOnActiveSessionsChangedListener(sessionsListener);
            }
        } catch (Exception ignored) {}
        manager = null;
        sessionsListenerAdded = false;
        unbind();
 // No stale now-playing after stop, and the next publishForce
 // after a restart must not be suppressed by an old signature.
        current = new NowPlaying();
        lastSentSig = "";
    }

    private MediaController pickController(List<MediaController> sessions) {
        if (sessions == null || sessions.isEmpty()) return null;
        MediaController fallback = null;
        for (MediaController c : sessions) {
            if (c == null) continue;
            // Per-app notification opt-out also opts out of media
            // title/control leakage for that app.
            if (!store.notifAppEnabled(c.getPackageName())) continue;
            try {
                PlaybackState ps = c.getPlaybackState();
                if (ps != null && ps.getState() == PlaybackState.STATE_PLAYING) return c;
                if (fallback == null && c.getMetadata() != null) fallback = c;
            } catch (Exception ignored) {
 // A session dying mid-iteration must not crash refresh.
            }
        }
        if (fallback != null) return fallback;
        for (MediaController c : sessions) {
            if (c != null && store.notifAppEnabled(c.getPackageName())) return c;
        }
        return null;
    }

    private synchronized void bindController(MediaController next) {
        if (controller != null && next != null
                && controller.getSessionToken() != null
                && controller.getSessionToken().equals(next.getSessionToken())) {
            controller = next;
            publish();
            return;
        }
        unbind();
        controller = next;
        if (controller != null) {
            try { controller.registerCallback(controllerCallback, main); }
            catch (Exception ignored) {}
        }
        publish();
    }

    private synchronized void unbind() {
        if (controller != null) {
            try { controller.unregisterCallback(controllerCallback); }
            catch (Exception ignored) {}
            controller = null;
        }
    }

    /** Read the current session and forward it if it changed. */
    synchronized void publish() {
        NowPlaying np = readCurrent();
        current = np;
        if (!store.mediaSyncEnabled()) return;
        // Publish the empty state too: the PC tab must clear instead of
        // showing a stale track, and an explicit empty state proves the
        // pipeline works when nothing is playing.
        String sig = Protocol.mediaSignature(np.available, np.title,
                np.artist, np.app, np.playing, np.durationMs);
        if (sig.equals(lastSentSig)) return;
        try {
            JSONObject m = new JSONObject()
                    .put("type", "media_state")
                    .put("title", np.available ? np.title : "")
                    .put("artist", np.available ? np.artist : "")
                    .put("app", np.available ? np.app : "")
                    .put("playing", np.available && np.playing)
                    .put("positionMs", np.available ? np.positionMs : 0)
                    .put("durationMs", np.available ? np.durationMs : 0);
            // Only remember the signature after a successful send: the
            // old code marked it sent even when the sink dropped it
            // (not paired yet / queue shed), so the PC media tab stayed
            // blank for that track forever.
            if (sink.onMediaState(m)) lastSentSig = sig;
        } catch (Exception ignored) {}
    }

    /** Force-send current state (e.g. right after pairing connects). */
    synchronized void publishForce() {
        lastSentSig = "";
        publish();
    }

    private NowPlaying readCurrent() {
        NowPlaying np = new NowPlaying();
        MediaController c = controller;
        if (c == null || !store.notifAppEnabled(c.getPackageName())) return np;
        try {
            MediaMetadata md = c.getMetadata();
            if (md == null) {
                // Some players publish a session before metadata; the
                // app name + playing flag still tell the PC something
                // real is playing instead of a blank tab.
                np.app = cap(appLabel(c.getPackageName()), 100);
                PlaybackState ps0 = c.getPlaybackState();
                np.playing = ps0 != null
                        && (ps0.getState() == PlaybackState.STATE_PLAYING
                        || ps0.getState() == PlaybackState.STATE_BUFFERING);
                np.available = np.playing
                        && Protocol.mediaAvailable("", "", np.app);
                return np;
            }
            np.title = firstNonEmpty(
                    md.getString(MediaMetadata.METADATA_KEY_TITLE),
                    md.getString(MediaMetadata.METADATA_KEY_DISPLAY_TITLE));
            if (np.title.isEmpty()) {
                np.title = firstNonEmpty(
                        md.getString(MediaMetadata.METADATA_KEY_DISPLAY_SUBTITLE),
                        md.getString(MediaMetadata.METADATA_KEY_DISPLAY_DESCRIPTION));
            }
            np.artist = firstNonEmpty(
                    md.getString(MediaMetadata.METADATA_KEY_ARTIST),
                    md.getString(MediaMetadata.METADATA_KEY_ALBUM_ARTIST));
 // Hostile/buggy session metadata: cap durations so the
 // PC UI and position math never see absurd values.
            np.durationMs = Math.max(0, Math.min(7L * 24 * 3600 * 1000,
                    md.getLong(MediaMetadata.METADATA_KEY_DURATION)));
 // Metadata is other apps' untrusted strings: cap before
 // they reach the wire, the log, or a TextView.
            np.title = cap(np.title, 300);
            np.artist = cap(np.artist, 300);
            np.app = cap(appLabel(c.getPackageName()), 100);
            PlaybackState ps = c.getPlaybackState();
            if (ps != null) {
                np.playing = ps.getState() == PlaybackState.STATE_PLAYING
                        || ps.getState() == PlaybackState.STATE_BUFFERING
                        || ps.getState() == PlaybackState.STATE_CONNECTING;
                long pos = ps.getPosition();
                if (np.playing && ps.getLastPositionUpdateTime() > 0) {
                    long elapsed = SystemClock.elapsedRealtime()
                            - ps.getLastPositionUpdateTime();
                    pos += (long) (elapsed * ps.getPlaybackSpeed());
                }
                if (Double.isNaN(ps.getPlaybackSpeed())
                        || Double.isInfinite(ps.getPlaybackSpeed())) {
                    pos = ps.getPosition();
                }
                np.positionMs = Math.max(0,
                        Math.min(7L * 24 * 3600 * 1000, pos));
                if (np.durationMs > 0) {
                    np.positionMs = Math.min(np.positionMs, np.durationMs);
                }
            }
            np.available = Protocol.mediaAvailable(np.title, np.artist, np.app);
        } catch (Exception ignored) {}
        return np;
    }

    private static String cap(String s, int max) {
 // Bidi/control strip: track titles are other apps' strings
 // rendered on the PC and phone.
        return Ui.cap(s, max);
    }

    private String firstNonEmpty(String a, String b) {
        if (a != null && !a.trim().isEmpty()) return a.trim();
        return b == null ? "" : b.trim();
    }

    private String appLabel(String pkg) {
        if (pkg == null) return "";
        try {
            PackageManager pm = ctx.getPackageManager();
            ApplicationInfo info = pm.getApplicationInfo(pkg, 0);
            CharSequence label = pm.getApplicationLabel(info);
            if (label != null && label.length() > 0) return label.toString();
        } catch (Exception ignored) {}
        return pkg;
    }

    /** Apply a media_control action to the phone (from PC or local UI).
     *  The media-sync toggle gates every action: previously volume/mute
     *  bypassed it (AudioManager needs no session), so the PC could
     *  still change phone volume after the user turned sync off. */
    boolean control(String action) {
        if (action == null || !store.mediaSyncEnabled()) return false;
 // Rate-limit: the peer action window allows 30/s, which for
 // volume means max/min + system-UI popup spam in a second,
 // and for transport means skip-spam through a playlist.
        long now = System.currentTimeMillis();
        boolean volume = action.startsWith("volume_") || action.equals("mute");
        synchronized (this) {
            if (volume) {
                if (now - lastVolumeAt < 150) return false;
                lastVolumeAt = now;
            } else {
                if (now - lastTransportAt < 300) return false;
                lastTransportAt = now;
            }
        }
        try {
            AudioManager audio = (AudioManager) ctx.getSystemService(Context.AUDIO_SERVICE);
            switch (action) {
                case "volume_up":
                    if (audio != null) audio.adjustStreamVolume(AudioManager.STREAM_MUSIC,
                            AudioManager.ADJUST_RAISE, AudioManager.FLAG_SHOW_UI);
                    return audio != null;
                case "volume_down":
                    if (audio != null) audio.adjustStreamVolume(AudioManager.STREAM_MUSIC,
                            AudioManager.ADJUST_LOWER, AudioManager.FLAG_SHOW_UI);
                    return audio != null;
                case "mute":
                    if (audio != null) {
                        boolean muted = audio.isStreamMute(AudioManager.STREAM_MUSIC);
                        audio.adjustStreamVolume(AudioManager.STREAM_MUSIC,
                                muted ? AudioManager.ADJUST_UNMUTE : AudioManager.ADJUST_MUTE,
                                AudioManager.FLAG_SHOW_UI);
                    }
                    return audio != null;
                default:
                    break;
            }
            MediaController c = controller;
            if (c == null) {
                refresh();
                c = controller;
            }
            if (c == null || !store.notifAppEnabled(c.getPackageName())) {
                return false;
            }
            MediaController.TransportControls tc = c.getTransportControls();
            switch (action) {
                case "play_pause": {
                    PlaybackState ps = c.getPlaybackState();
                    if (ps != null && ps.getState() == PlaybackState.STATE_PLAYING) tc.pause();
                    else tc.play();
                    return true;
                }
                case "next":
                    tc.skipToNext();
                    return true;
                case "previous":
                    tc.skipToPrevious();
                    return true;
                default:
                    return false;
            }
        } catch (Exception e) {
            return false;
        }
    }
}
