package com.ziad.djnlink;

import android.app.Notification;
import android.app.PendingIntent;
import android.app.RemoteInput;
import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageManager;
import android.os.Bundle;
import android.provider.Settings;
import android.service.notification.NotificationListenerService;
import android.service.notification.StatusBarNotification;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Mirrors phone notifications to the paired PC .
 *
 * Only runs when the user grants notification access in system settings;
 * the settings tab explains why before sending the user there. Forwarding
 * additionally requires the master toggle, the per-app toggle, and an
 * established paired session (LinkService enforces the last part, so
 * guests and unpaired devices never see notifications). Our own
 * notifications are never forwarded.
 *
 * Honest limit: Android 15+ may hide sensitive notification bodies from
 * listener apps — we forward exactly what the OS gives us, never invent.
 */
public class NotificationMirrorService extends NotificationListenerService {
    static volatile NotificationMirrorService instance;

    private Store store;
    /** Key -> content fingerprint of what we actually forwarded.
     *  Key alone was not enough: an app can update the same key to a
     *  different conversation (or while mirroring was off/disconnected)
     *  and the PC could then reply to / dismiss content it never saw.
     *  Reply/dismiss now require the live notification to still match
     *  the forwarded fingerprint. */
    private final Map<String, String> forwarded = new LinkedHashMap<>();
    /** key -> last forward time, for update-spam coalescing. */
    private final Map<String, Long> lastForwardAt = new LinkedHashMap<>();
    private long lastReplyAt = 0;
    private long windowStart = 0;
    private int windowCount = 0;

    @Override public void onCreate() {
        super.onCreate();
        store = new Store(this);
    }

    @Override public void onListenerConnected() {
        instance = this;
        LinkService svc = LinkService.instance;
        if (svc != null) {
            svc.addLog("صلاحية قراءة الإشعارات مفعّلة — الإشعارات هتظهر على الكمبيوتر");
            svc.refreshV02();
            resendActive();
        }
    }

    @Override public void onListenerDisconnected() {
        if (instance == this) instance = null;
 // Access revoked/stopped: forget what we forwarded so a later
 // re-grant cannot reply to / dismiss stale keys sight-unseen.
        synchronized (forwarded) { forwarded.clear(); lastForwardAt.clear(); }
        LinkService svc = LinkService.instance;
        if (svc != null) svc.addLog("صلاحية قراءة الإشعارات اتوقفت — مرآة الإشعارات مش شغالة");
    }

    static boolean accessGranted(Context ctx) {
        try {
            String enabled = Settings.Secure.getString(ctx.getContentResolver(),
                    "enabled_notification_listeners");
            if (enabled == null) return false;
            String mine = new ComponentName(ctx, NotificationMirrorService.class)
                    .flattenToString();
            for (String part : enabled.split(":")) {
                if (part.equals(mine)) return true;
 // Some OEMs store the short flattened form.
                ComponentName cn = ComponentName.unflattenFromString(part);
                if (cn != null && cn.getPackageName().equals(ctx.getPackageName())
                        && cn.getClassName().equals(NotificationMirrorService.class.getName())) {
                    return true;
                }
            }
        } catch (Exception ignored) {}
        return false;
    }

    @Override public void onNotificationPosted(StatusBarNotification sbn) {
        forward(sbn);
    }

    @Override public void onNotificationRemoved(StatusBarNotification sbn) {
        if (sbn == null) return;
        String key = sbn.getKey();
        boolean wasForwarded;
        synchronized (forwarded) {
            wasForwarded = forwarded.remove(key) != null;
            lastForwardAt.remove(key);
        }
        if (!wasForwarded) return;
        LinkService svc = LinkService.instance;
        if (svc != null) svc.sendNotificationRemoved(key);
    }

    /** Re-send currently active notifications (on connect / listener start)
     *  so the PC copy matches the phone shade. */
    void resendActive() {
        try {
            StatusBarNotification[] active = getActiveNotifications();
            if (active == null) return;
            for (StatusBarNotification sbn : active) forward(sbn);
        } catch (Exception ignored) {}
    }

    private void forward(StatusBarNotification sbn) {
        if (sbn == null) return;
        String pkg = sbn.getPackageName();
        if (pkg == null || pkg.equals(getPackageName())) return; // never our own
        Notification n = sbn.getNotification();
        if (n == null || store == null) return;
 // Skip group summaries: the children carry the real content.
        if ((n.flags & Notification.FLAG_GROUP_SUMMARY) != 0) return;
        // Ongoing/status notifications (VPN, location, recording,
        // banking) are standing state, not messages: never mirror.
        if ((n.flags & Notification.FLAG_ONGOING_EVENT) != 0) return;
 // VISIBILITY_SECRET = the posting app said "never show this
 // content outside the unlocked phone". Mirroring it to the PC
 // would defeat exactly that; skip it entirely.
        if (n.visibility == Notification.VISIBILITY_SECRET) return;
        if (!store.notifMirrorEnabled()) return;

        String appName = cap(appLabel(pkg), 100);
        Bundle extras = n.extras;
        // Honour the posting app's lockscreen redaction: when it
        // supplied a publicVersion, mirror that, not the private body.
        if (n.visibility == Notification.VISIBILITY_PRIVATE
                && n.publicVersion != null && n.publicVersion.extras != null) {
            extras = n.publicVersion.extras;
        }
 // Cap untrusted lengths: a pathological notification body must
 // not blow the 1 MiB frame or the PC/phone rendering.
        String title = cap(charSeq(extras, Notification.EXTRA_TITLE), 300);
        String body = cap(charSeq(extras, Notification.EXTRA_BIG_TEXT), 2000);
        if (body.isEmpty()) body = cap(charSeq(extras, Notification.EXTRA_TEXT), 2000);
        if (body.isEmpty()) body = cap(charSeq(extras, Notification.EXTRA_SUB_TEXT), 2000);
        if (title.isEmpty() && body.isEmpty()) return; // nothing worth mirroring

        String fingerprint = fingerprint(pkg, title, body, n);
        long now = System.currentTimeMillis();
        synchronized (forwarded) {
 // Coalesce update spam: same key+content reposted in a
 // tight loop (progress bars, hostile app) must not write
 // prefs / flood the PC frame queue per repost.
            Long last = lastForwardAt.get(sbn.getKey());
            if (fingerprint.equals(forwarded.get(sbn.getKey()))
                    && last != null && now - last < 2000) return;
 // Global ceiling: 120 forwards/minute is far above human
 // notification volume; beyond it we drop (the shade copy
 // still exists on the phone).
            if (now - windowStart > 60_000) { windowStart = now; windowCount = 0; }
            if (windowCount >= 120) return;
        }
        // Only now touch Store: coalesced/global-dropped reposts must
        // not parse/commit prefs on the binder thread.
        if (!store.noteNotifApp(pkg, appName)) return;
        synchronized (forwarded) { windowCount++; }
        LinkService svc = LinkService.instance;
        if (svc == null) return;
        boolean sent = svc.sendNotificationPosted(
                sbn.getKey(), pkg, appName, title, body,
                replyAction(n) != null, sbn.getPostTime());
        if (sent && sbn.getKey() != null) {
            synchronized (forwarded) {
 // Bound the map: missed removals must not grow it for
 // the life of the process. Oldest keys lose PC
 // reply/dismiss first (honest failure, never a crash).
                forwarded.remove(sbn.getKey());
                while (forwarded.size() >= 500) {
                    java.util.Iterator<String> it = forwarded.keySet().iterator();
                    String eldest = it.next(); it.remove();
                    lastForwardAt.remove(eldest);
                }
                forwarded.put(sbn.getKey(), fingerprint);
                lastForwardAt.put(sbn.getKey(), now);
            }
        }
    }

    private static String cap(String s, int max) {
 // Bidi/control strip before the wire: a hostile app label or
 // title must not spoof another app in the PC UI. (Content is
 // otherwise forwarded verbatim; VISIBILITY_SECRET never is.)
        return Ui.cap(s, max);
    }

    private String fingerprint(String pkg, String title, String body,
                               Notification n) {
        StringBuilder sb = new StringBuilder(pkg).append('\n')
                .append(title).append('\n').append(body);
        Notification.Action a = replyAction(n);
        if (a != null) {
            sb.append("\nreply:").append(a.title).append(':')
                    .append(android.os.Build.VERSION.SDK_INT >= 28
                            ? a.getSemanticAction() : -1);
            RemoteInput[] inputs = a.getRemoteInputs();
            if (inputs != null) {
                for (RemoteInput ri : inputs) {
                    sb.append(':').append(ri.getResultKey());
                }
            }
        }
        return sb.toString();
    }

    /** Live notification still equals what we forwarded for this key? */
    private boolean stillForwarded(String key, StatusBarNotification sbn) {
        if (sbn == null || sbn.getNotification() == null) return false;
        Notification liveN = sbn.getNotification();
        Bundle extras = liveN.extras;
        if (liveN.visibility == Notification.VISIBILITY_PRIVATE
                && liveN.publicVersion != null
                && liveN.publicVersion.extras != null) {
            extras = liveN.publicVersion.extras;
        }
        String title = cap(charSeq(extras, Notification.EXTRA_TITLE), 300);
        String body = cap(charSeq(extras, Notification.EXTRA_BIG_TEXT), 2000);
        if (body.isEmpty()) body = cap(charSeq(extras, Notification.EXTRA_TEXT), 2000);
        if (body.isEmpty()) body = cap(charSeq(extras, Notification.EXTRA_SUB_TEXT), 2000);
        String live = fingerprint(sbn.getPackageName(), title, body, liveN);
        synchronized (forwarded) { return live.equals(forwarded.get(key)); }
    }

    private String charSeq(Bundle extras, String key) {
        if (extras == null) return "";
        CharSequence cs = extras.getCharSequence(key);
        return cs == null ? "" : cs.toString().trim();
    }

    private String appLabel(String pkg) {
        try {
            PackageManager pm = getPackageManager();
            ApplicationInfo info = pm.getApplicationInfo(pkg, 0);
            CharSequence label = pm.getApplicationLabel(info);
            if (label != null && label.length() > 0) return label.toString();
        } catch (Exception ignored) {}
        return pkg;
    }

    private Notification.Action replyAction(Notification n) {
        if (n == null || n.actions == null) return null;
        Notification.Action fallback = null;
        for (Notification.Action action : n.actions) {
            RemoteInput[] inputs = action.getRemoteInputs();
            if (inputs == null || inputs.length == 0) continue;
 // Prefer an action the posting app itself declared as a
 // reply. A bare RemoteInput can be anything (search, add
 // note, confirm-with-text): firing the first one as a
 // "reply" let a hostile notification turn the PC user's
 // chat reply into an arbitrary in-app action.
            if (android.os.Build.VERSION.SDK_INT >= 28
                    && action.getSemanticAction()
                            == Notification.Action.SEMANTIC_ACTION_REPLY) {
                return action;
            }
            if (fallback == null && action.title != null) {
                String t = action.title.toString().toLowerCase(java.util.Locale.US)
                        .trim();
                if (t.equals("reply") || t.equals("respond")
                        || t.equals("رد") || t.startsWith("reply ")
                        || t.startsWith("رد ")) {
                    fallback = action;
                }
            }
        }
        return fallback;
    }

    private StatusBarNotification findByKey(String key) {
        if (key == null || key.isEmpty() || key.length() > 512) return null;
        try {
            StatusBarNotification[] active = getActiveNotifications();
            if (active == null) return null;
            for (StatusBarNotification sbn : active) {
                if (key.equals(sbn.getKey())) return sbn;
            }
        } catch (Exception ignored) {}
        return null;
    }

    /**
     * PC asked to reply: fill the notification's RemoteInput and fire it.
     * ONLY for a notification we actually forwarded to this PC, and only
     * while mirroring is still enabled for that app. Previously any
     * active notification key worked, so the per-app opt-out (and the
     * master toggle) could be bypassed from the PC by guessing/reusing
     * a key — including notifications that were never mirrored.
     */
    boolean reply(String key, String text) {
        if (key == null || text == null || text.trim().isEmpty()
                || text.length() > 2000) return false;
        synchronized (forwarded) { if (!forwarded.containsKey(key)) return false; }
        if (store == null || !store.notifMirrorEnabled()) return false;
 // Paired PC is trusted, but a reply loop must not be able to
 // machine-gun messages as the user through this path.
        long now = System.currentTimeMillis();
        synchronized (forwarded) {
            if (now - lastReplyAt < 500) return false;
            lastReplyAt = now;
        }
        StatusBarNotification sbn = findByKey(key);
        if (sbn == null || !stillForwarded(key, sbn)) return false;
        String pkg = sbn.getPackageName();
        if (pkg == null || pkg.equals(getPackageName())) return false;
        if (!store.notifAppEnabled(pkg)) return false;
        Notification notif = sbn.getNotification();
        if (notif == null || notif.visibility == Notification.VISIBILITY_SECRET) {
            return false;
        }
        Notification.Action action = replyAction(notif);
        if (action == null || action.actionIntent == null) return false;
        try {
            RemoteInput[] inputs = action.getRemoteInputs();
            if (inputs == null || inputs.length == 0) return false;
            Intent intent = new Intent();
            Bundle results = new Bundle();
            for (RemoteInput input : inputs) {
                results.putCharSequence(input.getResultKey(), text);
            }
            RemoteInput.addResultsToIntent(inputs, intent, results);
            action.actionIntent.send(this, 0, intent);
            return true;
        } catch (PendingIntent.CanceledException e) {
            return false;
        } catch (Exception e) {
            return false;
        }
    }

    /** PC dismissed its copy: dismiss the phone original too — but
     *  only a notification we actually forwarded (same bypass as
     *  reply: an arbitrary key must not dismiss unseen notifications). */
    boolean dismiss(String key) {
        if (key == null || key.isEmpty() || key.length() > 512) return false;
        synchronized (forwarded) { if (!forwarded.containsKey(key)) return false; }
 // Same gates as reply(): dismiss previously ignored the master
 // and per-app toggles, so the PC could keep dismissing phone
 // notifications after the user turned mirroring off.
        if (store == null || !store.notifMirrorEnabled()) return false;
        StatusBarNotification sbn = findByKey(key);
        if (sbn == null || !stillForwarded(key, sbn)) return false;
        String pkg = sbn.getPackageName();
        if (pkg == null || pkg.equals(getPackageName())) return false;
        if (!store.notifAppEnabled(pkg)) return false;
        if (sbn.getNotification() != null
                && sbn.getNotification().visibility
                        == Notification.VISIBILITY_SECRET) return false;
        try {
            cancelNotification(key);
            synchronized (forwarded) { forwarded.remove(key); }
            return true;
        } catch (Exception e) {
            return false;
        }
    }

    @Override public void onNotificationRankingUpdate(RankingMap rankingMap) {
 // Not needed; present so OEM builds that call it never crash us.
    }
}
