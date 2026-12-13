package com.ziad.djnlink;

import android.content.Context;
import android.content.SharedPreferences;
import android.os.Build;

import org.json.JSONArray;
import org.json.JSONObject;

import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import java.util.regex.Pattern;

/** App-private persistence: identity ids, trusted devices, clipboard
 *  history and settings. Everything stays on the phone. */
final class Store {
    private final SharedPreferences p;

 // One lock for ALL Store instances in the process (MainActivity,
 // LinkService and NotificationMirrorService each build their own).
 // Per-instance `synchronized` let a removeTrusted on one instance
 // race an addTrusted/clipboard RMW on another and resurrect the
 // removed entry from a stale snapshot. Reentrant via synchronized.
    private static final Object LOCK = new Object();

 // Hard caps: a paired peer (or corrupted prefs) must never be able to
 // grow these lists/strings until prefs parsing OOMs or the app dies
 // on every start. Bodies are capped well above real clipboard/tray
 // use and well below the 1 MiB protocol frame.
    private static final int MAX_CLIP_BODY = 64 * 1024;
    private static final int MAX_TRUSTED = 50;
    private static final int MAX_READ_ENTRIES = 500;
    private static final int MAX_PREFS_JSON = 8 * 1024 * 1024;
 // Aggregate budget: per-item caps alone allowed >12MiB of prefs
 // JSON, past the parse cap, so the list silently wiped itself.
 // Total stored text (escaped bytes) is bounded well below that.
    private static final int MAX_CLIP_TOTAL = 1536 * 1024;

    Store(Context ctx) {
        p = ctx.getSharedPreferences("djnlink", Context.MODE_PRIVATE);
    }

 // A failed commit() (disk full) must never be silent: trust/privacy
 // writes that did not persist could resurrect after process death.
 // UI surfaces this flag; it clears on the next successful commit.
    private static volatile boolean commitFailed = false;
    boolean commitFailed() { return commitFailed; }
    private boolean commit(SharedPreferences.Editor e) {
        boolean ok = e.commit();
        commitFailed = !ok;
        return ok;
    }

 // Corrupted prefs (wrong value type after a bad restore/tamper) must
 // degrade to defaults, never crash-loop the app: getString & friends
 // throw ClassCastException on a type mismatch.
    private String gs(String key, String def) {
        try {
            String v = p.getString(key, def);
            return v == null ? def : v;
        } catch (ClassCastException e) { return def; }
    }
    private boolean gb(String key, boolean def) {
        try { return p.getBoolean(key, def); }
        catch (ClassCastException e) { return def; }
    }
    private long gl(String key, long def) {
        try { return p.getLong(key, def); }
        catch (ClassCastException e) { return def; }
    }
    private int gi(String key, int def) {
        try { return p.getInt(key, def); }
        catch (ClassCastException e) { return def; }
    }

    private static String cap(String v, int max) {
        if (v == null) return "";
        if (v.length() <= max) return v;
        int end = max;
 // Never split a surrogate pair (lone surrogates corrupt JSON/UI).
        if (end > 0 && Character.isHighSurrogate(v.charAt(end - 1))) end--;
        return v.substring(0, end);
    }

    /** Bidi/format controls: RLO extension spoofing, zero-width and
     *  line-separator injection in names/logs shown to the user. */
    private static boolean isFormatControl(char c) {
        return (c >= 0x200b && c <= 0x200f)
                || (c >= 0x2028 && c <= 0x202e)
                || (c >= 0x2060 && c <= 0x2064)
                || (c >= 0x2066 && c <= 0x2069)
                || c == 0xfeff || c == 0x061c || c == 0x00ad || c == 0x180e;
    }

    /** Cap + strip control characters (log/notification injection via a
     *  peer-supplied name, and discovery-broadcast sanity). */
    private static String clean(String v, int max) {
        if (v == null) return "";
        StringBuilder sb = new StringBuilder(Math.min(v.length(), max));
        for (int i = 0; i < v.length() && sb.length() < max; i++) {
            char c = v.charAt(i);
            sb.append(c < 0x20 || c == 0x7f || isFormatControl(c) ? ' ' : c);
        }
        return sb.toString().trim();
    }

    /** Parse a stored JSON array; one malformed value degrades to empty
     *  for that list only, and absurd sizes are refused outright. */
    private JSONArray parseArray(String key) {
        String raw = gs(key, "[]");
        if (raw.length() > MAX_PREFS_JSON) return new JSONArray();
        try {
 // org.json recurses: deeply nested prefs would stack-overflow
 // (an Error, escaping catch-Exception) on every read.
            byte[] bytes = raw.getBytes(java.nio.charset.StandardCharsets.UTF_8);
            if (!Protocol.jsonDepthOk(bytes, 0, bytes.length)) {
                return new JSONArray();
            }
            return new JSONArray(raw);
        } catch (Exception | StackOverflowError e) { return new JSONArray(); }
    }

    String deviceId() {
      synchronized (LOCK) {
        String id = gs("deviceId", null);
        boolean valid = false;
        if (id != null) {
            try { valid = UUID.fromString(id).toString().equals(id); }
            catch (Exception ignored) {}
        }
        if (!valid) {
 // Missing/corrupted id: mint a fresh one and commit it now,
 // so a process death cannot resurrect an empty identity.
            id = UUID.randomUUID().toString();
            p.edit().putString("deviceId", id).commit();
        }
        return id;
      }
    }

    String deviceName() {
        String n = gs("deviceName", null);
        if (n == null || n.trim().isEmpty()) {
            n = Build.MANUFACTURER + " " + Build.MODEL;
        }
        return clean(n, 64);
    }

    void setDeviceName(String n) {
        p.edit().putString("deviceName", clean(n, 64)).apply();
    }

    /** accept policy: "ask" | "never". Trusted-auto was removed in
     *  round 3; a stored legacy "trusted" reads as "ask". */
    String acceptPolicy() {
        return "never".equals(gs("acceptPolicy", "ask")) ? "never" : "ask";
    }
    void setAcceptPolicy(String v) {
        if (!"ask".equals(v) && !"never".equals(v)) return;
        commit(p.edit().putString("acceptPolicy", v));
    }

    /** Delete persisted state for round-3 removed features. */
    void cleanupRemovedFeatures() {
      synchronized (LOCK) {
        SharedPreferences.Editor e = p.edit();
        for (String k : new String[]{"tray", "rules", "automationLog",
                "sessionLog", "sensitive", "callBanner", "dndSync",
                "storageBrowse", "autoBackup", "updateVersion",
                "updateName", "updateUrl", "updateSize", "updateSha256",
                "updateNotes"}) {
            e.remove(k);
        }
        if ("trusted".equals(gs("acceptPolicy", "ask"))) {
            e.putString("acceptPolicy", "ask");
        }
        commit(e);
      }
    }

    long maxFileBytes() {
        long v = gl("maxFileBytes", 4L * 1024 * 1024 * 1024);
        return Math.max(1024L * 1024, Math.min(v, 64L * 1024 * 1024 * 1024));
    }
    boolean onboarded() { return gb("onboarded", false); }
    void setOnboarded() { p.edit().putBoolean("onboarded", true).apply(); }

 // ---- activation wizard + auto-reconnect --------------------------
    /** User opened the OEM autostart settings from the wizard. Android
     *  cannot read MIUI's autostart state, so this records "reviewed",
     *  never a claim that autostart is on. */
    boolean autostartReviewed() { return gb("autostartReviewed", false); }
    void setAutostartReviewed() { p.edit().putBoolean("autostartReviewed", true).apply(); }

    /** Last paired peer, so a dropped session can reconnect by itself
     *  (trust persists; no re-pairing). IP is refreshed by discovery. */
    String lastPeerId() { return cap(gs("lastPeerId", ""), 128); }
    String lastPeerName() { return clean(gs("lastPeerName", ""), 128); }
    String lastPeerIp() {
        String ip = cap(gs("lastPeerIp", ""), 64).trim();
 // IP literal only (v4/v6 chars): a tampered hostname/path must
 // not become the auto-reconnect target.
        for (int i = 0; i < ip.length(); i++) {
            char c = ip.charAt(i);
            boolean ok = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')
                    || (c >= 'A' && c <= 'F') || c == '.' || c == ':'
                    || c == '%' || c == '[' || c == ']';
            if (!ok) return "";
        }
        return ip;
    }
    void setLastPeer(String id, String name, String ip, int port) {
        if (id == null || id.isEmpty() || id.length() > 128) return;
        p.edit().putString("lastPeerId", id)
                .putString("lastPeerName", clean(name, 128))
                .putString("lastPeerIp", cap(ip, 64))
                .putInt("lastPeerPort",
                        port >= 1 && port <= 65535 ? port : Protocol.TCP_PORT)
                .apply();
    }
    void clearLastPeer() {
 // commit: unpair/panic must survive an immediate process death,
 // or auto-reconnect would resurrect the removed peer.
        commit(p.edit().remove("lastPeerId").remove("lastPeerName")
                .remove("lastPeerIp").remove("lastPeerPort"));
    }

    boolean hasTrustedDevices() {
        return !trustedList().isEmpty();
    }

 // ---- feature toggles (each feature has its own switch) ----------
 // Privacy toggles commit(), never apply(): an apply() lost to process
 // death would resurrect a feature the user just switched OFF.
    /** Master switch for mirroring phone notifications to the PC.
     *  Still needs the system notification-access grant to do anything. */
    boolean notifMirrorEnabled() { return gb("notifMirror", true); }
    void setNotifMirrorEnabled(boolean v) { commit(p.edit().putBoolean("notifMirror", v)); }

    boolean mediaSyncEnabled() { return gb("mediaSync", true); }

    /** Owner-requested: «افتح كرابط هناك» opens the link on the phone
     *  immediately. Default ON; still trusted-session-only in the
     *  service, and the user can switch it off in security settings. */
    boolean linkOpenEnabled() { return gb("linkOpen", true); }
    void setLinkOpenEnabled(boolean v) { commit(p.edit().putBoolean("linkOpen", v)); }
    void setMediaSyncEnabled(boolean v) { commit(p.edit().putBoolean("mediaSync", v)); }

    /** PC may start the phone camera only after explicit opt-in here;
     *  manual start from the phone UI is always allowed. Default OFF. */
    boolean pcStartPhoneCameraEnabled() { return gb("pcStartPhoneCamera", false); }
    void setPcStartPhoneCameraEnabled(boolean v) {
        commit(p.edit().putBoolean("pcStartPhoneCamera", v));
    }

 // ---- per-app notification forwarding ----------------------------------
    static final class NotifApp {
        String pkg, appName;
        long lastSeen;
        boolean enabled;
    }

    synchronized List<NotifApp> notifApps() {
      synchronized (LOCK) {
        List<NotifApp> out = new ArrayList<>();
        try {
            JSONArray a = parseArray("notifApps");
            for (int i = 0; i < Math.min(a.length(), MAX_READ_ENTRIES); i++) {
                JSONObject o = a.optJSONObject(i);
                if (o == null) continue;
                NotifApp n = new NotifApp();
                n.pkg = cap(o.optString("pkg"), 255);
                n.appName = clean(o.optString("appName", n.pkg), 128);
                n.lastSeen = o.optLong("lastSeen");
                n.enabled = o.optBoolean("enabled", true);
                boolean dup = false;
                for (NotifApp e : out) if (e.pkg.equals(n.pkg)) dup = true;
                if (!n.pkg.isEmpty() && !dup && out.size() < 60) out.add(n);
            }
        } catch (Exception ignored) {}
        return out;
    
      }
    }

    /** Remember an app that posted a notification (for the per-app toggles
     *  in settings). Returns whether forwarding is allowed for it. */
    synchronized boolean noteNotifApp(String pkg, String appName) {
      synchronized (LOCK) {
        if (pkg == null || pkg.isEmpty() || pkg.length() > 255) return false;
        for (int i = 0; i < pkg.length(); i++) {
            char c = pkg.charAt(i);
            if (c <= 0x20 || c == 0x7f || isFormatControl(c)) return false;
        }
        List<NotifApp> list = notifApps();
        NotifApp found = null;
        for (NotifApp n : list) if (n.pkg.equals(pkg)) found = n;
        String cleanName = appName == null || appName.isEmpty()
                ? pkg : clean(appName, 128);
        if (found != null && cleanName.equals(found.appName)) {
            // Hot path: a rapidly-updating notification must not
            // commit() (fsync + whole-prefs rewrite) per post.
            // lastSeen is display ordering only; keep it in memory.
            found.lastSeen = System.currentTimeMillis();
            return found.enabled;
        }
        if (found == null) {
            found = new NotifApp();
            found.pkg = pkg;
            found.enabled = true;
            list.add(found);
        }
        found.appName = cleanName;
        found.lastSeen = System.currentTimeMillis();
        list.sort((x, y) -> Long.compare(y.lastSeen, x.lastSeen));
        while (list.size() > 60) {
            int idx = -1;
            for (int i = list.size() - 1; i >= 0; i--) {
                if (list.get(i).enabled) { idx = i; break; }
            }
            list.remove(idx >= 0 ? idx : list.size() - 1);
        }
        saveNotifApps(list);
        return found.enabled;
      }
    }

    synchronized boolean notifAppEnabled(String pkg) {
      synchronized (LOCK) {
        for (NotifApp n : notifApps()) if (n.pkg.equals(pkg)) return n.enabled;
        return true; // unknown app: allowed until the user turns it off
    
      }
    }

    synchronized void setNotifAppEnabled(String pkg, boolean enabled) {
      synchronized (LOCK) {
        List<NotifApp> list = notifApps();
        for (NotifApp n : list) if (n.pkg.equals(pkg)) n.enabled = enabled;
        saveNotifApps(list);
    
      }
    }

    private void saveNotifApps(List<NotifApp> list) {
        JSONArray a = new JSONArray();
        for (NotifApp n : list) {
            try {
                a.put(new JSONObject().put("pkg", cap(n.pkg, 255))
                        .put("appName", clean(n.appName, 128))
                        .put("lastSeen", n.lastSeen).put("enabled", n.enabled));
            } catch (Exception ignored) {}
        }
 // commit: turning an app OFF must survive process death.
        p.edit().putString("notifApps", a.toString()).commit();
    }

 // ---- trusted devices -------------------------------------------------
    static final class Trusted {
        String deviceId, name, fingerprint, platform;
        long pairedAt;
    }

    synchronized List<Trusted> trustedList() {
      synchronized (LOCK) {
        List<Trusted> out = new ArrayList<>();
        try {
            JSONArray a = parseArray("trusted");
            for (int i = 0; i < Math.min(a.length(), MAX_READ_ENTRIES); i++) {
                JSONObject o = a.optJSONObject(i);
                if (o == null) continue;
                Trusted t = new Trusted();
                t.deviceId = o.optString("deviceId");
                t.name = clean(o.optString("name"), 128);
                t.fingerprint = o.optString("fingerprint");
                t.platform = clean(o.optString("platform"), 32);
                t.pairedAt = o.optLong("pairedAt");
 // Strict shape: oversized/truncated ids and non-hex
 // fingerprints can never be a legitimate pairing.
 // Dropping them also stops "" == "" trust accidents and
 // duplicate-id entries where an old fingerprint stays
 // trusted alongside the new one (keep newest pairing).
                if (t.deviceId.isEmpty() || t.deviceId.length() > 128
                        || !isFingerprint(t.fingerprint)) continue;
                boolean replaced = false;
                for (int j = 0; j < out.size(); j++) {
                    if (out.get(j).deviceId.equals(t.deviceId)) {
                        if (t.pairedAt >= out.get(j).pairedAt) out.set(j, t);
                        replaced = true;
                        break;
                    }
                }
                if (!replaced && out.size() < MAX_TRUSTED) out.add(t);
            }
        } catch (Exception ignored) {}
        return out;
    
      }
    }

    /** Fingerprints are hex SHA-256 (Crypto): exactly 64 lowercase hex. */
    private static boolean isFingerprint(String f) {
        if (f == null || f.length() != 64) return false;
        for (int i = 0; i < f.length(); i++) {
            char c = f.charAt(i);
            if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) {
                return false;
            }
        }
        return true;
    }

    /** Trusted only if deviceId AND key fingerprint both match (protocol). */
    boolean isTrusted(String deviceId, String fingerprint) {
        if (deviceId == null || deviceId.isEmpty() || deviceId.length() > 128
                || !isFingerprint(fingerprint)) return false;
        for (Trusted t : trustedList()) {
            if (t.deviceId.equals(deviceId) && t.fingerprint.equals(fingerprint)) return true;
        }
        return false;
    }

    synchronized void addTrusted(String deviceId, String name,
                                 String fingerprint, String platform) {
      synchronized (LOCK) {
 // Reject, never truncate: a truncated id/fingerprint could
 // collide with a different device sharing the prefix.
        if (deviceId == null || deviceId.isEmpty() || deviceId.length() > 128
                || !isFingerprint(fingerprint)) return;
        List<Trusted> list = trustedList();
        list.removeIf(t -> t.deviceId.equals(deviceId));
        Trusted t = new Trusted();
        t.deviceId = deviceId; t.name = clean(name, 128);
        t.fingerprint = fingerprint;
        t.platform = clean(platform, 32);
        t.pairedAt = System.currentTimeMillis();
        list.add(t);
        while (list.size() > MAX_TRUSTED) list.remove(0); // oldest pairing
        saveTrusted(list);
    
      }
    }

    synchronized void removeTrusted(String deviceId) {
      synchronized (LOCK) {
        List<Trusted> list = trustedList();
        list.removeIf(t -> t.deviceId.equals(deviceId));
        saveTrusted(list);
    
      }
    }

    private void saveTrusted(List<Trusted> list) {
        JSONArray a = new JSONArray();
        for (Trusted t : list) {
            try {
                a.put(new JSONObject()
                        .put("deviceId", t.deviceId)
                        .put("name", clean(t.name, 128))
                        .put("fingerprint", t.fingerprint)
                        .put("platform", clean(t.platform, 32))
                        .put("pairedAt", t.pairedAt));
            } catch (Exception ignored) {}
        }
 // commit: pairing/unpairing must not resurrect after process death.
        commit(p.edit().putString("trusted", a.toString()));
    }

 // ---- clipboard history ----------------------------------------------
    static final class ClipItem {
        String id, body, source;
        long createdAt, expiresAt; // expiresAt 0 = keep
    }

    private static final Pattern CODE_LIKE = Pattern.compile(
            "^([0-9]{4,8}|[A-Za-z][0-9]{4,8}|[A-Za-z0-9]{6,10})$");
    private static final Pattern LABELLED_CODE = Pattern.compile(
            "(?i)(\\b(?:code|otp|pin|verification)\\b|كود|رمز|التحقق|تأكيد)"
                    + "[^0-9]{0,64}([0-9]{4,8})(?![0-9])");

    /** One-time-code lookalikes, incl. the shapes real SMS/app codes use:
     *  Arabic-Indic digits, grouped digits ("123 456", "123-456"),
     *  letter-prefixed ("G-123456") and short labelled messages
     *  ("Your code is 123456" / «كود التحقق 123456»). */
    /** Map the digit blocks real codes arrive in to ASCII, drop
     *  zero-width/format chars and Arabic diacritics/tatweel that would
     *  otherwise split a code or hide its label («كُود», "12\u200b3456"). */
    private static String normalizeDigits(String t) {
        StringBuilder norm = new StringBuilder(t.length());
        for (int i = 0; i < t.length(); i++) {
            char c = t.charAt(i);
            if (c >= '\u0660' && c <= '\u0669') norm.append((char) ('0' + c - '\u0660'));
            else if (c >= '\u06f0' && c <= '\u06f9') norm.append((char) ('0' + c - '\u06f0'));
            else if (c >= '\uff10' && c <= '\uff19') norm.append((char) ('0' + c - '\uff10'));
            else if (c >= '\u0966' && c <= '\u096f') norm.append((char) ('0' + c - '\u0966'));
            else if (isFormatControl(c) || c == '\u0640'
                    || (c >= '\u064b' && c <= '\u0652')) {
 // dropped: invisible separators inside a code/label
            } else norm.append(c);
        }
        return norm.toString();
    }

    static boolean looksLikeCode(String body) {
        if (body == null) return false;
        String t = body.trim();
        if (t.isEmpty() || t.length() > 2000) return false;
        String n = normalizeDigits(t);
        if (t.length() <= 200) {
 // Strip wrapper punctuation: "(123456)", "123456.", "[123456]"
            String core = n.replaceAll("^[\\s\\(\\[\\{<\"']+|[\\s\\)\\]\\}>\"'.,:;!]+$", "");
            String collapsed = core.replaceAll("[\\s\\-]", "");
            if (CODE_LIKE.matcher(collapsed).matches()) {
                return collapsed.matches(".*[0-9].*");
            }
        }
 // Labelled codes hide in long SMS footers too; the old 120/200
 // char caps let those persist forever.
        return LABELLED_CODE.matcher(n).find();
    }

    synchronized List<ClipItem> clipboardHistory() {
      synchronized (LOCK) {
        List<ClipItem> out = new ArrayList<>();
        long now = System.currentTimeMillis();
        boolean changed = false;
        try {
            JSONArray a = parseArray("clipHistory");
            for (int i = 0; i < Math.min(a.length(), MAX_READ_ENTRIES); i++) {
                JSONObject o = a.optJSONObject(i);
                if (o == null) continue;
                ClipItem c = new ClipItem();
                c.id = cap(o.optString("id"), 128); c.body = o.optString("body");
                c.source = clean(o.optString("source"), 128);
                c.createdAt = o.optLong("createdAt");
                c.expiresAt = o.optLong("expiresAt");
                if (c.body.length() > MAX_CLIP_BODY) {
                    c.body = c.body.substring(0, MAX_CLIP_BODY);
                    changed = true;
                }
                if (looksLikeCode(c.body)) {
 // Enforce the 60s rule on load too: a legacy/corrupted
 // entry with no (or a far-future) expiry must not keep
 // a code alive past its minute.
                    long deadline = c.createdAt > 0
                            ? c.createdAt + 60_000 : now;
                    if (c.expiresAt <= 0 || c.expiresAt > deadline) {
                        c.expiresAt = deadline;
                        changed = true;
                    }
                }
                if (c.expiresAt > 0 && c.expiresAt <= now) {
                    changed = true; continue; // auto-delete code-like items
                }
                boolean dup = false;
                for (ClipItem e : out) if (e.id.equals(c.id)) dup = true;
                if (!c.id.isEmpty() && !dup) out.add(c);
                else if (dup) changed = true;
            }
        } catch (Exception ignored) {}
        int before = out.size();
        evictClip(out);
        if (out.size() != before) changed = true;
        if (changed) saveClipboard(out);
        return out;
    
      }
    }

    synchronized ClipItem addClipboard(String body, String source) {
      synchronized (LOCK) {
        if (body == null || body.isEmpty()) return null;
 // Oversized clipboard text is not stored in history (the live
 // clipboard was already set by the caller); truncating silently
 // would corrupt whatever the user copies back out.
        if (body.length() > MAX_CLIP_BODY) return null;
        // Control-heavy bodies expand ~6x under JSON unicode escaping
        // and are never legitimate clipboard text.
        int controls = 0;
        for (int i = 0; i < body.length(); i++) {
            char c = body.charAt(i);
            if ((c < 0x20 && c != '\n' && c != '\r' && c != '\t')
                    || c == 0x7f) controls++;
        }
        if (controls > 16 && controls * 10 > body.length()) return null;
        List<ClipItem> list = clipboardHistory();
        list.removeIf(c -> c.body.equals(body));
        ClipItem c = new ClipItem();
        c.id = UUID.randomUUID().toString();
        c.body = body; c.source = clean(source, 128);
        c.createdAt = System.currentTimeMillis();
        c.expiresAt = looksLikeCode(body) ? c.createdAt + 60_000 : 0;
        list.add(0, c);
        evictClip(list);
        saveClipboard(list);
        return c;
    
      }
    }

    /** Cap at 100 and by ESCAPED byte budget (JSON escaping expands
     *  control chars ~6x; char counting let a peer blow past the
     *  prefs parse cap and wipe history). */
    private static void evictClip(List<ClipItem> list) {
        while ((list.size() > 100 || totalClipBytes(list) > MAX_CLIP_TOTAL)
                && list.size() > 1) {
            list.remove(list.size() - 1);
        }
    }

    static int escapedBytes(String body) {
        if (body == null) return 0;
        long total = 0;
        for (int i = 0; i < body.length(); i++) {
            char c = body.charAt(i);
            if (c < 0x20 || c == 0x7f) total += 6;
            else if (c == '"' || c == '\\') total += 2;
            else if (c < 0x80) total += 1;
            else if (c < 0x800) total += 2;
            else if (Character.isHighSurrogate(c)) total += 4;
            else if (Character.isLowSurrogate(c)) total += 0;
            else total += 3;
            if (total > Integer.MAX_VALUE) return Integer.MAX_VALUE;
        }
        return (int) total;
    }

    private static int totalClipBytes(List<ClipItem> list) {
        long total = 0;
        for (ClipItem c : list) total += escapedBytes(c.body);
        return (int) Math.min(total, Integer.MAX_VALUE);
    }

    synchronized void removeClipboard(String id) {
      synchronized (LOCK) {
        List<ClipItem> list = clipboardHistory();
        list.removeIf(c -> c.id.equals(id));
        saveClipboard(list);
    
      }
    }


    private void saveClipboard(List<ClipItem> list) {
        JSONArray a = new JSONArray();
        for (ClipItem c : list) {
            try {
                a.put(new JSONObject().put("id", cap(c.id, 128))
                        .put("body", cap(c.body, MAX_CLIP_BODY))
                        .put("source", clean(c.source, 128))
                        .put("createdAt", c.createdAt)
                        .put("expiresAt", c.expiresAt));
            } catch (Exception ignored) {}
        }
 // commit: a deleted/expired code must not resurrect after death.
        p.edit().putString("clipHistory", a.toString()).commit();
    }

 // ---- clipboard toggle + sync source --
    boolean clipboardSyncEnabled() { return gb("clipboardSync", true); }
    void setClipboardSyncEnabled(boolean v) { commit(p.edit().putBoolean("clipboardSync", v)); }

 // Sync / photo backup source: preset folder name or SAF tree uri.
 // Whitelisted both ways: this value becomes a folder path in
 // SyncManager, so a tampered "../" must never reach the filesystem.
    private static boolean validSyncSource(String v) {
        return "DCIM".equals(v) || "Pictures".equals(v) || "Download".equals(v)
                || "Documents".equals(v) || "SAF".equals(v);
    }
    String syncSource() {
        String v = gs("syncSource", "DCIM");
        return validSyncSource(v) ? v : "DCIM";
    }
    void setSyncSource(String v) {
        if (!validSyncSource(v)) return;
        p.edit().putString("syncSource", v).commit();
    }
    /** Only a SAF tree URI may be stored/returned as the sync source;
     *  anything else (other providers, file paths) reads as unset.
     *  SyncManager additionally requires the persisted grant. */
    private static boolean validSafTreeUri(String uri) {
        return uri != null && uri.length() <= 2048
                && uri.startsWith("content://") && uri.contains("/tree/")
                && uri.indexOf(' ') < 0;
    }
    String syncSafUri() {
        String uri = cap(gs("syncSafUri", ""), 2048);
        return validSafTreeUri(uri) ? uri : "";
    }
    String syncSafLabel() { return clean(gs("syncSafLabel", ""), 128); }
    void setSyncSaf(String uri, String label) {
        if (uri != null && !uri.isEmpty() && !validSafTreeUri(uri)) return;
        p.edit().putString("syncSafUri", uri == null ? "" : uri)
                .putString("syncSafLabel", clean(label, 128)).commit();
    }
 // ---- in-app update (GitHub Releases) ----------------------------------
    long lastUpdateCheckAt() {
        long at = gl("lastUpdateCheckAt", 0);
 // A future timestamp (clock change/tamper) would suppress the
 // daily check until then; treat it as "never checked".
        return at < 0 || at > System.currentTimeMillis() ? 0 : at;
    }
    void setLastUpdateCheckAt(long at) {
        p.edit().putLong("lastUpdateCheckAt", at).apply();
    }
    long lastBackupAt() { return gl("lastBackupAt", 0); }
    String lastBackupStatus() { return cap(gs("lastBackupStatus", ""), 512); }
    void setLastBackup(long at, String status) {
        p.edit().putLong("lastBackupAt", at)
                .putString("lastBackupStatus", cap(status, 512)).apply();
    }

}
