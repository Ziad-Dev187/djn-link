package com.ziad.djnlink;

import android.content.Context;
import android.content.UriPermission;
import android.database.Cursor;
import android.net.Uri;
import android.os.Environment;
import android.system.Os;
import android.system.OsConstants;
import android.provider.DocumentsContract;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.File;
import java.io.InputStream;
import java.security.MessageDigest;
import java.nio.file.DirectoryStream;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Photo backup / folder sync sender .
 *
 * Builds a sync_manifest for the chosen source (preset shared folder or a
 * SAF-picked tree), sends it to the paired PC, and answers sync_want by
 * sending only the wanted files as file_offer kind=sync (with a relative
 * "path" field so the receiver can rebuild subfolders; older receivers
 * ignore the extra field and just use the basename).
 *
 * Honest limits: manifest capped at 2000 entries AND a byte budget (one
 * encrypted frame must stay under 1 MiB) — truncation is reported, never
 * presented as a complete backup; SHA-256 computed for files up to
 * 20 MiB, larger files rely on size+modified for change detection.
 * Scoped storage may refuse some preset folders — that surfaces as an
 * Arabic error, never fake data.
 *
 * Confinement: preset source is whitelisted (never a raw path), symlinks
 * are never followed (no escaping the root, no directory loops), depth
 * and visited-directory caps stop pathological trees, SAF display names
 * are validated segment-by-segment so a provider cannot inject "../"
 * into the manifest, and only the first sync_want per manifest is
 * answered, with duplicate paths collapsed.
 */
final class SyncManager {
    interface Host {
        boolean sendManifest(JSONObject msg);
        void sendSyncEntry(Entry e);
        void onSyncStatus(String status);
        void log(String msg);
    }

    static final class Entry {
        String relPath;
        long size;
        long modified;
        String sha256; // may be null for large files
        File file;     // preset-folder source
        Uri uri;       // SAF source
        String rootCanon; // preset root, for want-time revalidation
    }

    private static final int MAX_ENTRIES = 2000;
    private static final int MAX_DEPTH = 32;
    private static final int MAX_REL_PATH = 512;
    private static final int MAX_MANIFEST_BYTES = 800 * 1024;
    private static final long SHA_MAX_BYTES = 20L * 1024 * 1024;
    static final String[] PRESETS = {"DCIM", "Pictures", "Download", "Documents"};

    private final Context ctx;
    private final Store store;
    private final Host host;
    private final Map<String, Entry> byPath = new HashMap<>();
    private String activeFolderId = "";
    private int wantedTotal = 0;
    private int wantedDone = 0;
    private int wantedFailed = 0;
    private boolean wantAnswered = false;
    private boolean truncated = false;
    // Wanted entries queue and are offered as slots free: offering
    // all >16 at once self-rejected against MAX_OUTGOING.
    private final java.util.ArrayDeque<Entry> wantedQueue =
            new java.util.ArrayDeque<>();
    private int syncInFlight = 0;
    private int scanBudget = 0;
    // Hash cache keyed by path/uri+size+mtime: re-hashing every file
    // every run was up to 40 GiB of reads for a 2000-file folder.
    private static final java.util.concurrent.ConcurrentHashMap<String, String>
            HASH_CACHE = new java.util.concurrent.ConcurrentHashMap<>();
 // State transitions (start/cancel/want/settle) happen on different
 // threads; generation invalidates a want loop from a cancelled or
 // superseded batch so it cannot send into the next batch.
    private final Object stateLock = new Object();
    private volatile int generation = 0;
    private final AtomicBoolean active = new AtomicBoolean(false);
    volatile boolean running = false;
    volatile String status = "";
    /** Set by cancelBatch(); checked while collecting/hashing and before
     *  answering sync_want, so a batch stops mid-flight, not at the end. */
    private volatile boolean cancelRequested = false;

    SyncManager(Context ctx, Store store, Host host) {
        this.ctx = ctx.getApplicationContext();
        this.store = store;
        this.host = host;
    }

    String folderIdForSource() {
        String src = store.syncSource();
        if ("SAF".equals(src)) {
            String label = store.syncSafLabel();
            String id = "saf-" + (label == null || label.isEmpty() ? "folder"
                    : label.replaceAll("[^A-Za-z0-9._-]", "_"));
            return id.length() <= 128 ? id : id.substring(0, 128);
        }
        return src;
    }

    String sourceLabel() {
        String src = store.syncSource();
        if ("SAF".equals(src)) {
            String label = store.syncSafLabel();
            return label == null || label.isEmpty() ? "مجلد مختار" : label;
        }
        switch (src) {
            case "DCIM": return "DCIM (صور الكاميرا)";
            case "Pictures": return "Pictures (الصور)";
            case "Download": return "Download (التنزيلات)";
            case "Documents": return "Documents (المستندات)";
            default: return src;
        }
    }

    /**
     * Cancel the whole batch now: stop collecting/hashing, refuse a late
     * sync_want, and report an honest cancelled state. Files already
     * offered are cancelled by LinkService (transfer_cancel per file).
     */
    void cancelBatch() {
        cancelRequested = true;
        generation++;
        if (active.getAndSet(false)) {
            running = false;
            wantedTotal = 0;
            wantedDone = 0;
            wantedFailed = 0;
            synchronized (stateLock) {
                wantedQueue.clear();
                syncInFlight = 0;
            }
            synchronized (byPath) { byPath.clear(); }
            activeFolderId = "";
            setStatus("اتلغى النسخ الاحتياطي — وقفنا الإرسال");
            host.log("اتلغى النسخ الاحتياطي بطلبك");
        }
    }

    private void endBatch() {
        synchronized (stateLock) {
            running = false;
            active.set(false);
            wantedQueue.clear();
            syncInFlight = 0;
        }
    }

    /** Build + send the manifest. Runs on a background thread (caller). */
    void startBackup() {
        if (!active.compareAndSet(false, true)) {
            host.log("النسخ الاحتياطي شغال بالفعل — استنى يخلص");
            return;
        }
        running = true;
        generation++;
        cancelRequested = false;
        wantedTotal = 0;
        wantedDone = 0;
        wantedFailed = 0;
        wantAnswered = false;
        truncated = false;
        scanBudget = 0;
        synchronized (stateLock) {
            wantedQueue.clear();
            syncInFlight = 0;
        }
        try {
            setStatus("بنجهز قائمة ملفات " + sourceLabel() + "…");
            List<Entry> entries = collect();
            if (cancelRequested) { endBatch(); return; }
            if (entries == null) { endBatch(); return; } // error already logged
            if (entries.isEmpty()) {
                setStatus("المجلد فاضي — مفيش حاجة تتنسخ");
                host.log("النسخ الاحتياطي: " + sourceLabel() + " فاضي");
                endBatch();
                return;
            }
            JSONArray arr = new JSONArray();
            long totalBytes = 0;
            int manifestBytes = 0;
            int sent = 0;
            synchronized (byPath) {
                byPath.clear();
                for (Entry e : entries) {
 // Duplicate relPaths (SAF provider aliases) send once:
 // the manifest must not claim two files for one path.
                    if (byPath.containsKey(e.relPath)) {
                        truncated = true; // dropped duplicate: say so
                        continue;
                    }
 // Byte budget: 2000 long paths would overflow the
 // 1 MiB frame even under the entry cap.
                    int approx = e.relPath.getBytes(
                            java.nio.charset.StandardCharsets.UTF_8).length
                            * 2 + 192;
                    if (manifestBytes + approx > MAX_MANIFEST_BYTES) {
                        truncated = true;
                        break;
                    }
                    manifestBytes += approx;
                    byPath.put(e.relPath, e);
                    totalBytes = Math.min(Long.MAX_VALUE / 2,
                            totalBytes + Math.max(0, e.size));
                    JSONObject o = new JSONObject()
                            .put("path", e.relPath)
                            .put("size", Math.max(0, e.size))
                            .put("modified", e.modified);
                    if (e.sha256 != null) o.put("sha256", e.sha256);
                    arr.put(o);
                    sent++;
                }
            }
            activeFolderId = folderIdForSource();
            JSONObject msg = new JSONObject()
                    .put("type", "sync_manifest")
                    .put("folderId", activeFolderId)
                    .put("entries", arr);
            if (!host.sendManifest(msg)) {
                setStatus("ما قدرناش نبعت قائمة النسخ — تأكد من الاتصال بالكمبيوتر المقترن");
                endBatch();
                return;
            }
            String note = truncated
                    ? " — ملحوظة: المجلد أكبر من حد الدفعة الواحدة، بعتنا أول "
                            + sent + " ملف بس والباقي في دفعة تانية"
                    : "";
            setStatus("بعتنا قائمة " + sent + " ملف ("
                    + Protocol.humanBytes(totalBytes)
                    + ") — مستنيين الكمبيوتر يطلب الناقص" + note);
            host.log("نسخ احتياطي: بعتنا manifest فيه " + sent
                    + " ملف من " + sourceLabel() + note);
        } catch (Exception e) {
            setStatus("فشل تجهيز النسخ الاحتياطي — جرّب تاني");
            host.log("فشل النسخ الاحتياطي: " + e.getClass().getSimpleName());
            endBatch();
        }
    }

    /** PC replied with the paths it wants; send exactly those. */
    void onSyncWant(String folderId, JSONArray paths) {
        if (cancelRequested || !running) {
            host.log("تجاهلنا طلب ملفات النسخ — الدفعة ملغية أو خلصت");
            return;
        }
        if (folderId == null || !folderId.equals(activeFolderId)) {
            host.log("تجاهلنا sync_want لمجلد مش نشط");
            return;
        }
        if (wantAnswered) {
 // One manifest, one answer: a replayed sync_want must not
 // re-send the whole batch (or reset the counters mid-flight).
            host.log("تجاهلنا sync_want مكرر — الدفعة دي اترد عليها خلاص");
            return;
        }
        synchronized (stateLock) {
            if (wantAnswered || cancelRequested || !running) return;
            wantAnswered = true;
        }
        final int gen = generation;
        List<Entry> wanted = new ArrayList<>();
        Set<String> seen = new HashSet<>();
        if (paths != null) {
            int n = Math.min(paths.length(), MAX_ENTRIES);
            synchronized (byPath) {
                for (int i = 0; i < n; i++) {
                    String path = paths.optString(i);
                    if (path == null || path.length() > MAX_REL_PATH) continue;
                    if (!seen.add(path)) continue; // duplicates send once
                    Entry e = byPath.get(path);
                    if (e != null) wanted.add(e);
                }
            }
        }
        wantedTotal = wanted.size();
        wantedDone = 0;
        wantedFailed = 0;
        if (wanted.isEmpty()) {
            finish("الكمبيوتر عنده كل حاجة — مفيش ملفات ناقصة ✓");
            return;
        }
        setStatus("الكمبيوتر طلب " + wanted.size() + " ملف — بنبعتهم…");
        host.log("نسخ احتياطي: الكمبيوتر طلب " + wanted.size() + " ملف ناقص/متغير");
        synchronized (stateLock) {
            wantedQueue.clear();
            wantedQueue.addAll(wanted);
            syncInFlight = 0;
        }
        pumpSyncQueue(gen);
    }

    private void pumpSyncQueue(int gen) {
        while (true) {
            Entry next;
            synchronized (stateLock) {
                if (cancelRequested || gen != generation || !running
                        || syncInFlight >= 8 || wantedQueue.isEmpty()) {
                    return;
                }
                next = wantedQueue.pollFirst();
                syncInFlight++;
            }
            if (!stillValid(next)) {
                host.log("تخطينا ملف نسخ اتغير مكانه أو بقى رابط — "
                        + next.relPath);
                onSyncFileSettled(false);
                continue;
            }
            host.sendSyncEntry(next);
        }
    }

    /** Want-time revalidation of a collected entry. */
    private boolean stillValid(Entry e) {
        try {
            if (e.uri != null) {
                if (!"content".equals(e.uri.getScheme())) return false;
                // Content swapped under the same document id between
                // manifest and want must not ride the old path.
                String[] cols = {
                        DocumentsContract.Document.COLUMN_DISPLAY_NAME,
                        DocumentsContract.Document.COLUMN_SIZE,
                        DocumentsContract.Document.COLUMN_LAST_MODIFIED};
                try (Cursor c = ctx.getContentResolver().query(
                        e.uri, cols, null, null, null)) {
                    if (c == null || !c.moveToFirst()) return false;
                    String name = c.getString(0);
                    String base = e.relPath.substring(
                            e.relPath.lastIndexOf('/') + 1);
                    if (name == null || !name.equals(base)) return false;
                    if (!c.isNull(1) && c.getLong(1) != e.size) return false;
                    if (e.modified > 0 && !c.isNull(2)
                            && c.getLong(2) != e.modified) return false;
                    return true;
                }
            }
            if (e.file == null || e.rootCanon == null) return false;
            if (Files.isSymbolicLink(e.file.toPath())) return false;
            String canon = e.file.getCanonicalPath();
            if (!canon.startsWith(e.rootCanon + File.separator)) {
                return false;
            }
 // Same size as manifested: a replaced file is not the file
 // the receiver asked for by path+hash.
            return e.file.isFile() && e.file.canRead()
                    && e.file.length() == e.size;
        } catch (Exception ex) {
            return false;
        }
    }

    /** Called by LinkService when a sync file is acked or rejected. */
    void onSyncFileSettled(boolean ok) {
        String doneMsg = null;
        int done, total;
        synchronized (stateLock) {
            if (!running || wantedTotal == 0) return;
            if (wantedDone >= wantedTotal) return; // double-settle guard
            if (syncInFlight > 0) syncInFlight--;
            wantedDone++;
            if (!ok) wantedFailed++;
            done = wantedDone;
            total = wantedTotal;
            if (wantedDone >= wantedTotal) {
                doneMsg = wantedFailed == 0
                        ? "اكتمل النسخ الاحتياطي: " + wantedTotal + " ملف ✓"
                                + (truncated
                                        ? " (دفعة جزئية — المجلد فيه ملفات أكتر)"
                                        : "")
                        : "النسخ الاحتياطي خلص بس " + wantedFailed + " من "
                                + wantedTotal + " ملف ما وصلش — جرّب تاني";
            }
        }
        if (doneMsg != null) {
            finish(doneMsg);
        } else {
            setStatus("نسخ احتياطي: " + done + " من " + total + " ملف");
            pumpSyncQueue(generation);
        }
    }

    private void finish(String msg) {
        endBatch();
        setStatus(msg);
        store.setLastBackup(System.currentTimeMillis(), msg);
        host.log(msg);
    }

    private void setStatus(String s) {
        status = s;
        host.onSyncStatus(s);
    }

 // ---- collecting entries --------------------------------------------------
    private List<Entry> collect() {
        String src = store.syncSource();
        if ("SAF".equals(src)) return collectSaf();
 // Preset whitelist only: syncSource must never become a raw path
 // ("../", absolute paths) even if prefs were tampered with.
        boolean preset = false;
        for (String p : PRESETS) if (p.equals(src)) preset = true;
        if (!preset) {
            setStatus("مصدر النسخ الاحتياطي غير معروف — اختار مجلد من الإعدادات");
            host.log("النسخ الاحتياطي: مصدر غير مسموح");
            return null;
        }
        File base = Environment.getExternalStorageDirectory();
        if (base == null) {
            setStatus("تخزين الموبايل مش متاح دلوقتي");
            return null;
        }
        File root = new File(base, src);
        if (!root.exists() || !root.isDirectory()
                || Files.isSymbolicLink(root.toPath())) {
            setStatus("المجلد " + src + " مش موجود على الموبايل");
            host.log("النسخ الاحتياطي: مجلد " + src + " مش موجود");
            return null;
        }
        String rootCanon;
        try {
            rootCanon = root.getCanonicalPath();
            String expected = base.getCanonicalPath() + File.separator + src;
            if (!rootCanon.equals(expected)) {
                setStatus("المجلد " + src + " مش متاح للنسخ الاحتياطي");
                host.log("النسخ الاحتياطي: مجلد " + src + " بره مكانه المتوقع");
                return null;
            }
        } catch (Exception e) {
            setStatus("مشكلة في قراءة مجلد " + src);
            return null;
        }
        List<Entry> out = new ArrayList<>();
        boolean[] rootUnreadable = {false};
        walk(root, root, rootCanon, "", 0, new HashSet<>(), out,
                rootUnreadable, new HashSet<>());
        if (out.isEmpty() && rootUnreadable[0]) {
            setStatus("أندرويد رفض قراءة مجلد " + src
                    + " (قيود التخزين) — اختار مجلد بنفسك من الزر اللي تحت أو جرّب DCIM");
            host.log("النسخ الاحتياطي: أندرويد رفض قراءة " + src);
            return null;
        }
        return out;
    }

    private void walk(File root, File dir, String rootCanon, String prefix,
                      int depth, Set<String> visitedDirs, List<Entry> out,
                      boolean[] rootUnreadable, Set<String> seenKeys) {
        if (cancelRequested) return;
        if (depth > MAX_DEPTH || visitedDirs.size() > 5000) {
            truncated = true;
            return;
        }
        if (out.size() >= MAX_ENTRIES) { truncated = true; return; }
        String dirCanon;
        try { dirCanon = dir.getCanonicalPath(); }
        catch (Exception e) { return; }
        if (!dirCanon.equals(rootCanon)
                && !dirCanon.startsWith(rootCanon + File.separator)) {
            return; // escaped the granted root (symlink/bind): never follow
        }
        if (!visitedDirs.add(dirCanon)) return; // loop / hardlink cycle
        try (DirectoryStream<java.nio.file.Path> stream =
                     Files.newDirectoryStream(dir.toPath())) {
            int scanned = 0;
            for (java.nio.file.Path childPath : stream) {
                if (cancelRequested) return;
 // Row budget: a directory of 100k hidden/invalid entries
 // must not keep the collector scanning forever.
                if (++scanned > 20000 || ++scanBudget > 50000) {
                    truncated = true;
                    return;
                }
                if (out.size() >= MAX_ENTRIES) { truncated = true; return; }
                File child = childPath.toFile();
                String name = child.getName();
                if (name.startsWith(".") || !validSegment(name)) continue;
 // Never follow symlinks: a linked folder could point at
 // the whole storage (or loop forever).
                if (Files.isSymbolicLink(childPath)) continue;
                String rel = prefix.isEmpty() ? name : prefix + "/" + name;
                if (rel.length() > MAX_REL_PATH) { truncated = true; continue; }
                if (child.isDirectory()) {
                    if (!seenKeys.add(relKey(rel))) {
                        truncated = true;
                        continue;
                    }
                    walk(root, child, rootCanon, rel, depth + 1,
                            visitedDirs, out, rootUnreadable, seenKeys);
                } else if (child.isFile() && child.canRead()) {
 // Case/NFC-insensitive duplicates would overwrite
 // each other on the (Windows) receiver.
                    if (!seenKeys.add(relKey(rel))) {
                        truncated = true;
                        continue;
                    }
                    Entry e = new Entry();
                    e.file = child;
                    e.rootCanon = rootCanon;
                    e.relPath = rel;
                    e.size = Math.max(0, child.length());
                    e.modified = child.lastModified();
                    if (e.size <= SHA_MAX_BYTES) {
                        String key = child.getAbsolutePath() + "|" + e.size
                                + "|" + e.modified;
                        e.sha256 = HASH_CACHE.get(key);
                        if (e.sha256 == null) {
                            e.sha256 = sha256(child, null);
                            if (e.sha256 != null) {
                                if (HASH_CACHE.size() > 4000) HASH_CACHE.clear();
                                HASH_CACHE.put(key, e.sha256);
                            }
                        }
                    }
                    if (cancelRequested) return;
                    out.add(e);
                }
            }
        } catch (Exception e) {
            if (depth == 0) rootUnreadable[0] = true;
            else truncated = true; // incomplete manifest must say so
        }
    }

    /** One path segment from disk or a SAF provider. Display names are
     *  attacker/provider-controlled text: separators, dot-segments and
     *  control characters would become traversal on the receiver. */
    private static boolean validSegment(String name) {
        if (name == null || name.isEmpty() || name.length() > 255) return false;
        if (name.equals(".") || name.equals("..")) return false;
 // Trailing dot/space and leading space are stripped by Windows,
 // changing the name's meaning on the receiver.
        if (name.startsWith(" ") || name.endsWith(" ")
                || name.endsWith(".")) return false;
 // 255 BYTES on ext4/NTFS-adjacent filesystems, not 255 chars:
 // a 255-char Arabic SAF name is ~510 UTF-8 bytes.
        if (name.getBytes(java.nio.charset.StandardCharsets.UTF_8).length
                > 255) return false;
        for (int i = 0; i < name.length(); i++) {
            char c = name.charAt(i);
 // Separators (incl. fullwidth look-alikes some stacks
 // normalize), ADS/reserved chars, controls, bidi/format.
            if (c == '/' || c == '\\' || c < 0x20 || c == 0x7f
                    || c == ':' || c == '*' || c == '?' || c == '"'
                    || c == '<' || c == '>' || c == '|'
                    || c == '\uff0f' || c == '\uff3c' || c == '\u29f5'
                    || (c >= 0x200b && c <= 0x200f)
                    || (c >= 0x2028 && c <= 0x202e)
                    || (c >= 0x2066 && c <= 0x2069)
                    || c == 0xfeff || c == 0x061c) {
                return false;
            }
        }
 // DOS device names, with or without extension ("CON.txt").
        String base = name;
        int dot = base.indexOf('.');
        if (dot > 0) base = base.substring(0, dot);
        String upper = base.toUpperCase(java.util.Locale.US);
        if (upper.equals("CON") || upper.equals("PRN") || upper.equals("AUX")
                || upper.equals("NUL")
                || upper.matches("COM[1-9]") || upper.matches("LPT[1-9]")) {
            return false;
        }
        return true;
    }

    /** Collision key for receiver filesystems: NFC + case-folded. */
    private static String relKey(String rel) {
        return java.text.Normalizer.normalize(rel,
                java.text.Normalizer.Form.NFC)
                .toLowerCase(java.util.Locale.US);
    }

    private List<Entry> collectSaf() {
        String uriStr = store.syncSafUri();
        if (uriStr == null || uriStr.isEmpty()) {
            setStatus("اختار مجلد الأول من زر «اختار مجلد»");
            return null;
        }
        Uri tree;
        try {
            tree = Uri.parse(uriStr);
        } catch (Exception e) {
            setStatus("إذن المجلد المختار اتسحب — اختاره تاني");
            return null;
        }
        if (!"content".equals(tree.getScheme())
                || !DocumentsContract.isTreeUri(tree)) {
            setStatus("إذن المجلد المختار اتسحب — اختاره تاني");
            host.log("النسخ الاحتياطي: رابط مجلد غير صالح");
            return null;
        }
 // The persisted grant is the user's consent; if it was revoked
 // (or never persisted) do not even try to walk the tree.
        boolean granted = false;
        try {
            for (UriPermission perm
                    : ctx.getContentResolver().getPersistedUriPermissions()) {
                if (perm.isReadPermission() && tree.equals(perm.getUri())) {
                    granted = true;
                    break;
                }
            }
        } catch (Exception ignored) {}
        if (!granted) {
            setStatus("إذن المجلد المختار اتسحب — اختاره تاني من زر «اختار مجلد»");
            host.log("النسخ الاحتياطي: إذن المجلد المختار مش موجود");
            return null;
        }
        List<Entry> out = new ArrayList<>();
        try {
            String rootId = DocumentsContract.getTreeDocumentId(tree);
            walkSaf(tree, rootId, "", 0, new HashSet<>(), out,
                    new HashSet<>());
        } catch (SecurityException e) {
            setStatus("إذن المجلد المختار اتسحب — اختاره تاني");
            host.log("النسخ الاحتياطي: إذن المجلد المختار مش موجود");
            return null;
        } catch (Exception e) {
            setStatus("مشكلة في قراءة المجلد المختار — اختاره تاني");
            return null;
        }
        return out;
    }

    private void walkSaf(Uri tree, String docId, String prefix, int depth,
                         Set<String> visitedDirs, List<Entry> out,
                         Set<String> seenKeys) {
        if (cancelRequested) return;
        if (depth > MAX_DEPTH || docId == null || docId.length() > 1024) {
            truncated = true;
            return;
        }
        if (out.size() >= MAX_ENTRIES) { truncated = true; return; }
        if (visitedDirs.size() > 5000) { truncated = true; return; }
        if (!visitedDirs.add(docId)) return; // provider cycle
        Uri childrenUri = DocumentsContract.buildChildDocumentsUriUsingTree(tree, docId);
        String[] cols = {
                DocumentsContract.Document.COLUMN_DOCUMENT_ID,
                DocumentsContract.Document.COLUMN_DISPLAY_NAME,
                DocumentsContract.Document.COLUMN_MIME_TYPE,
                DocumentsContract.Document.COLUMN_SIZE,
                DocumentsContract.Document.COLUMN_LAST_MODIFIED};
        try (Cursor c = ctx.getContentResolver().query(childrenUri, cols, null, null, null)) {
            if (c == null) { truncated = true; return; }
            int idCol = c.getColumnIndex(DocumentsContract.Document.COLUMN_DOCUMENT_ID);
            int nameCol = c.getColumnIndex(DocumentsContract.Document.COLUMN_DISPLAY_NAME);
            int mimeCol = c.getColumnIndex(DocumentsContract.Document.COLUMN_MIME_TYPE);
            int sizeCol = c.getColumnIndex(DocumentsContract.Document.COLUMN_SIZE);
            int modCol = c.getColumnIndex(DocumentsContract.Document.COLUMN_LAST_MODIFIED);
            if (idCol < 0 || nameCol < 0 || mimeCol < 0) {
                truncated = true;
                return;
            }
            int scanned = 0;
            while (!cancelRequested && c.moveToNext()) {
 // Row budget against a provider returning endless rows.
                if (++scanned > 20000 || ++scanBudget > 50000) {
                    truncated = true;
                    return;
                }
                if (out.size() >= MAX_ENTRIES) { truncated = true; return; }
                String id = c.getString(idCol);
                String name = c.getString(nameCol);
                String mime = c.getString(mimeCol);
                if (id == null || name == null || name.startsWith(".")
                        || !validSegment(name)) {
                    continue;
                }
                String rel = prefix.isEmpty() ? name : prefix + "/" + name;
                if (rel.length() > MAX_REL_PATH) { truncated = true; continue; }
                if (id.length() > 1024) continue;
                if (DocumentsContract.Document.MIME_TYPE_DIR.equals(mime)) {
                    if (!seenKeys.add(relKey(rel))) {
                        truncated = true;
                        continue;
                    }
                    walkSaf(tree, id, rel, depth + 1, visitedDirs, out,
                            seenKeys);
                } else {
                    if (!seenKeys.add(relKey(rel))) {
                        truncated = true;
                        continue;
                    }
                    Entry e = new Entry();
                    e.relPath = rel;
                    e.size = sizeCol < 0 || c.isNull(sizeCol)
                            ? 0 : Math.max(0, c.getLong(sizeCol));
                    e.modified = modCol < 0 || c.isNull(modCol)
                            ? 0 : c.getLong(modCol);
                    e.uri = DocumentsContract.buildDocumentUriUsingTree(tree, id);
                    if (e.size > 0 && e.size <= SHA_MAX_BYTES) {
                        String key = e.uri + "|" + e.size + "|" + e.modified;
                        e.sha256 = HASH_CACHE.get(key);
                        if (e.sha256 == null) {
                            e.sha256 = sha256(null, e.uri);
                            if (e.sha256 != null) {
                                if (HASH_CACHE.size() > 4000) HASH_CACHE.clear();
                                HASH_CACHE.put(key, e.sha256);
                            }
                        }
                    }
                    if (cancelRequested) return;
                    out.add(e);
                }
            }
        } catch (SecurityException e) {
            throw e;
        } catch (Exception ignored) {
            truncated = true; // provider error: manifest is partial
        }
    }

    private String sha256(File file, Uri uri) {
        try {
            MessageDigest md = Crypto.sha256Digest();
            long read = 0;
            byte[] buf = new byte[256 * 1024];
            if (file != null) {
 // O_NOFOLLOW + raw Os.read: never hash through a
 // swapped-in symlink, and fd ownership stays explicit.
                java.io.FileDescriptor fd = Os.open(file.getAbsolutePath(),
                        OsConstants.O_RDONLY | OsConstants.O_NOFOLLOW, 0);
                try {
                    if (!OsConstants.S_ISREG(Os.fstat(fd).st_mode)) {
                        return null;
                    }
                    int n;
                    while ((n = Os.read(fd, buf, 0, buf.length)) > 0) {
                        if (cancelRequested) return null;
                        read += n;
                        if (read > SHA_MAX_BYTES) return null;
                        md.update(buf, 0, n);
                    }
                } finally {
                    try { Os.close(fd); } catch (Exception ignored) {}
                }
            } else {
                InputStream in = ctx.getContentResolver()
                        .openInputStream(uri);
                if (in == null) return null;
                try (InputStream stream = in) {
                    int n;
                    while ((n = stream.read(buf)) > 0) {
                        if (cancelRequested) return null;
                        read += n;
 // Provider lied about size / file grew past the
 // hash budget: size+modified still detect change.
                        if (read > SHA_MAX_BYTES) return null;
                        md.update(buf, 0, n);
                    }
                }
            }
            return Crypto.hex(md.digest());
        } catch (Exception e) {
            return null; // size+modified still allow change detection
        }
    }
}
