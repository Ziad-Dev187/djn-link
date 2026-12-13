package com.ziad.djnlink;

import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.content.pm.Signature;
import android.net.Uri;
import android.os.Build;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.File;
import java.io.FileInputStream;
import java.io.OutputStream;
import java.io.InputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.net.UnknownHostException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.HashSet;
import java.util.Set;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.regex.Pattern;

/**
 * In-app update (v0.5+): checks the public GitHub Releases API for
 * Ziad-Dev187/djn-link, and when a newer release exists downloads
 * djn-link.apk inside the app, then hands it to the system installer.
 * No silent install — the user always confirms in the Android
 * installer, and the install-unknown-apps grant is asked for with an
 * Arabic explanation first.
 *
 * Verification is layered and every layer is mandatory (no "when
 * available" fallbacks):
 *  1. the release must be a stable (non-draft, non-prerelease) tag with
 *     a plain numeric version strictly newer than the installed one —
 *     downgrades are refused here, not just hidden in the UI;
 *  2. the asset must be exactly "djn-link.apk" in THIS repo
 *     (https://github.com/Ziad-Dev187/djn-link/releases/download/...),
 *     with a sane size and a published SHA-256 digest — no digest, no
 *     download;
 *  3. redirects are followed manually, HTTPS-only, to an allowlist of
 *     GitHub hosts (api.github.com / github.com / GitHub's asset CDN),
 *     so a redirect can never downgrade to http or wander off-GitHub;
 *  4. the downloaded bytes must match size AND SHA-256 exactly, and the
 *     stream is cut off the moment it exceeds the published size;
 *  5. the APK itself must parse as this package, carry the release
 *     version, and be signed with the same certificate as the installed
 *     app — checked after download and again at install hand-off, so a
 *     swapped file in the cache cannot ride the earlier verification.
 *
 * Version comparison is numeric semver, never string compare, so the
 * official renumbering 0.5.0 -> 1.0.0 (and any 0.10 > 0.9) works.
 */
final class UpdateManager {
    static final String LATEST_API =
            "https://api.github.com/repos/Ziad-Dev187/djn-link/releases/latest";

    private static final String DOWNLOAD_PREFIX =
            "/Ziad-Dev187/djn-link/releases/download/";
    private static final String[] API_HOSTS = {"api.github.com"};
    private static final String[] DOWNLOAD_HOSTS = {
            "github.com",
            "objects.githubusercontent.com",
            "release-assets.githubusercontent.com"};
    private static final long MAX_APK_BYTES = 100L * 1024 * 1024;
    private static final int MAX_API_BYTES = 1024 * 1024;
    private static final Pattern TAG_PATTERN =
            Pattern.compile("v?[0-9]{1,5}(\\.[0-9]{1,5}){1,3}");
    private static final Pattern SHA256_PATTERN =
            Pattern.compile("[0-9a-f]{64}");
    private static final Pattern APK_NAME_PATTERN =
            Pattern.compile("djn-link-[0-9]+(\\.[0-9]+){1,3}\\.apk");

    static final class Release {
        String version;      // normalized, e.g. "1.0.0"
        String tag;          // raw tag, e.g. "v1.0.0"
        String name;
        String notes;
        String apkUrl;
        long apkSize;
        String sha256;       // required; download refuses without it
    }

    interface CheckCallback {
        void onResult(Release release, boolean newer, String errorArabic);
    }

    interface DownloadCallback {
        void onProgress(long done, long total);
        void onDone(File apk, String errorArabic);
    }

 // Static, not per-instance: two UpdateManager instances (activity
 // recreation, a second screen) must never download into the same
 // .part file concurrently or race the install hand-off.
    private static volatile boolean downloadCancelled = false;
    private static volatile HttpURLConnection activeConn = null;
    private static final AtomicBoolean checking = new AtomicBoolean(false);
    private static final AtomicBoolean downloading = new AtomicBoolean(false);

    /** Last file that passed full verification in this process. The
     *  install hand-off re-hashes and compares, closing the
     *  verify-to-install gap. Process death clears both this and the
     *  activity's downloaded-file reference, so nothing is lost. */
    private static volatile String lastVerifiedPath = null;
    private static volatile String lastVerifiedSha256 = null;
    private static volatile long installerLaunchedAt = 0;

    /** Numeric semver compare: "1.0.0" > "0.5.0", "0.10.0" > "0.9.9".
     *  Leading v and -suffix/+build are ignored; missing parts are 0. */
    static int compareVersions(String a, String b) {
        int[] pa = parseVersion(a);
        int[] pb = parseVersion(b);
        for (int i = 0; i < Math.max(pa.length, pb.length); i++) {
            int x = i < pa.length ? pa[i] : 0;
            int y = i < pb.length ? pb[i] : 0;
            if (x != y) return x < y ? -1 : 1;
        }
        return 0;
    }

    static int[] parseVersion(String v) {
        if (v == null) return new int[]{0};
        String s = v.trim();
        if (s.startsWith("v") || s.startsWith("V")) s = s.substring(1);
        int cut = s.length();
        int dash = s.indexOf('-');
        if (dash >= 0) cut = Math.min(cut, dash);
        int plus = s.indexOf('+');
        if (plus >= 0) cut = Math.min(cut, plus);
        s = s.substring(0, cut);
        String[] parts = s.split("\\.");
        int count = Math.min(Math.max(1, parts.length), 4);
        int[] out = new int[count];
        for (int i = 0; i < count; i++) {
 // Strict digits only: stripping non-digits turned "1a0"
 // into 10 and "1.0.0evil" parts into plausible versions.
            String part = parts[i];
            boolean digitsOnly = !part.isEmpty() && part.length() <= 6;
            for (int j = 0; digitsOnly && j < part.length(); j++) {
                char c = part.charAt(j);
                if (c < '0' || c > '9') digitsOnly = false;
            }
            try {
                out[i] = digitsOnly ? Integer.parseInt(part) : 0;
            } catch (NumberFormatException e) {
                out[i] = 0;
            }
        }
        return out;
    }

    static String normalizeVersion(String tag) {
        int[] p = parseVersion(tag);
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < Math.max(3, p.length); i++) {
            if (i > 0) sb.append('.');
            sb.append(i < p.length ? p[i] : 0);
        }
        return sb.toString();
    }

    static String currentVersion(Context ctx) {
        try {
            String v = ctx.getPackageManager()
                    .getPackageInfo(ctx.getPackageName(), 0).versionName;
            return v == null ? "0.0.0" : v;
        } catch (Exception e) {
            return "0.0.0";
        }
    }

    /** Background check; callback fires on the calling thread's worker —
     *  callers hop to UI themselves. */
    void check(Context ctx, CheckCallback cb) {
        if (!checking.compareAndSet(false, true)) {
            cb.onResult(null, false, "التحقق من التحديثات شغال بالفعل — استنى لحظة.");
            return;
        }
        new Thread(() -> {
            try {
                Release r = fetchLatest();
                boolean newer = compareVersions(r.version,
                        currentVersion(ctx)) > 0;
                cb.onResult(r, newer, null);
            } catch (UpdateException e) {
                cb.onResult(null, false, e.getMessage());
            } catch (Exception | StackOverflowError e) {
                cb.onResult(null, false,
                        "مش قادرين نتحقق من التحديثات دلوقتي: "
                                + friendly(e instanceof Exception
                                        ? (Exception) e
                                        : new Exception("bad response")));
            } finally {
                checking.set(false);
            }
        }, "djn-update-check").start();
    }

    private static final class UpdateException extends Exception {
        UpdateException(String arabic) { super(arabic); }
    }

    private Release fetchLatest() throws Exception {
        HttpURLConnection conn = openValidated(LATEST_API, API_HOSTS, false);
        try {
            int code = conn.getResponseCode();
            if (code == 404) {
                throw new UpdateException(
                        "لسه مفيش إصدار رسمي منشور على GitHub — انت على أحدث نسخة عندنا.");
            }
            if (code == 403 || code == 429) {
                throw new UpdateException(rateLimitMessage(conn));
            }
            if (code != 200) {
                throw new UpdateException(
                        "GitHub رد بخطأ (" + code + ") — جرّب تاني بعد شوية.");
            }
            String body = readBodyCapped(conn.getInputStream(), MAX_API_BYTES,
                    System.currentTimeMillis() + 60_000);
            byte[] bodyBytes = body.getBytes(StandardCharsets.UTF_8);
            if (!Protocol.jsonDepthOk(bodyBytes, 0, bodyBytes.length)) {
                throw new UpdateException(
                        "رد GitHub مش مفهوم — وقفنا التحقق للأمان.");
            }
            JSONObject json = new JSONObject(body);
 // Type-strict: a non-boolean draft/prerelease is a malformed
 // (or spoofed) response, never silently "false".
            Object draft = json.opt("draft");
            Object prerelease = json.opt("prerelease");
            if ((draft != null && !(draft instanceof Boolean))
                    || (prerelease != null && !(prerelease instanceof Boolean))
                    || Boolean.TRUE.equals(draft)
                    || Boolean.TRUE.equals(prerelease)) {
                throw new UpdateException(
                        "أحدث إصدار على GitHub لسه تجريبي — مش هنعرضه كتحديث رسمي.");
            }
            Release r = new Release();
            r.tag = json.optString("tag_name", "").trim();
            if (!TAG_PATTERN.matcher(r.tag).matches()) {
 // Suffix games ("1.0.1-beta" posing as 1.0.1) and junk
 // tags are refused outright.
                throw new UpdateException(
                        "رقم إصدار GitHub مش مفهوم (" + cap(r.tag, 32)
                                + ") — وقفنا التحديث للأمان.");
            }
            r.version = normalizeVersion(r.tag);
            r.name = cap(json.optString("name", "دجن لينك " + r.version), 200);
            r.notes = cap(json.optString("body", ""), 4000);
            JSONArray assets = json.optJSONArray("assets");
            JSONObject apk = null;
            int apkCount = 0;
            if (assets != null) {
                for (int i = 0; i < assets.length(); i++) {
                    JSONObject a = assets.optJSONObject(i);
                    if (a == null) continue;
 // Exact asset only: "some other .apk in the release"
 // is never an acceptable substitute. Duplicates are
 // refused too: "first one wins" is ambiguity an
 // attacker-controlled response could exploit.
                    if ("djn-link.apk".equals(a.optString("name", ""))) {
                        apk = a;
                        apkCount++;
                    }
                }
            }
            if (apkCount > 1) {
                throw new UpdateException(
                        "إصدار GitHub فيه أكتر من ملف بنفس الاسم — وقفنا التحديث للأمان.");
            }
            if (apk != null && apk.has("state")
                    && !"uploaded".equals(apk.optString("state", ""))) {
                throw new UpdateException(
                        "ملف التحديث على GitHub لسه مش مكتمل الرفع — جرّب تاني بعد شوية.");
            }
            if (apk == null) {
                throw new UpdateException("الإصدار " + r.version
                        + " موجود على GitHub بس من غير ملف أندرويد (APK) لسه.");
            }
            r.apkUrl = apk.optString("browser_download_url", "");
            r.apkSize = apk.optLong("size", 0);
            String digest = apk.optString("digest", "");
 // Exact shape only: no whitespace, no extra fields. The hex
 // itself is pattern-checked in validateRelease.
            if (digest.length() == 7 + 64 && digest.startsWith("sha256:")) {
                r.sha256 = digest.substring("sha256:".length())
                        .toLowerCase(java.util.Locale.US);
            }
            validateRelease(r);
            return r;
        } finally {
            if (activeConn == conn) activeConn = null;
            conn.disconnect();
        }
    }

    /** Every mandatory property of a downloadable release, checked both
     *  when fetched and again when a cached snapshot is downloaded. */
    private static void validateRelease(Release r) throws UpdateException {
        if (r == null || r.version == null
                || !TAG_PATTERN.matcher("v" + r.version).matches()) {
            throw new UpdateException("بيانات التحديث ناقصة — تحقق من التحديثات تاني.");
        }
        if (!isValidDownloadUrl(r.apkUrl, r.version, r.tag)) {
            throw new UpdateException(
                    "رابط تنزيل التحديث مش من مستودع دجن لينك على GitHub — وقفنا التحديث للأمان.");
        }
        if (r.apkSize <= 0 || r.apkSize > MAX_APK_BYTES) {
            throw new UpdateException(
                    "حجم ملف التحديث غير منطقي — وقفنا التحديث للأمان.");
        }
        if (r.sha256 == null || !SHA256_PATTERN.matcher(r.sha256).matches()) {
            throw new UpdateException(
                    "GitHub ما نشرش بصمة (SHA-256) لملف التحديث — مش هننزّل ملف من غير بصمة للأمان.");
        }
    }

    private static boolean isValidDownloadUrl(String url, String version,
                                              String tag) {
        if (url == null || url.length() > 2048) return false;
 // No percent-encoding, backslash, whitespace or controls anywhere:
 // "%2e%2e%2f" style segments must not let the server-side path
 // normalization wander to a different repo/tag than the prefix
 // suggests, and a query/fragment has no business on this URL.
        for (int i = 0; i < url.length(); i++) {
            char c = url.charAt(i);
            if (c <= 0x20 || c == 0x7f || c == '%' || c == '\\') return false;
        }
        try {
            URL u = new URL(url);
            if (!"https".equals(u.getProtocol())
                    || !"github.com".equals(u.getHost())
                    || u.getUserInfo() != null
                    || (u.getPort() != -1 && u.getPort() != 443)
                    || u.getQuery() != null || u.getRef() != null) {
                return false;
            }
 // Exact shape: .../releases/download/<this tag>/djn-link.apk
 // The tag segment must be THIS release's tag (cached snapshots
 // reconstruct it as v<version>, so accept that and the bare
 // version too) — never an arbitrary older/other tag whose
 // asset+digest pair was substituted into a cached snapshot.
            String path = u.getPath();
            if (path.equals(DOWNLOAD_PREFIX + tag + "/djn-link.apk")) {
                return true;
            }
 // Cached snapshots reconstruct the tag from the normalized
 // version, so accept v<version>/<version> and the same with
 // trailing zero components trimmed (tag v1.0, version 1.0.0).
            String v = version;
            while (true) {
                if (path.equals(DOWNLOAD_PREFIX + "v" + v + "/djn-link.apk")
                        || path.equals(DOWNLOAD_PREFIX + v
                                + "/djn-link.apk")) {
                    return true;
                }
                if (!v.endsWith(".0") || v.indexOf('.') == v.lastIndexOf('.')) {
                    return false;
                }
                v = v.substring(0, v.length() - 2);
            }
        } catch (Exception e) {
            return false;
        }
    }

    void cancelDownload() {
        downloadCancelled = true;
        HttpURLConnection conn = activeConn;
        if (conn != null) conn.disconnect(); // unblock a stalled read now
    }

    /** Download to cache/updates with progress; verify size, SHA-256 and
     *  APK identity/signer before the installer ever sees the file. */
    void download(Context ctx, Release r, DownloadCallback cb) {
        if (System.currentTimeMillis() - installerLaunchedAt < 10 * 60_000L) {
            cb.onDone(null, "المثبّت مفتوح دلوقتي — كمّل التثبيت أو اقفله وبعدين نزّل تاني.");
            return;
        }
        if (!downloading.compareAndSet(false, true)) {
            cb.onDone(null, "تنزيل التحديث شغال بالفعل — استنى يخلص أو الغيه.");
            return;
        }
        downloadCancelled = false;
 // A new download invalidates any earlier verified pointer: the
 // old file is about to be cleaned away.
        lastVerifiedPath = null;
        lastVerifiedSha256 = null;
        new Thread(() -> {
            File dir = new File(ctx.getCacheDir(), "updates");
            File part = null;
            File dest = null;
            File tmp = null;
            try {
                validateRelease(r);
                if (compareVersions(r.version, currentVersion(ctx)) <= 0) {
 // Downgrade/replay refusal at the point of download,
 // not just in the banner logic.
                    throw new UpdateException(
                            "الإصدار " + r.version + " مش أحدث من اللي عندك ("
                                    + currentVersion(ctx) + ") — مش هننزّله.");
                }
                if (!dir.exists()) dir.mkdirs();
 // The updates dir must BE cache/updates, not a symlink
 // planted to redirect cleaning/writing elsewhere.
                String expectedDir = new File(ctx.getCacheDir()
                        .getCanonicalPath(), "updates").getPath();
                if (!dir.isDirectory()
                        || java.nio.file.Files.isSymbolicLink(dir.toPath())
                        || !expectedDir.equals(dir.getCanonicalPath())) {
                    throw new UpdateException(
                            "مش قادرين نجهز مجلد التنزيل — تأكد إن فيه مساحة فاضية على الموبايل.");
                }
                cleanUpdatesDir(dir);
                if (dir.getUsableSpace() < r.apkSize + 1024 * 1024) {
 // Refuse up front instead of filling the cache (and
 // failing halfway) on a nearly-full phone.
                    throw new UpdateException(
                            "مفيش مساحة كفاية على الموبايل لتنزيل التحديث — فضّي مساحة وجرّب تاني.");
                }
                part = new File(dir, "djn-link-" + r.version + ".apk.part");
                dest = new File(dir, "djn-link-" + r.version + ".apk");
                tmp = new File(dir, "djn-link-" + r.version + ".apk.tmp");
 // Remove any planted link/file at our exact paths first;
 // the .part is then created with CREATE_NEW below so a
 // swapped-in symlink can never redirect the write.
                deleteLinkOrFile(part);
                deleteLinkOrFile(dest);
                deleteLinkOrFile(tmp);
                HttpURLConnection conn = openValidated(r.apkUrl, DOWNLOAD_HOSTS, true);
                activeConn = conn;
                try {
                    int code = conn.getResponseCode();
                    if (code == 403 || code == 429) {
                        throw new UpdateException(rateLimitMessage(conn));
                    }
                    if (code != 200) {
                        throw new UpdateException(
                                "تنزيل التحديث فشل (GitHub رد " + code + ").");
                    }
                    long done = 0;
 // Total deadline, not just per-read timeout: a
 // dribbling server must not hold the download (and
 // the downloading flag) forever.
                    long deadline = System.currentTimeMillis()
                            + 15L * 60 * 1000;
                    MessageDigest md = Crypto.sha256Digest();
                    try (InputStream in = conn.getInputStream();
                         java.nio.channels.FileChannel channel =
                                 java.nio.channels.FileChannel.open(
                                         part.toPath(),
                                         java.nio.file.StandardOpenOption
                                                 .CREATE_NEW,
                                         java.nio.file.StandardOpenOption
                                                 .WRITE);
                         OutputStream out = java.nio.channels.Channels
                                 .newOutputStream(channel)) {
                        byte[] buf = new byte[64 * 1024];
                        int n;
                        long lastReport = 0;
                        while ((n = in.read(buf)) > 0) {
                            if (downloadCancelled) {
                                throw new UpdateException("اتلغى تنزيل التحديث.");
                            }
                            if (System.currentTimeMillis() > deadline) {
                                throw new UpdateException(
                                        "تنزيل التحديث خد وقت طويل زيادة — اتمسح، جرّب تاني على شبكة أسرع.");
                            }
                            done += n;
                            if (done > r.apkSize) {
 // Stream bigger than the published asset:
 // cut it off instead of filling the cache.
                                throw new UpdateException(
                                        "ملف التحديث أكبر من الحجم المنشور — وقفنا التنزيل ومسحنا الملف للأمان.");
                            }
                            out.write(buf, 0, n);
                            md.update(buf, 0, n);
                            if (done - lastReport >= 64 * 1024
                                    || done == r.apkSize) {
                                lastReport = done;
                                cb.onProgress(done, r.apkSize);
                            }
                        }
                        out.flush();
                        try { channel.force(true); }
                        catch (Exception ignored) {}
                    }
                    if (downloadCancelled) {
                        throw new UpdateException("اتلغى تنزيل التحديث.");
                    }
                    if (done != r.apkSize) {
                        throw new UpdateException("الملف اللي نزل ناقص ("
                                + Protocol.humanBytes(done) + " من "
                                + Protocol.humanBytes(r.apkSize)
                                + ") — اتمسح، جرّب التنزيل تاني.");
                    }
                    if (!r.sha256.equals(Crypto.hex(md.digest()))) {
                        throw new UpdateException(
                                "بصمة ملف التحديث مش مطابقة للمنشورة على GitHub — اتمسح للأمان، جرّب تاني.");
                    }
                } finally {
                    activeConn = null;
                    conn.disconnect();
                }
 // Identity check on the verified bytes, before rename:
 // right package, right version, same signing certificate.
                if (downloadCancelled) {
                    throw new UpdateException("اتلغى تنزيل التحديث.");
                }
                verifyApkIdentity(ctx, part, r.version);
                if (downloadCancelled) {
                    throw new UpdateException("اتلغى تنزيل التحديث.");
                }
                deleteLinkOrFile(dest);
                if (!part.renameTo(dest)) {
 // Copy fallback goes to a .tmp name (never served by
 // the provider, never installable-shaped) and is
 // hash-verified BEFORE it takes the dest name, so a
 // partially-copied unverified file is never exposed
 // under the installable name.
                    deleteLinkOrFile(tmp);
                    try (InputStream in = openNoFollow(part);
                         java.nio.channels.FileChannel channel =
                                 java.nio.channels.FileChannel.open(
                                         tmp.toPath(),
                                         java.nio.file.StandardOpenOption
                                                 .CREATE_NEW,
                                         java.nio.file.StandardOpenOption
                                                 .WRITE);
                         OutputStream out = java.nio.channels.Channels
                                 .newOutputStream(channel)) {
                        byte[] buf = new byte[64 * 1024];
                        int n;
                        long copied = 0;
                        while ((n = in.read(buf)) > 0) {
                            if (downloadCancelled) {
                                throw new UpdateException("اتلغى تنزيل التحديث.");
                            }
                            copied += n;
                            if (copied > r.apkSize) {
                                throw new UpdateException(
                                        "ملف التحديث اتضرر أثناء الحفظ — اتمسح، جرّب التنزيل تاني.");
                            }
                            out.write(buf, 0, n);
                        }
                        out.flush();
                        try { channel.force(true); }
                        catch (Exception ignored) {}
                    }
                    part.delete();
                    if (!r.sha256.equals(sha256OfFile(tmp))) {
                        tmp.delete();
                        throw new UpdateException(
                                "ملف التحديث اتضرر أثناء الحفظ — اتمسح، جرّب التنزيل تاني.");
                    }
                    if (!tmp.renameTo(dest)) {
                        tmp.delete();
                        throw new UpdateException(
                                "مش قادرين نجهز ملف التحديث — جرّب تاني.");
                    }
                }
 // Final hash on the dest name itself, closing any swap
 // between identity verification and the rename.
                if (downloadCancelled) {
                    dest.delete();
                    throw new UpdateException("اتلغى تنزيل التحديث.");
                }
                if (!r.sha256.equals(sha256OfFile(dest))) {
                    dest.delete();
                    throw new UpdateException(
                            "ملف التحديث اتضرر أثناء الحفظ — اتمسح، جرّب التنزيل تاني.");
                }
                if (downloadCancelled) {
                    dest.delete();
                    throw new UpdateException("اتلغى تنزيل التحديث.");
                }
                lastVerifiedPath = dest.getAbsolutePath();
                lastVerifiedSha256 = r.sha256;
                cb.onDone(dest, null);
            } catch (UpdateException e) {
                if (part != null) part.delete();
                if (tmp != null) tmp.delete();
                if (dest != null) dest.delete();
                cb.onDone(null, e.getMessage());
            } catch (Exception | StackOverflowError e) {
                if (part != null) part.delete();
                if (tmp != null) tmp.delete();
                if (dest != null) dest.delete();
                cb.onDone(null, downloadCancelled
                        ? "اتلغى تنزيل التحديث."
                        : "تنزيل التحديث فشل: " + friendly(
                                e instanceof Exception ? (Exception) e
                                        : new Exception("bad download")));
            } finally {
                downloading.set(false);
            }
        }, "djn-update-download").start();
    }

    /** Remove stale partials/old versions so the cache cannot accumulate
     *  installable leftovers (incl. an older, downgrade-shaped APK). */
    private static void cleanUpdatesDir(File dir) {
        try {
            File[] files = dir.listFiles();
            if (files == null) return;
            for (File f : files) {
 // Only our own shapes: never delete arbitrary files that
 // somehow landed in the cache dir. Symlinks are unlinked
 // (delete() removes the link, not its target).
                String name = f.getName();
                if (APK_NAME_PATTERN.matcher(name).matches()
                        || name.matches(
                                "djn-link-[0-9]+(\\.[0-9]+){1,3}\\.apk\\.(part|tmp)")) {
                    f.delete();
                }
            }
        } catch (Exception ignored) {}
    }

    private static void deleteLinkOrFile(File f) {
        try {
            if (f != null && (f.exists()
                    || java.nio.file.Files.isSymbolicLink(f.toPath()))) {
                f.delete();
            }
        } catch (Exception ignored) {}
    }

    private static String sha256OfFile(File f) throws Exception {
        if (f == null || !f.isFile()
                || java.nio.file.Files.isSymbolicLink(f.toPath())
                || f.length() > MAX_APK_BYTES) {
            throw new UpdateException("ملف التحديث مش صالح — نزّله تاني.");
        }
        MessageDigest md = Crypto.sha256Digest();
        long read = 0;
        try (InputStream in = openNoFollow(f)) {
            byte[] buf = new byte[64 * 1024];
            int n;
            while ((n = in.read(buf)) > 0) {
                read += n;
                if (read > MAX_APK_BYTES) {
                    throw new UpdateException(
                            "ملف التحديث أكبر من المتوقع — نزّله تاني.");
                }
                md.update(buf, 0, n);
            }
        }
        return Crypto.hex(md.digest());
    }

    private static InputStream openNoFollow(File f) throws Exception {
        java.io.FileDescriptor fd = android.system.Os.open(
                f.getAbsolutePath(),
                android.system.OsConstants.O_RDONLY
                        | android.system.OsConstants.O_NOFOLLOW, 0);
        return new FileInputStream(fd);
    }

    /** The APK must be this app, newer than installed (and exactly the
     *  release version when known), signed with the installed app's
     *  certificate. Anything else never reaches the installer — where a
     *  foreign package could otherwise be installed as a "new app"
     *  under the user's update-confirmation tap. */
    private static void verifyApkIdentity(Context ctx, File apk,
                                          String expectedVersion)
            throws UpdateException {
        PackageManager pm = ctx.getPackageManager();
        int flags = Build.VERSION.SDK_INT >= 28
                ? PackageManager.GET_SIGNING_CERTIFICATES
                : PackageManager.GET_SIGNATURES;
        PackageInfo archive = pm.getPackageArchiveInfo(apk.getAbsolutePath(), flags);
        if (archive == null) {
            throw new UpdateException(
                    "ملف التحديث مش ملف أندرويد صالح — اتمسح للأمان.");
        }
        if (!ctx.getPackageName().equals(archive.packageName)) {
            throw new UpdateException(
                    "ملف التحديث مش بتاع دجن لينك أصلاً — اتمسح للأمان.");
        }
 // Plain numeric versionName only: "1.0.0-beta"/"1a.0.0" must not
 // normalize into equality with the release version.
        if (archive.versionName == null
                || !TAG_PATTERN.matcher(archive.versionName.trim()).matches()) {
            throw new UpdateException(
                    "إصدار ملف التحديث مش مفهوم — اتمسح للأمان.");
        }
        String archiveVersion = normalizeVersion(archive.versionName);
        if (expectedVersion != null
                && !archiveVersion.equals(normalizeVersion(expectedVersion))) {
            throw new UpdateException(
                    "إصدار ملف التحديث (" + cap(archiveVersion, 32)
                            + ") مش مطابق للإصدار المنشور (" + expectedVersion
                            + ") — اتمسح للأمان.");
        }
        if (compareVersions(archiveVersion, currentVersion(ctx)) <= 0) {
            throw new UpdateException(
                    "ملف التحديث مش أحدث من النسخة اللي عندك — مش هنثبّته.");
        }
        try {
            PackageInfo installed = pm.getPackageInfo(ctx.getPackageName(), flags);
 // Android's own downgrade gate is versionCode, not the
 // versionName checked above: a same/older versionCode with a
 // shinier name is a replay, refuse it here too. Unknown
 // installed version fails closed (currentVersion() returning
 // 0.0.0 on error must not wave everything through).
            if (installed.versionName == null
                    || !TAG_PATTERN.matcher(installed.versionName.trim())
                            .matches()) {
                throw new UpdateException(
                        "مش قادرين نحدد إصدار النسخة الحالية — وقفنا التثبيت للأمان.");
            }
            long archiveCode = Build.VERSION.SDK_INT >= 28
                    ? archive.getLongVersionCode() : archive.versionCode;
            long installedCode = Build.VERSION.SDK_INT >= 28
                    ? installed.getLongVersionCode() : installed.versionCode;
            if (archiveCode <= installedCode) {
                throw new UpdateException(
                        "ملف التحديث مش أحدث من النسخة اللي عندك — مش هنثبّته.");
            }
            Set<String> archiveSigners = signerDigests(archive);
            Set<String> installedSigners = signerDigests(installed);
            if (archiveSigners.isEmpty() || installedSigners.isEmpty()
                    || !archiveSigners.equals(installedSigners)) {
                throw new UpdateException(
                        "توقيع ملف التحديث مش نفس توقيع النسخة اللي عندك — اتمسح للأمان.");
            }
        } catch (UpdateException e) {
            throw e;
        } catch (Exception e) {
            throw new UpdateException(
                    "مش قادرين نتحقق من توقيع ملف التحديث — وقفنا التثبيت للأمان.");
        }
    }

    private static Set<String> signerDigests(PackageInfo info) throws Exception {
        Set<String> out = new HashSet<>();
        Signature[] sigs = null;
        if (Build.VERSION.SDK_INT >= 28 && info.signingInfo != null) {
            sigs = info.signingInfo.getApkContentsSigners();
        } else if (info.signatures != null) {
            sigs = info.signatures;
        }
        if (sigs != null) {
            for (Signature sig : sigs) {
                if (sig != null) {
                    out.add(Crypto.hex(
                            Crypto.sha256Digest().digest(sig.toByteArray())));
                }
            }
        }
        return out;
    }

    /** HTTPS-only, allowlisted-host connection with manual redirects.
     *  HttpURLConnection's automatic following would happily chase a
     *  redirect to any https host; here every hop is re-validated and
     *  an http (downgrade) hop is refused. */
    private static HttpURLConnection openValidated(String url,
                                                   String[] allowedHosts,
                                                   boolean trackCancel)
            throws Exception {
        String current = url;
        String pinnedPath = new URL(url).getPath();
        long deadline = System.currentTimeMillis() + 90_000;
        for (int hop = 0; hop <= 5; hop++) {
            if (System.currentTimeMillis() > deadline) {
                throw new UpdateException(
                        "الاتصال بـ GitHub خد وقت طويل — جرّب تاني بعد شوية.");
            }
            URL u = new URL(current);
            if (!"https".equals(u.getProtocol())
                    || u.getUserInfo() != null
                    || (u.getPort() != -1 && u.getPort() != 443)
                    || !hostAllowed(u.getHost(), allowedHosts)) {
                throw new UpdateException(
                        "رابط التحديث خرج بره GitHub أو بقى غير آمن — وقفنا للأمان.");
            }
 // On github.com/api.github.com the path is pinned to the
 // original request: a redirect may move us to GitHub's asset
 // CDN (signed path), but never to a different repo/release
 // API path on the same host.
            if (("github.com".equals(u.getHost())
                    || "api.github.com".equals(u.getHost()))
                    && !pinnedPath.equals(u.getPath())) {
                throw new UpdateException(
                        "رابط التحديث خرج بره مستودع دجن لينك — وقفنا للأمان.");
            }
            HttpURLConnection conn = (HttpURLConnection) u.openConnection();
            conn.setConnectTimeout(15_000);
            conn.setReadTimeout(30_000);
            conn.setUseCaches(false);
            conn.setAllowUserInteraction(false);
            conn.setRequestProperty("Accept", "application/vnd.github+json");
            conn.setRequestProperty("User-Agent", "DjnLink-Android");
            conn.setInstanceFollowRedirects(false);
 // Visible to cancelDownload() during the redirect phase too,
 // not only once the body starts streaming.
            // Only the download connection is cancellable; a
            // concurrent check must not steal cancelDownload's target.
            if (trackCancel) activeConn = conn;
            int code = conn.getResponseCode();
            if (code == 301 || code == 302 || code == 303
                    || code == 307 || code == 308) {
                String location = conn.getHeaderField("Location");
                if (activeConn == conn) activeConn = null;
                conn.disconnect();
                if (location == null || location.isEmpty()
                        || location.length() > 4096) {
                    throw new UpdateException(
                            "GitHub رد بتحويلة ناقصة — جرّب تاني بعد شوية.");
                }
                for (int i = 0; i < location.length(); i++) {
                    char c = location.charAt(i);
                    if (c <= 0x20 || c == 0x7f || c == '\\') {
                        throw new UpdateException(
                                "GitHub رد بتحويلة غير صالحة — وقفنا للأمان.");
                    }
                }
                current = new URL(u, location).toString();
                continue;
            }
            return conn;
        }
        throw new UpdateException("تحويلات GitHub كتير زيادة — جرّب تاني بعد شوية.");
    }

    private static boolean hostAllowed(String host, String[] allowed) {
        if (host == null) return false;
        for (String h : allowed) if (h.equalsIgnoreCase(host)) return true;
        return false;
    }

    private static String rateLimitMessage(HttpURLConnection conn) {
        long waitMinutes = -1;
        try {
            String retryAfter = conn.getHeaderField("Retry-After");
            if (retryAfter != null) {
                waitMinutes = Math.max(1,
                        (Long.parseLong(retryAfter.trim()) + 59) / 60);
            } else {
                String reset = conn.getHeaderField("X-RateLimit-Reset");
                if (reset != null) {
                    long resetMs = Long.parseLong(reset.trim()) * 1000L;
                    long diff = resetMs - System.currentTimeMillis();
                    if (diff > 0) waitMinutes = Math.max(1, (diff + 59_999) / 60_000);
                }
            }
        } catch (Exception ignored) {}
        return waitMinutes > 0
                ? "GitHub حدّد عدد الطلبات مؤقتاً — استنى حوالي "
                        + waitMinutes + " دقيقة وجرّب تاني."
                : "GitHub حدّد عدد الطلبات مؤقتاً — استنى شوية وجرّب تاني.";
    }

    private static String readBodyCapped(InputStream in, int maxBytes,
                                         long deadlineMs)
            throws Exception {
        try (InputStream stream = in) {
            java.io.ByteArrayOutputStream bos =
                    new java.io.ByteArrayOutputStream();
            byte[] buf = new byte[16 * 1024];
            int n;
            while ((n = stream.read(buf)) > 0) {
                if (System.currentTimeMillis() > deadlineMs) {
                    throw new UpdateException(
                            "رد GitHub خد وقت طويل — جرّب تاني بعد شوية.");
                }
                if (bos.size() + n > maxBytes) {
                    throw new UpdateException(
                            "رد GitHub أكبر من المتوقع — وقفنا التحقق للأمان.");
                }
                bos.write(buf, 0, n);
            }
            return new String(bos.toByteArray(), StandardCharsets.UTF_8);
        }
    }

    private static String cap(String v, int max) {
        if (v == null) return "";
        return v.length() <= max ? v : v.substring(0, max);
    }

    private static String friendly(Exception e) {
        if (e instanceof UnknownHostException) {
            return "مفيش إنترنت أو الشبكة مش واصلة لـ GitHub.";
        }
        String m = e.getMessage();
        if (m == null || m.isEmpty()) return e.getClass().getSimpleName();
        return cap(m.replaceAll("[\\u0000-\\u001f\\u007f]", " "), 200);
    }

 // ---- install hand-off ---------------------------------------------------

    static boolean canInstall(Context ctx) {
        return Build.VERSION.SDK_INT < 26
                || ctx.getPackageManager().canRequestPackageInstalls();
    }

    /** System page where the user allows Djn Link to install updates. */
    static Intent unknownSourcesIntent(Context ctx) {
        return new Intent(
                android.provider.Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES,
                Uri.parse("package:" + ctx.getPackageName()));
    }

    /** Launch the Android installer for a verified APK. Re-verifies the
     *  file at hand-off (hash + identity + signer) so the bytes the
     *  installer sees are the bytes that passed verification. The user
     *  still confirms there — nothing installs silently. */
    static void launchInstaller(Context ctx, File apk) {
        if (downloading.get()) {
            throw new IllegalStateException(
                    "تنزيل تحديث شغال دلوقتي — استنى يخلص وبعدين ثبّت.");
        }
        try {
            if (apk == null || !apk.isFile()
                    || !APK_NAME_PATTERN.matcher(apk.getName()).matches()) {
                throw new IllegalStateException(
                        "ملف التحديث مش موجود — نزّله تاني.");
            }
            File dir = new File(ctx.getCacheDir(), "updates");
            String expectedDir = new File(ctx.getCacheDir()
                    .getCanonicalPath(), "updates").getPath();
            File parent = apk.getCanonicalFile().getParentFile();
            if (parent == null
                    || !expectedDir.equals(dir.getCanonicalPath())
                    || java.nio.file.Files.isSymbolicLink(dir.toPath())
                    || !expectedDir.equals(parent.getPath())
                    || java.nio.file.Files.isSymbolicLink(apk.toPath())
                    || apk.length() <= 0 || apk.length() > MAX_APK_BYTES) {
                throw new IllegalStateException(
                        "ملف التحديث مش في مكانه المتوقع — نزّله تاني.");
            }
            String expectedSha = lastVerifiedSha256;
            if (expectedSha == null
                    || !apk.getAbsolutePath().equals(lastVerifiedPath)
                    || !expectedSha.equals(sha256OfFile(apk))) {
                throw new IllegalStateException(
                        "ملف التحديث اتغير بعد التحقق منه — نزّله تاني للأمان.");
            }
 // Filename version is part of the verified identity: the
 // archive must carry exactly the version its name claims.
            String fileVersion = apk.getName().substring(
                    "djn-link-".length(),
                    apk.getName().length() - ".apk".length());
            verifyApkIdentity(ctx, apk, fileVersion);
        } catch (IllegalStateException e) {
            throw e;
        } catch (UpdateException e) {
            throw new IllegalStateException(e.getMessage());
        } catch (Exception e) {
            throw new IllegalStateException(
                    "مش قادرين نتحقق من ملف التحديث — نزّله تاني.");
        }
        Uri uri = UpdateProvider.uriFor(apk.getName());
        Intent intent = new Intent(Intent.ACTION_VIEW)
                .setDataAndType(uri, "application/vnd.android.package-archive")
                .addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION
                        | Intent.FLAG_ACTIVITY_NEW_TASK);
        installerLaunchedAt = System.currentTimeMillis();
        ctx.startActivity(intent);
    }
}
