package com.ziad.djnlink;

import org.json.JSONObject;

import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.net.Socket;
import java.net.URI;
import java.nio.charset.StandardCharsets;

/** Wire framing per PROTOCOL.md: 4-byte BE length + payload, max 1 MiB.
 *  Handshake frames are plaintext JSON (max 64 KiB); everything after is
 *  AES-256-GCM with plaintext kind byte 'J' (JSON) or 'C' (file chunk). */
final class Protocol {
    static final int UDP_PORT = 47231;
    static final int TCP_PORT = 47232;
    static final int MAX_FRAME = 1024 * 1024;
    static final int MAX_HELLO = 64 * 1024;
    static final int CHUNK = 256 * 1024;

    private Protocol() {}

    /**
     * Pairing completes when the user confirmed the SAS on THIS phone
     * and the peer confirmed on theirs — in either order. The peer's
     * confirmation reaches us as pair_confirm{sas} (peer initiated the
     * connection) or as pair_result{accepted:true} (we initiated: the
     * laptop approves silently, then finalizes and sends only the
     * result once our pair_confirm arrives). Either one counts as the
     * peer's confirmation; neither counts without the local SAS
     * confirmation, so a peer can never pair itself unilaterally.
     */
    static boolean pairingComplete(boolean localConfirmed,
                                   boolean peerConfirmed,
                                   boolean peerResultAccepted) {
        return localConfirmed && (peerConfirmed || peerResultAccepted);
    }

    /** A now-playing entry is worth publishing when any human-readable
     *  field exists. Title alone was too strict: several players fill
     *  only display-title/artist, so the PC media tab stayed blank while
     *  music was clearly playing. */
    static boolean mediaAvailable(String title, String artist, String app) {
        return (title != null && !title.trim().isEmpty())
                || (artist != null && !artist.trim().isEmpty())
                || (app != null && !app.trim().isEmpty());
    }

    static final int MAX_LINK_CHARS = 8_192;

    /** Direct-open is a trusted-device power, never a legacy/unpaired
     *  one. Established alone is not enough: trust, key proof and the
     *  hardened (non-legacy) session are all required, plus the user's
     *  own toggle. */
    static boolean linkOpenAllowed(boolean trusted, boolean established,
                                   boolean proofReceived, boolean hardened,
                                   boolean legacyPeer, boolean guest,
                                   boolean peerGuest, boolean toggleOn) {
        return linkOpenRefusal(trusted, established, proofReceived,
                hardened, legacyPeer, guest, peerGuest, toggleOn) == null;
    }

    /** Why direct-open was refused, in words the user can act on —
     *  null when allowed. A generic refusal hid the real cause when
     *  link_open "did nothing" on the owner's phone. */
    static String linkOpenRefusal(boolean trusted, boolean established,
                                  boolean proofReceived, boolean hardened,
                                  boolean legacyPeer, boolean guest,
                                  boolean peerGuest, boolean toggleOn) {
        if (!toggleOn) return "الفتح المباشر مقفول من مركز الأمان";
        if (guest || peerGuest) return "جلسة ضيف";
        if (!trusted) return "الجهاز مش موثوق/مقترن";
        if (!established) return "الإقران لسه ما اكتملش";
        if (!proofReceived) return "الجهاز لسه ما أثبتش هويته";
        if (legacyPeer || !hardened) {
            return "جلسة قديمة (legacy) — حدّث نسخة الكمبيوتر واقترن من جديد";
        }
        return null;
    }

    /** http/https only, real ASCII host, no userinfo, no whitespace or
     *  control characters, hard length cap. Punycode hosts pass; raw
     *  IDN/homoglyph hosts do not. Pure Java so it is unit-testable. */
    static boolean isSafeHttpUrl(String url) {
        if (url == null || url.isEmpty() || url.length() > MAX_LINK_CHARS) {
            return false;
        }
        for (int i = 0; i < url.length(); i++) {
            char c = url.charAt(i);
            if (c <= 0x20 || c == 0x7f) return false;
        }
        try {
            URI uri = new URI(url);
            String scheme = uri.getScheme();
            if (!"http".equalsIgnoreCase(scheme)
                    && !"https".equalsIgnoreCase(scheme)) return false;
            if (uri.getUserInfo() != null) return false;
            String host = uri.getHost();
            if (host == null || host.isEmpty()) return false;
            for (int i = 0; i < host.length(); i++) {
                if (host.charAt(i) > 0x7e) return false;
            }
            int port = uri.getPort();
            return port == -1 || (port >= 1 && port <= 65535);
        } catch (Exception e) {
            return false;
        }
    }

    static String mediaSignature(boolean available, String title,
                                 String artist, String app, boolean playing,
                                 long durationMs) {
        return available + "|" + title + "|" + artist + "|" + app + "|"
                + playing + "|" + durationMs;
    }

    /** Duplicate-hash offer decision: 0 = proceed, 1 = supersede the
     *  stale pending offer (same peer retrying the same file — rejecting
     *  it made every retry auto-reject until expiry), 2 = reject (an
     *  accepted transfer of this hash is really in flight, or another
     *  peer owns the partial). */
    static int duplicateOfferAction(boolean sameSha, boolean samePeer,
                                    boolean accepted) {
        if (!sameSha) return 0;
        if (samePeer && !accepted) return 1;
        return 2;
    }

    /** Disk guard for an incoming offer: the file itself plus modest
     *  headroom. The old 2x-size + 128 MiB reserve auto-rejected small
     *  files on a nearly-full phone even when they plainly fit (publish
     *  is a same-filesystem rename, not a second full copy). */
    static boolean offerDiskOk(long usableBytes, long reservedBytes,
                               long sizeBytes) {
        if (sizeBytes < 0) return false;
        if (usableBytes <= 0) return true; // unknown: don't invent a refusal
        long headroom = 32L * 1024 * 1024;
        long need = sizeBytes > Long.MAX_VALUE - headroom
                ? Long.MAX_VALUE : sizeBytes + headroom;
        long free = usableBytes - Math.max(0, reservedBytes);
        return need <= free;
    }

    static void writeFrame(DataOutputStream out, byte[] payload) throws IOException {
 // Never emit a frame the peer must reject as oversize (that would
 // desync/kill an otherwise healthy session).
        if (payload == null || payload.length == 0 || payload.length > MAX_FRAME) {
            throw new IOException("refusing to write oversize frame");
        }
        out.writeInt(payload.length);
        out.write(payload);
        out.flush();
    }

    static byte[] readFrame(DataInputStream in, int max) throws IOException {
        int len = in.readInt();
        if (len <= 0 || len > max) throw new IOException("bad frame length " + len);
        byte[] buf = new byte[len];
        in.readFully(buf);
        return buf;
    }

    /**
     * Frame read with a TOTAL deadline. A plain SoTimeout is per-read():
     * a slow-loris peer dripping one byte just inside each timeout could
     * hold a handshake thread forever. Here the socket timeout is shrunk
     * to the remaining budget before every read, so the whole frame must
     * arrive by the deadline. Length is validated before allocation.
     */
    /** deadlineNanos is a System.nanoTime() deadline (monotonic: a wall
     *  clock change must not extend a slow-loris handshake). */
    static byte[] readFrameDeadline(Socket sock, DataInputStream in, int max,
                                    long deadlineNanos) throws IOException {
        byte[] header = new byte[4];
        readFullyDeadline(sock, in, header, 0, 4, deadlineNanos);
        int len = ((header[0] & 0xff) << 24) | ((header[1] & 0xff) << 16)
                | ((header[2] & 0xff) << 8) | (header[3] & 0xff);
        if (len <= 0 || len > max) throw new IOException("bad frame length " + len);
        byte[] buf = new byte[len];
        readFullyDeadline(sock, in, buf, 0, len, deadlineNanos);
        return buf;
    }

    private static void readFullyDeadline(Socket sock, DataInputStream in,
                                          byte[] buf, int off, int len,
                                          long deadlineNanos) throws IOException {
        int done = 0;
        while (done < len) {
            long remaining = (deadlineNanos - System.nanoTime()) / 1_000_000L;
            if (remaining <= 0) throw new IOException("handshake timeout");
            sock.setSoTimeout((int) Math.max(1, Math.min(remaining, 15000)));
            int n = in.read(buf, off + done, len - done);
            if (n < 0) throw new IOException("peer closed during handshake");
            done += n;
        }
    }

    /**
     * Reject pathologically nested JSON before handing it to org.json,
     * whose recursive parser stack-overflows (an Error, not an Exception)
     * on inputs like [[[[...]]]] well inside the 1 MiB frame cap.
     * Brackets inside strings do not count.
     */
    static boolean jsonDepthOk(byte[] utf8, int off, int len) {
        int depth = 0;
        boolean inString = false, escaped = false;
        for (int i = off; i < off + len; i++) {
            byte b = utf8[i];
            if (inString) {
                if (escaped) escaped = false;
                else if (b == '\\') escaped = true;
                else if (b == '"') inString = false;
                continue;
            }
            if (b == '"') inString = true;
            else if (b == '{' || b == '[') {
                if (++depth > 64) return false;
            } else if (b == '}' || b == ']') {
                if (depth > 0) depth--;
            }
        }
        return true;
    }

    static void writeJsonPlain(DataOutputStream out, JSONObject msg) throws IOException {
        byte[] bytes = msg.toString().getBytes(StandardCharsets.UTF_8);
        if (bytes.length > MAX_HELLO) throw new IOException("hello too large");
        writeFrame(out, bytes);
    }

    static JSONObject readJsonPlain(Socket sock, DataInputStream in,
                                    long deadlineNanos) throws Exception {
        byte[] frame = readFrameDeadline(sock, in, MAX_HELLO, deadlineNanos);
        if (!jsonDepthOk(frame, 0, frame.length)) {
            throw new IOException("hello JSON too deeply nested");
        }
        return new JSONObject(new String(frame, StandardCharsets.UTF_8));
    }

    /** Plaintext builders so LinkService's writer queue can encrypt and
     *  write every frame kind from one dedicated thread, in order. */
    static byte[] jsonPlain(JSONObject msg) {
        byte[] json = msg.toString().getBytes(StandardCharsets.UTF_8);
        byte[] plain = new byte[1 + json.length];
        plain[0] = 'J';
        System.arraycopy(json, 0, plain, 1, json.length);
        return plain;
    }

    static byte[] chunkPlain(String transferId, long offset,
                             byte[] data, int len) throws Exception {
        if (transferId == null || offset < 0 || data == null
                || len < 0 || len > CHUNK || len > data.length) {
            throw new IllegalArgumentException("bad chunk");
        }
        byte[] header = new JSONObject()
                .put("transferId", transferId).put("offset", offset)
                .toString().getBytes(StandardCharsets.UTF_8);
        byte[] plain = new byte[1 + 2 + header.length + len];
        plain[0] = 'C';
        plain[1] = (byte) ((header.length >> 8) & 0xff);
        plain[2] = (byte) (header.length & 0xff);
        System.arraycopy(header, 0, plain, 3, header.length);
        System.arraycopy(data, 0, plain, 3 + header.length, len);
        return plain;
    }

    static byte[] rawPlain(byte kind, byte[] data) {
 // Compare before adding: data.length + 1 overflows for a
 // near-2GiB array and would slip past the cap.
        if (data == null || data.length > MAX_FRAME - 29) {
            throw new IllegalArgumentException("raw frame too large");
        }
        byte[] plain = new byte[1 + data.length];
        plain[0] = kind;
        System.arraycopy(data, 0, plain, 1, data.length);
        return plain;
    }
 // NOTE: no direct-to-socket encrypted writers here on purpose. Every
 // outbound frame must go through LinkService's writer queue, which
 // picks the direction key + seq for hardened sessions; a helper that
 // encrypts with a bare key would silently bypass frame hardening.

    static String sanitizeFileName(String name) {
        if (name == null) return "file";
        String base = name.replace('\\', '/');
        int slash = base.lastIndexOf('/');
        if (slash >= 0) base = base.substring(slash + 1);
 // Control chars, Windows-illegal chars, and bidi/zero-width
 // spoofing chars (U+202E can make "photo.jpg" render reversed).
        base = base.replaceAll(
                "[\\u0000-\\u001f\\u007f<>:\"\\|?*\\u200b-\\u200f\\u202a-\\u202e\\u2060\\ufeff]",
                "_").trim();
 // Trailing dots/spaces are stripped by Windows filesystems; a name
 // like "evil.txt. " or "..." must not change meaning across devices.
        while (base.endsWith(".") || base.endsWith(" ")) {
            base = base.substring(0, base.length() - 1);
        }
        if (base.isEmpty() || base.equals(".") || base.equals("..")) return "file";
 // Windows reserved device names: a synced "CON.txt" must not
 // become a device path on the PC side.
        String stem = base;
        int stemDot = stem.indexOf('.');
        if (stemDot > 0) stem = stem.substring(0, stemDot);
        if (stem.matches("(?i)CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9]")) {
            base = "_" + base;
        }
        if (base.length() > 180) {
            int dot = base.lastIndexOf('.');
            if (dot > 0 && base.length() - dot <= 10) {
                base = base.substring(0, 180 - (base.length() - dot)) + base.substring(dot);
            } else {
                base = base.substring(0, 180);
            }
        }
 // Filesystem limits are in BYTES (255): 180 Arabic chars is
 // ~360 UTF-8 bytes and publish would fail. Cap at 200 bytes,
 // dropping whole code points, keeping a short extension.
        while (base.getBytes(StandardCharsets.UTF_8).length > 200
                && base.length() > 1) {
            int dot = base.lastIndexOf('.');
            if (dot > 1 && base.length() - dot <= 10) {
                base = base.substring(0, dot - 1) + base.substring(dot);
            } else {
                base = base.substring(0, base.length() - 1);
            }
        }
        return base.isEmpty() ? "file" : base;
    }

    static String humanBytes(long n) {
        if (n < 0) n = 0;
        if (n < 1024) return n + " B";
        String[] units = {"KB", "MB", "GB", "TB"};
        double v = n;
        int i = -1;
        while (v >= 1024 && i < units.length - 1) { v /= 1024; i++; }
        return String.format(java.util.Locale.US, "%.1f %s", v, units[i]);
    }
}
