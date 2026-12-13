package com.ziad.djnlink;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.app.Service;
import android.content.BroadcastReceiver;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.ContentValues;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.content.pm.ServiceInfo;
import android.database.Cursor;
import android.graphics.Bitmap;
import android.graphics.BitmapFactory;
import android.media.AudioAttributes;
import android.media.Ringtone;
import android.media.RingtoneManager;
import android.net.Uri;
import android.net.wifi.WifiManager;
import android.os.BatteryManager;
import android.os.Build;
import android.os.Environment;
import android.os.Handler;
import android.os.IBinder;
import android.os.Looper;
import android.os.PowerManager;
import android.os.VibrationEffect;
import android.os.Vibrator;
import android.provider.MediaStore;
import android.provider.OpenableColumns;
import android.util.Base64;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.Inet4Address;
import java.net.InetAddress;
import java.net.InterfaceAddress;
import java.net.NetworkInterface;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.text.SimpleDateFormat;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Date;
import java.util.Deque;
import java.util.Enumeration;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;

/**
 * Foreground service owning discovery, the encrypted session, transfers,
 * battery status and ring. One active session at a time .
 * Protocol: see PROTOCOL.md — implemented exactly.
 */
public class LinkService extends Service {
    static final String ACTION_START = "com.ziad.djnlink.START";
    static final String ACTION_STOP = "com.ziad.djnlink.STOP";
    static final String ACTION_ACCEPT = "com.ziad.djnlink.ACCEPT";
    static final String ACTION_REJECT = "com.ziad.djnlink.REJECT";
    static final String ACTION_STOP_RING = "com.ziad.djnlink.STOP_RING";
    static final String ACTION_STOP_WEBCAM = "com.ziad.djnlink.STOP_WEBCAM";

    private static final int NOTIF_ID = 1001;
    private static final String CH_LINK = "link";
    private static final String CH_ALERT = "alerts";

    public static volatile LinkService instance;

    interface Listener { void onEvent(); }
    static volatile Listener listener;

 // ---- exposed state (read by MainActivity) ----------------------------
    static final class Device {
        String id, name, platform, ip;
        int port;
        long lastSeen;
    }
    final Map<String, Device> discovered = new ConcurrentHashMap<>();

    /** One queued outbound frame. Droppable frames (touchpad moves,
     *  webcam, pings) may be shed under load instead of killing the
     *  session; everything else is ordered and preserved. */
    private static final class OutFrame {
        final byte[] plain;
        final boolean droppable;
        OutFrame(byte[] plain, boolean droppable) {
            this.plain = plain;
            this.droppable = droppable;
        }
    }

    /** Sliding-window rate limiter (timestamps of admitted events). */
    static final class RateWindow {
        private final Deque<Long> hits = new ArrayDeque<>();
        synchronized boolean allow(int limit, long windowMs) {
            long now = System.currentTimeMillis();
            while (!hits.isEmpty() && now - hits.peekFirst() >= windowMs) {
                hits.pollFirst();
            }
            if (hits.size() >= limit) return false;
            hits.addLast(now);
            return true;
        }
    }

 // Inbound size caps (chars). Frames are already capped at 1 MiB, but a
 // 1 MiB clipboard/text/tray body would be persisted, notified and put
 // on the system clipboard; legitimate content is far below these.
    private static final int MAX_TEXT_CHARS = 100_000;
    private static final int MAX_CLIPBOARD_CHARS = 100_000;
    private static final int MAX_LINK_CHARS = 8_192;
    private static final int MAX_ID_CHARS = 128;
    private static final int MAX_PENDING_OFFERS = 8;
    private static final int MAX_INCOMING = 16;
    private static final int MAX_OUTGOING = 16;
    private static final int MAX_DISCOVERED = 64;

    static final class Session {
        Socket socket;
        DataInputStream in;
        DataOutputStream out;
        /** ALL outbound frames (JSON, file chunks, webcam) go through this
         *  one queue and one writer thread, in order. Callers — including
         *  the UI thread sending touchpad events — only enqueue, so they
         *  never block on the socket or fight over a write lock. */
        final BlockingQueue<OutFrame> outQueue = new ArrayBlockingQueue<>(96);
        volatile long lastInboundAt = System.currentTimeMillis();
        final long createdAt = System.currentTimeMillis();
        final long seq = SESSION_SEQ.incrementAndGet();
        byte[] key;
        /** v1 frame hardening: direction-separated keys + per-direction
         *  seq in AAD (PROTOCOL.md). hardened=false only for legacy
         *  trusted sessions (old single-key format + update warning). */
        boolean hardened;
        byte[] sendKey, recvKey;
        byte sendDir, recvDir;
        final java.util.concurrent.atomic.AtomicLong sendSeq =
                new java.util.concurrent.atomic.AtomicLong(0);
        volatile long highestRecvSeq = -1;
        volatile int replayStrikes = 0;
        String peerId, peerName, peerPlatform, peerFingerprint, sas, peerIp;
        int peerVersion = 1;
        boolean initiator, guest, peerGuest, trusted;
        /** Round-3 commitment handshake: both sides committed to their
         *  complete hello before either revealed it. Direct hellos are
         *  accepted only from an already-trusted peer (compatibility);
         *  new pairing without a commitment is refused, so a MITM
         *  cannot grind the 6-digit SAS offline. */
        boolean commitProtocol;
        /** Peer hello had no ephemeral key (pre-v1): legacy static-static
         *  session key. Only ever true for an already-trusted peer. */
        boolean legacyPeer;
        volatile boolean localConfirmed, peerConfirmed, established, closed;
        /** Peer sent pair_result{accepted:true}: its side approved.
         *  When the phone initiated the connection, the laptop's
         *  approval produces no pair_confirm — only this result,
         *  after our own confirm arrives. It must count as the
         *  peer confirmation or pairing deadlocks (laptop-first
         *  confirm never completed). Still never sufficient alone:
         *  local SAS confirmation is always required. */
        volatile boolean peerResultAccepted;
        /** Graceful close in progress (reject/unpair frame flushing):
         *  dispatch and sends are already shut, socket closes shortly. */
        volatile boolean closing;
        volatile boolean onEstablishedFired;
        /** Guards key zeroization vs writer encrypt / reader decrypt. */
        final Object keyLock = new Object();
        volatile long lastWriteAt = System.currentTimeMillis();
        /** Legacy (single-key) replay/reflection defense: truncated
         *  SHA-256 of ciphertext payloads we sent / already received.
         *  A legit sender uses a random 96-bit nonce per frame, so a
         *  byte-identical payload can only be a replay or a reflection
         *  of our own frame back at us (which previously counted as
         *  proof of key possession for a spoofed trusted hello). */
        final java.util.LinkedHashSet<Long> legacySentHashes =
                new java.util.LinkedHashSet<>();
        final java.util.LinkedHashSet<Long> legacyRecvHashes =
                new java.util.LinkedHashSet<>();
        /** True once a valid encrypted frame arrived from this peer, i.e.
         *  it proved possession of the private key matching the hello
         *  public key. A trusted hello alone proves nothing (deviceId is
         *  broadcast, the public key is public): establishment side
         *  effects (automation, notification resend, last-peer update)
         *  wait for proof. */
        volatile boolean proofReceived;
        volatile boolean teardownDone;
 // Per-session inbound rate limits (flood = drop, never crash).
        final RateWindow msgWindow = new RateWindow();
        final RateWindow pingWindow = new RateWindow();
        final RateWindow chunkWindow = new RateWindow();
        final RateWindow videoWindow = new RateWindow();
        final RateWindow offerWindow = new RateWindow();
        final RateWindow actionWindow = new RateWindow();
        final RateWindow contentWindow = new RateWindow();
        final RateWindow frameWindow = new RateWindow();
        // Byte token bucket checked on the frame-length header BEFORE
        // allocation/decrypt: 32 MiB burst, 16 MiB/s sustained. The
        // reader sleeps for the deficit (TCP backpressure) instead of
        // decrypting at line rate or killing a legitimate transfer.
        double frameByteTokens = 32.0 * 1024 * 1024;
        long frameByteTokenAt = System.nanoTime();
        final RateWindow webcamWindow = new RateWindow();
        final RateWindow linkOpenWindow = new RateWindow();
        /** Identity binding for transfers: deviceId + key fingerprint.
         *  Transfers survive a reconnect to the SAME device/key (resume)
         *  but can never be driven by a different peer. */
        String boundPeer() {
            return (peerId == null ? "" : peerId) + "|"
                    + (peerFingerprint == null ? "" : peerFingerprint);
        }
    }
    volatile Session session;
    private static final java.util.concurrent.atomic.AtomicLong SESSION_SEQ =
            new java.util.concurrent.atomic.AtomicLong();
    /** Visible pairing/connect feedback — never a silent dead button. */
    volatile String pairingStatus = "";
    volatile String connectStatus = "";
    /** Shown in UI while connected to a legacy (no-ephemeral) trusted
     *  peer: update warning per PROTOCOL.md «v1 session keys». */
    volatile String legacyWarning = "";
    volatile boolean connecting = false;

    static final class Offer {
        String transferId, name, kind, sha256, from;
        String boundPeer;     // deviceId|fingerprint of the offering peer
        String relPath;       // sync: relative path inside the sync folder
        long expiresSeconds;  // sensitive: delete after open/expiry
        long size;
        long createdAt = System.currentTimeMillis();
    }
    final Map<String, Offer> pendingOffers = new ConcurrentHashMap<>();

    volatile String transferStatus = "";
    volatile int transferProgress = -1; // 0-100 or -1
    volatile boolean ringing = false;

 // ---- exposed state -------------------------------------------------
    volatile String pcMediaTitle = "", pcMediaArtist = "", pcMediaApp = "";
    volatile boolean pcMediaPlaying = false, pcMediaKnown = false;
    volatile long pcMediaPositionMs = 0, pcMediaDurationMs = 0;
    MediaHub mediaHub;
 // ---- exposed state -------------------------------------------------
    SyncManager syncManager;
    WebcamStreamer webcam;
    volatile String syncStatus = "";
    volatile boolean webcamActive = false;
    volatile String webcamStatus = "الويب كام واقف";
 // Webcam transport counters (written = actually hit the socket).
    volatile long webcamWrittenFrames = 0, webcamWrittenBytes = 0;
    private volatile Boolean webcamAckSent = null;
 // ---- PC camera -> phone preview (reversed webcam) ----------------
    volatile boolean pcCamRequested = false;   // we asked the PC to stream
    volatile boolean pcCamActive = false;      // ack received / frames flowing
    volatile String pcCamStatus = "كاميرا اللاب واقفة — اضغط «شغّل كاميرا اللاب»";
    volatile Bitmap pcCamBitmap = null;        // latest decoded frame
    volatile byte[] pcCamJpeg = null;          // latest raw JPEG (snapshot)
    volatile long pcCamFramesReceived = 0, pcCamFramesDecoded = 0,
            pcCamFramesDropped = 0, pcCamDecodeFailed = 0, pcCamBytes = 0;
    volatile int pcCamWidth = 0, pcCamHeight = 0;
    volatile double pcCamFps = 0;
    volatile long pcCamLastFrameAt = 0;
    private volatile boolean pcCamDecoding = false;
    private volatile byte[] pcCamPendingJpeg = null;
    private volatile int pcCamGeneration = 0;
    private long pcCamFpsWindowStart = 0;
    private int pcCamFpsWindowCount = 0;
    private final Deque<Long> remoteWindow = new ArrayDeque<>();
 // Auto-reconnect to the paired PC after a drop (trust persists).
    volatile String reconnectStatus = "";
    private volatile boolean reconnectSuppressed = false;
    private volatile int reconnectAttempt = 0;
    private volatile int reconnectGeneration = 0;
    private volatile boolean reconnectScheduled = false;
 // Touchpad move/scroll coalescing (flushed ~60x/s, summed deltas).
    /** Serializes session replacement so two racing handshakes cannot
     *  both become "the" session (orphan session dispatching messages). */
    private final Object sessionLock = new Object();
    /** At most 4 concurrent incoming handshakes; excess sockets are
     *  closed immediately instead of exhausting the thread pool. */
    private final java.util.concurrent.Semaphore handshakeSlots =
            new java.util.concurrent.Semaphore(4);
    private final RateWindow connectWindow = new RateWindow();
    private final Map<String, RateWindow> connectByIp = new ConcurrentHashMap<>();
    private final RateWindow pairingNotifyWindow = new RateWindow();
    private final RateWindow discoveryLogWindow = new RateWindow();
    private final RateWindow guestRejectWindow = new RateWindow();
 // Global (not per-session) windows: reconnect churn must not reset
 // inbound content/action/offer budgets.
    private final RateWindow globalContentWindow = new RateWindow();
    private final RateWindow globalLinkOpenWindow = new RateWindow();
    private final RateWindow globalActionWindow = new RateWindow();
    private final RateWindow globalOfferWindow = new RateWindow();
    private final RateWindow discoveryWindow = new RateWindow();
    private final java.util.concurrent.atomic.AtomicBoolean connectInFlight =
            new java.util.concurrent.atomic.AtomicBoolean();
    private final java.util.concurrent.Semaphore hashSlots =
            new java.util.concurrent.Semaphore(2);
    private volatile long lastDiscoveryReconnectAt = 0;
    private volatile long reconnectFireAt = 0;
    private volatile long lastStatusLogAt = 0;
    private volatile long lastActionLogAt = 0;
    private volatile long lastPartsSweepAt = 0;
    private long lastUnknownLogAt = 0, lastFloodLogAt = 0, lastRingAt = 0;
    private long lastWebcamToggleAt = 0;
    private int pendingMoveDx = 0, pendingMoveDy = 0, pendingScroll = 0;
    private boolean moveFlushScheduled = false;
    private long lastQueueDropLogAt = 0;
    private boolean notifyPending = false;
    final List<String> logLines = new ArrayList<>();

    Store store;
    Crypto.Identity identity;
 // Bounded pool: 4 long-lived loops + reader/writer per session + tasks.
 // (Cached/unbounded let a burst of exec tasks spawn threads without limit.)
    private final ExecutorService exec = Executors.newFixedThreadPool(24);
    private final Handler main = new Handler(Looper.getMainLooper());
    private volatile boolean running = false;
    private ServerSocket serverSocket;
    private DatagramSocket udpSocket;
    private WifiManager.MulticastLock multicastLock;
    private PowerManager.WakeLock wakeLock;
    private Ringtone ringtone;
    private int batteryLevel = -1;
    private boolean charging = false;
    private boolean wasLow = false, wasFull = false;
    private long lastStatusSent = 0;

    private static final class Outgoing {
        String transferId, name, kind, sha256;
        String boundPeer;     // deviceId|fingerprint we offered it to
        String relPath;
        long expiresSeconds;
        Uri uri;
        File file; // storage-download sends read a real file instead
        long size;
        volatile boolean started;
        volatile boolean cancelled = false;
        volatile long sentBytes = 0;
        /** preparing (hashing) | waiting (offer sent) | sending */
        volatile String state = "preparing";
        long createdAt = System.currentTimeMillis();
        volatile long offerSentAt = 0;
    }
    private final Map<String, Outgoing> outgoing = new ConcurrentHashMap<>();

    /** UI snapshot of one active/queued send (for progress + cancel). */
    static final class TransferInfo {
        String transferId, name, kind, state;
        long size, sentBytes;
        int progress; // 0-100, -1 while preparing with unknown size
    }

    /** Every active/queued outgoing send, oldest first. */
    java.util.List<TransferInfo> outgoingTransfers() {
        java.util.List<Outgoing> list = new ArrayList<>(outgoing.values());
        list.sort((a, b) -> Long.compare(a.createdAt, b.createdAt));
        java.util.List<TransferInfo> out = new ArrayList<>();
        for (Outgoing o : list) {
            if (o.cancelled) continue;
            TransferInfo t = new TransferInfo();
            t.transferId = o.transferId;
            t.name = o.name == null ? "ملف" : o.name;
            t.kind = o.kind;
            t.state = o.state;
            t.size = o.size;
            t.sentBytes = o.sentBytes;
            t.progress = o.size > 0
                    ? (int) Math.min(100, o.sentBytes * 100 / o.size) : -1;
            out.add(t);
        }
        return out;
    }

    boolean syncRunning() {
        return syncManager != null && syncManager.running;
    }

    /**
     * Cancel one send NOW: stop hashing/streaming, drop its queued
     * frames, and tell the PC (transfer_cancel) to discard the partial.
     * Returns false if it already finished.
     */
    boolean cancelTransfer(String transferId) {
        if (transferId == null) return false;
        Outgoing o = outgoing.remove(transferId);
        if (o == null) return false;
        o.cancelled = true;
        Session s = session;
        if (s != null && !s.closed && s.boundPeer().equals(o.boundPeer)) {
            purgeQueuedTransferFrames(s, transferId);
            JSONObject cancel = msg("transfer_cancel");
            with(cancel, "transferId", transferId);
            with(cancel, "reason", "ألغى المرسل الإرسال");
            sendJson(s, cancel);
        }
        if ("sync".equals(o.kind) && syncManager != null) {
            syncManager.onSyncFileSettled(false);
        }
        transferStatus = "اتلغى إرسال " + o.name;
        transferProgress = -1;
        addLog(transferStatus);
        notifyListener();
        return true;
    }

    /** Cancel every active/queued send + any running sync/backup batch. */
    int cancelAllTransfers() {
        int n = 0;
        for (String id : new ArrayList<>(outgoing.keySet())) {
            if (cancelTransfer(id)) n++;
        }
        if (syncManager != null && syncManager.running) {
            syncManager.cancelBatch();
            n++;
        }
        if (n > 0) {
            transferStatus = "اتلغى الإرسال كله — وقفنا كل اللي كان بيتبعت";
            transferProgress = -1;
            addLog(transferStatus);
            notifyListener();
        }
        return n;
    }

    /** Cancel just the sync/backup batch (its files + late sync_want). */
    void cancelSyncBackup() {
        if (syncManager != null) syncManager.cancelBatch();
        for (Outgoing o : new ArrayList<>(outgoing.values())) {
            if ("sync".equals(o.kind)) cancelTransfer(o.transferId);
        }
        notifyListener();
    }

    /** Drop queued chunk/offer/done frames for one transfer so nothing
     *  more of it reaches the PC after the cancel. */
    private void purgeQueuedTransferFrames(Session s, String transferId) {
        s.outQueue.removeIf(f -> frameBelongsTo(f.plain, transferId));
    }

    private static boolean frameBelongsTo(byte[] plain, String transferId) {
        if (plain == null || plain.length < 2) return false;
        try {
            if (plain[0] == 'C' && plain.length > 3) {
                int headerLen = ((plain[1] & 0xff) << 8) | (plain[2] & 0xff);
                if (3 + headerLen > plain.length) return false;
                JSONObject h = new JSONObject(new String(
                        plain, 3, headerLen, StandardCharsets.UTF_8));
                return transferId.equals(h.optString("transferId"));
            }
            if (plain[0] == 'J') {
                JSONObject m = new JSONObject(new String(
                        plain, 1, plain.length - 1, StandardCharsets.UTF_8));
                String type = m.optString("type");
                return ("file_offer".equals(type) || "file_done".equals(type))
                        && transferId.equals(m.optString("transferId"));
            }
        } catch (Exception ignored) {}
        return false;
    }

    private static final class Incoming {
        Offer offer;
        File partFile, metaFile;
        java.nio.channels.FileChannel raf;
        long received;
        boolean accepted;
        boolean done;         // file_done seen: no more chunks accepted
        volatile boolean cancelled; // peer/user cancelled: never publish
        volatile long lastActivityAt = System.currentTimeMillis();
    }
    private final Map<String, Incoming> incoming = new ConcurrentHashMap<>();

 // ---- lifecycle ---------------------------------------------------------
    @Override public void onCreate() {
        super.onCreate();
        instance = this;
        store = new Store(this);
        try {
            identity = Crypto.loadOrCreateIdentity(this);
            if (identity.recovered) {
                addLog("تنبيه: هوية الجهاز القديمة كانت تالفة فعملنا هوية جديدة — "
                        + "هتحتاج تقترن بالكمبيوتر من الأول برمز تأكيد جديد");
            }
            if (!identity.keystoreWrapped) {
                addLog("تنبيه: مفتاح الهوية محفوظ في تخزين التطبيق الخاص (تعذر لفّه بمفتاح Keystore)");
            }
        } catch (Exception e) {
            addLog("فشل إنشاء هوية الجهاز: " + e.getMessage());
        }
        createChannels();
        registerBattery();
        new Thread(() -> {
            long cutoff = System.currentTimeMillis() - 24L * 60 * 60 * 1000;
            for (String sub : new String[]{"scans", "photos"}) {
                try {
                    java.io.File[] files =
                            new java.io.File(getCacheDir(), sub).listFiles();
                    if (files == null) continue;
                    for (java.io.File f : files) {
                        if (f.isFile() && f.lastModified() < cutoff) f.delete();
                    }
                } catch (Exception ignored) {}
            }
        }).start();
        mediaHub = new MediaHub(this, store, state -> {
            boolean sent = isPairedSession() && sendJsonSafe(state);
            notifyListener();
            return sent;
        });
        syncManager = new SyncManager(this, store, new SyncManager.Host() {
            @Override public boolean sendManifest(JSONObject msg) {
                if (!isPairedSession()) {
                    addLog("النسخ الاحتياطي محتاج كمبيوتر مقترن ومتصل");
                    return false;
                }
                return sendJsonSafe(msg);
            }
            @Override public void sendSyncEntry(SyncManager.Entry e) {
                sendSyncEntryInternal(e);
            }
            @Override public void onSyncStatus(String status) {
                syncStatus = status;
                notifyListener();
            }
            @Override public void log(String msg) { addLog(msg); }
        });
        webcam = new WebcamStreamer(this, new WebcamStreamer.Host() {
            @Override public int sendVideoFrame(byte[] jpeg) {
                return sendVideoFrameInternal(jpeg);
            }
            @Override public void onWebcamState(boolean active, String status,
                                                boolean forceAck) {
                webcamActive = active;
                webcamStatus = status;
 // The PC listens for webcam_started/webcam_stopped; without
 // this ack it declared "الكاميرا واقفة" and re-requested
 // start every few seconds while we were already streaming.
                if (forceAck || webcamAckSent == null || webcamAckSent != active) {
                    webcamAckSent = active;
                    if (isPairedSession()) {
                        try {
                            JSONObject ack = new JSONObject()
                                    .put("type", active ? "webcam_started" : "webcam_stopped")
                                    .put("direction", "phone")
                                    .put("width", webcam.streamWidth)
                                    .put("height", webcam.streamHeight)
                                    .put("fpsCap", webcam.streamFpsCap)
                                    .put("reason", status);
                            sendJsonSafe(ack);
                        } catch (Exception ignored) {}
                    }
                }
                updateWebcamNotification();
                notifyListener();
            }
            @Override public void log(String msg) { addLog(msg); }
            @Override public String transportStats() {
                Session s = session;
                return "اتكتب على الشبكة " + webcamWrittenFrames + " إطار ("
                        + String.format(java.util.Locale.US, "%.1f MB",
                                webcamWrittenBytes / 1048576.0)
                        + ") • صف الإرسال " + (s == null ? 0 : s.outQueue.size());
            }
        });
        cleanupRemovedFeatures();
        refreshV02();
    }

    /** Round-3 removals: delete old sensitive plaintext, external
     *  partials and persisted removed-feature state. Direct children
     *  only; symlinks are unlinked, never followed. */
    private void cleanupRemovedFeatures() {
        try { store.cleanupRemovedFeatures(); } catch (Exception ignored) {}
        deleteDirectChildren(new File(getFilesDir(), "sensitive"));
        try {
            File ext = getExternalFilesDir(null);
            if (ext != null) {
                deleteDirectChildren(new File(ext, "DjnLink/parts"));
            }
        } catch (Exception ignored) {}
    }

    private static void deleteDirectChildren(File dir) {
        try {
            if (dir == null || java.nio.file.Files.isSymbolicLink(dir.toPath())) {
                if (dir != null) dir.delete();
                return;
            }
            File[] kids = dir.listFiles();
            if (kids != null) {
                for (File k : kids) {
                    if (k.isDirectory()
                            && !java.nio.file.Files.isSymbolicLink(k.toPath())) {
                        deleteDirectChildren(k);
                    }
                    k.delete();
                }
            }
            dir.delete();
        } catch (Exception ignored) {}
    }

    /** Re-evaluate subsystems after permission/toggle changes. */
    void refreshV02() {
        if (mediaHub != null) {
            mediaHub.refresh();
            // Returning from settings / toggling must push the current
            // track to the PC even if it is unchanged on the phone.
            mediaHub.publishForce();
        }
        notifyListener();
    }

    /** These features are paired-only: guests and unpaired sessions get none.
     *  proofReceived is required: a spoofed trusted hello (public id +
     *  public key, no private key) must not unlock anything. */
    boolean isPairedSession() {
        Session s = session;
        return s != null && s.established && !s.closed && !s.closing
                && s.proofReceived
                && !s.guest && !s.peerGuest && s.trusted;
    }

    /** Strip control chars + cap length for peer-controlled display strings. */
    private static String cleanPeerString(String v, int max, String fallback) {
        if (v == null) return fallback;
        String c = v.replaceAll(
                "[\\u0000-\\u001f\\u007f-\\u009f\\u00ad\\u200b-\\u200f\\u202a-\\u202e\\u2060\\u2066-\\u2069\\u061c\\ufe00-\\ufe0f\\ufeff]",
                " ").trim();
        if (c.length() > max) c = c.substring(0, max);
        return c.isEmpty() ? fallback : c;
    }

    private static boolean isHex64(String v) {
        if (v == null || v.length() != 64) return false;
        for (int i = 0; i < 64; i++) {
            char c = v.charAt(i);
            if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return false;
        }
        return true;
    }

    private static long clampLong(long v, long lo, long hi) {
        return Math.max(lo, Math.min(hi, v));
    }

    /** Strict JSON string field: numbers/booleans/objects are NOT coerced
     *  (optString would happily turn {"deviceId":123} into "123"). */
    private static String strictString(JSONObject o, String key) {
        Object v = o.opt(key);
        return v instanceof String ? (String) v : null;
    }

    /** Device ids are UUIDs in the protocol; accept a conservative
     *  charset so an id can never carry control/bidi spoofing into
     *  logs, the trusted list, or boundPeer comparisons. */
    private static boolean isValidPeerId(String id) {
        if (id == null || id.isEmpty() || id.length() > MAX_ID_CHARS) return false;
        for (int i = 0; i < id.length(); i++) {
            char c = id.charAt(i);
            if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
                    || (c >= '0' && c <= '9') || c == '-' || c == '_'
                    || c == '.')) return false;
        }
        return true;
    }

    /** Canonical base64 only (exact length, padded, re-encode matches):
     *  Android's decoder is lenient about junk/whitespace, and hello key
     *  material must have exactly one accepted encoding. */
    private static byte[] strictBase64(String v, int expectedLen) {
        if (v == null || v.length() > 200) return null;
        try {
            byte[] decoded = Base64.decode(v, Base64.NO_WRAP);
            if (decoded.length != expectedLen) return null;
            if (!Base64.encodeToString(decoded, Base64.NO_WRAP).equals(v)) {
                return null;
            }
            return decoded;
        } catch (Exception e) {
            return null;
        }
    }

 // Ephemeral-key pinning: once a trusted peer has proven itself in a
 // v1 (ephemeral) session, a later hello from the same id+fingerprint
 // WITHOUT eph is a downgrade attempt (legacy key is static across
 // sessions, so captured frames replay). Pin survives unpair: a
 // re-pair is v1-only anyway for untrusted peers.
    private boolean ephPinned(String peerId, String fingerprint) {
        try {
            return getSharedPreferences("djnlink_security", MODE_PRIVATE)
                    .getBoolean("ephPin:" + peerId + "|" + fingerprint, false);
        } catch (Exception e) { return false; }
    }

    private void pinEph(Session s) {
        if (s.peerId == null || s.peerFingerprint == null) return;
        try {
            getSharedPreferences("djnlink_security", MODE_PRIVATE).edit()
                    .putBoolean("ephPin:" + s.peerId + "|" + s.peerFingerprint,
                            true)
                    .apply();
        } catch (Exception ignored) {}
    }

    /** exec.execute that can never crash a caller after shutdown. */
    private boolean execTask(Runnable r) {
        try { exec.execute(r); return true; }
        catch (Exception e) { return false; }
    }

    private void logThrottledAction(String msg) {
        long now = System.currentTimeMillis();
        if (now - lastActionLogAt > 5000) {
            lastActionLogAt = now;
            addLog(msg);
        }
    }

    @Override public int onStartCommand(Intent intent, int flags, int startId) {
        String action = intent == null ? ACTION_START : intent.getAction();
        if (ACTION_STOP.equals(action)) {
            stopEverything();
            stopForeground(true);
            stopSelf();
            return START_NOT_STICKY;
        }
 // API 34 throws if the camera FGS type is claimed without the
 // CAMERA grant; claim it only when actually granted, and never
 // let startForeground crash the service.
        try {
            if (Build.VERSION.SDK_INT >= 29) {
                int types = ServiceInfo.FOREGROUND_SERVICE_TYPE_DATA_SYNC;
                if (checkSelfPermission(android.Manifest.permission.CAMERA)
                        == android.content.pm.PackageManager.PERMISSION_GRANTED) {
                    types |= ServiceInfo.FOREGROUND_SERVICE_TYPE_CAMERA;
                }
                startForeground(NOTIF_ID, buildNotification(), types);
            } else {
                startForeground(NOTIF_ID, buildNotification());
            }
        } catch (Exception e) {
            try { startForeground(NOTIF_ID, buildNotification()); }
            catch (Exception ignored) { }
        }
        if (!running) {
            running = true;
 // Dedicated threads: these four loops live as long as the
 // service and must not consume bounded-pool slots that
 // handshakes/transfers need under load.
            startLoopThread("djn-discovery", this::discoveryLoop);
            startLoopThread("djn-broadcast", this::broadcastLoop);
            startLoopThread("djn-server", this::serverLoop);
            startLoopThread("djn-ping", this::pingLoop);
            addLog("دجن لينك شغال — بيكتشف الأجهزة على الشبكة المحلية");
        }
        if (intent != null) {
            if (ACTION_ACCEPT.equals(action)) {
                android.app.KeyguardManager km = (android.app.KeyguardManager)
                        getSystemService(Context.KEYGUARD_SERVICE);
                if (km != null && km.isKeyguardLocked()) {
                    addLog("قبول الملف من الإشعار محتاج فتح قفل الموبايل الأول");
                } else {
                    respondOffer(intent.getStringExtra("transferId"), true);
                }
            } else if (ACTION_REJECT.equals(action)) {
                respondOffer(intent.getStringExtra("transferId"), false);
            } else if (ACTION_STOP_RING.equals(action)) {
                stopRing();
            } else if (ACTION_STOP_WEBCAM.equals(action)) {
                stopWebcam("وقفت الويب كام من الإشعار");
            }
        }
        return START_STICKY;
    }

    @Override public void onDestroy() {
        stopEverything();
 // Idle pool threads otherwise outlive every service recreation.
        exec.shutdown();
        if (instance == this) instance = null;
        super.onDestroy();
    }

    @Override public IBinder onBind(Intent intent) { return null; }

    private void stopEverything() {
        running = false;
        cancelReconnect(true);
        if (webcam != null) webcam.stop(null);
        stopPcCamera("كاميرا اللاب واقفة — الخدمة وقفت", false);
        if (mediaHub != null) mediaHub.stop();
        closeSession("تم إيقاف الخدمة");
        try { if (serverSocket != null) serverSocket.close(); } catch (Exception ignored) {}
        try { if (udpSocket != null) udpSocket.close(); } catch (Exception ignored) {}
        stopRing();
        releaseWakeLock();
        if (multicastLock != null && multicastLock.isHeld()) multicastLock.release();
        try { unregisterReceiver(batteryReceiver); } catch (Exception ignored) {}
    }

    private void startLoopThread(String name, Runnable r) {
        Thread t = new Thread(r, name);
        t.setDaemon(true);
        t.start();
    }

    static void ensureStarted(Context ctx) {
        Intent i = new Intent(ctx, LinkService.class).setAction(ACTION_START);
        if (Build.VERSION.SDK_INT >= 26) ctx.startForegroundService(i);
        else ctx.startService(i);
    }

 // ---- logging / events ---------------------------------------------------
    void addLog(String msg) {
 // Log lines are persisted and shown in the security center.
 // Peer-controlled strings (device name, file name, error text)
 // must not inject fake log lines or bloat the persisted log:
 // strip control characters and cap the length centrally.
        String clean = msg == null ? "" : msg.replaceAll("[\\u0000-\\u001f\\u007f]", " ");
        if (clean.length() > 500) clean = clean.substring(0, 500) + "…";
        String line = new SimpleDateFormat("HH:mm:ss", Locale.US).format(new Date()) + "  " + clean;
        synchronized (logLines) {
            logLines.add(0, line);
            while (logLines.size() > 100) logLines.remove(logLines.size() - 1);
        }
        // In-memory only: persisted logs were privacy retention +
        // prefs write amplification on every peer-triggered line.
        notifyListener();
    }

    /** Coalesced UI refresh: bursts (logs, media, status, touchpad-era
     *  events) collapse into one main-thread refresh per 250ms instead of
     *  flooding the UI thread that is also sending touchpad input. */
    private void notifyListener() {
        synchronized (this) {
            if (notifyPending) return;
            notifyPending = true;
        }
        main.postDelayed(() -> {
            synchronized (LinkService.this) { notifyPending = false; }
            Listener l = listener;
            if (l != null) l.onEvent();
        }, 250);
    }

    boolean isEstablished() {
        Session s = session;
        return s != null && s.established && !s.closed;
    }

 // ---- discovery (UDP 47231) ---------------------------------------------
    private void discoveryLoop() {
        long retryMs = 2000;
        while (running) {
        try {
            WifiManager wifi = (WifiManager) getApplicationContext()
                    .getSystemService(Context.WIFI_SERVICE);
            if (wifi != null) {
                multicastLock = wifi.createMulticastLock("djnlink");
                multicastLock.setReferenceCounted(false);
                multicastLock.acquire();
            }
            udpSocket = new DatagramSocket(null);
            // No SO_REUSEADDR: another local app must not share the
            // discovery port and observe/inject packets.
            udpSocket.setBroadcast(true);
            udpSocket.bind(new java.net.InetSocketAddress(Protocol.UDP_PORT));
            byte[] buf = new byte[2048];
            while (running) {
                DatagramPacket pkt = new DatagramPacket(buf, buf.length);
                try {
                    udpSocket.receive(pkt);
                } catch (Exception e) {
                    if (running) Thread.sleep(500);
                    continue;
                }
                try {
 // Discovery is unauthenticated UDP: validate and cap
 // everything. A flood of forged ids must not grow the
 // map or the persisted log without bound. Cheap global
 // cap before any parsing (legit = 1 packet/3s/device).
                    if (!discoveryWindow.allow(1800, 60_000)) continue;
                    if (pkt.getLength() > 1024) continue;
                    String text = new String(pkt.getData(), pkt.getOffset(), pkt.getLength(),
                            StandardCharsets.UTF_8).trim();
                    String[] parts = text.split(" ");
                    if (parts.length != 5 || !"DJNLINK1".equals(parts[0])) continue;
                    String id = parts[1];
                    if (!isValidPeerId(id)
                            || id.equals(store.deviceId())) continue;
                    int port = Integer.parseInt(parts[2]);
                    if (port < 1 || port > 65535) continue;
                    if (parts[3].length() > 256) continue;
                    Device d = new Device();
                    d.id = id;
                    d.port = port;
                    d.name = cleanPeerString(new String(
                            Base64.decode(parts[3], Base64.DEFAULT),
                            StandardCharsets.UTF_8), 64, "جهاز");
                    d.platform = cleanPeerString(parts[4], 32, "?");
                    d.ip = pkt.getAddress().getHostAddress();
                    d.lastSeen = System.currentTimeMillis();
                    boolean isNew = !discovered.containsKey(id);
                    if (isNew && discovered.size() >= MAX_DISCOVERED) {
 // Evict the stalest entry instead of growing.
                        String stalest = null;
                        long oldest = Long.MAX_VALUE;
                        for (Map.Entry<String, Device> e : discovered.entrySet()) {
                            if (e.getValue().lastSeen < oldest) {
                                oldest = e.getValue().lastSeen;
                                stalest = e.getKey();
                            }
                        }
                        if (stalest != null) discovered.remove(stalest);
                    }
                    discovered.put(id, d);
                    if (isNew) {
                        if (discoveryLogWindow.allow(10, 60_000)) {
                            addLog("لقينا جهاز: " + d.name + " (" + d.ip + ")");
                        }
                    } else notifyListener();
 // Paired PC is back on the network and we have no
 // session: reconnect by ourselves, no re-pairing.
 // Trusted ONLY — after unpair, discovery must not
 // resurrect a pairing session unasked.
                    if (session == null && !reconnectSuppressed
                            && id.equals(store.lastPeerId())
                            && isTrustedId(id)) {
 // Do NOT store this address as last-peer: UDP is
 // spoofable, and a forged packet must not persist
 // an attacker IP. scheduleReconnect reads the
 // fresh discovery entry directly; last-peer is
 // only written after an authenticated session.
                        scheduleReconnect(0);
                    }
                } catch (Exception ignored) {}
            }
        } catch (Exception e) {
            if (running) {
                addLog("مشكلة في الاكتشاف: " + e.getMessage()
                        + " — هنعيد المحاولة تلقائياً، أو جرّب إدخال IP يدوياً");
                try { if (udpSocket != null) udpSocket.close(); }
                catch (Exception ignored) {}
                udpSocket = null;
                try { Thread.sleep(retryMs); }
                catch (InterruptedException ie) { return; }
                retryMs = Math.min(30_000, retryMs * 2);
            }
        }
        }
    }

    private void broadcastLoop() {
        while (running) {
            try {
                String msg = "DJNLINK1 " + store.deviceId() + " " + Protocol.TCP_PORT + " "
                        + Base64.encodeToString(store.deviceName().getBytes(StandardCharsets.UTF_8),
                                Base64.NO_WRAP)
                        + " android";
                byte[] data = msg.getBytes(StandardCharsets.UTF_8);
                List<InetAddress> targets = new ArrayList<>();
                targets.add(InetAddress.getByName("255.255.255.255"));
                Enumeration<NetworkInterface> ifs = NetworkInterface.getNetworkInterfaces();
                while (ifs != null && ifs.hasMoreElements()) {
                    NetworkInterface ni = ifs.nextElement();
                    if (!ni.isUp() || ni.isLoopback()) continue;
                    for (InterfaceAddress ia : ni.getInterfaceAddresses()) {
                        if (ia.getBroadcast() != null
                                && ia.getAddress() instanceof Inet4Address) {
                            targets.add(ia.getBroadcast());
                        }
                    }
                }
                DatagramSocket sock = udpSocket;
                if (sock != null && !sock.isClosed()) {
                    for (InetAddress t : targets) {
                        try {
                            sock.send(new DatagramPacket(data, data.length, t, Protocol.UDP_PORT));
                        } catch (Exception ignored) {}
                    }
                }
 // prune stale devices (10s per protocol)
                long now = System.currentTimeMillis();
                discovered.values().removeIf(d -> now - d.lastSeen > 10_000);
            } catch (Exception ignored) {}
            try { Thread.sleep(3000); } catch (InterruptedException e) { return; }
        }
    }

 // ---- TCP server / client -------------------------------------------------
    private void serverLoop() {
        long retryMs = 2000;
        while (running) {
            try {
                ServerSocket ss = new ServerSocket();
                ss.setReuseAddress(true); // before bind, or it is a no-op
                ss.bind(new java.net.InetSocketAddress(Protocol.TCP_PORT));
                serverSocket = ss;
                retryMs = 2000;
                while (running) {
                    Socket sock = ss.accept();
                    String ip = sock.getInetAddress() != null
                            ? sock.getInetAddress().getHostAddress() : "?";
                    RateWindow perIp = connectByIp.computeIfAbsent(ip,
                            k -> new RateWindow());
                    if (connectByIp.size() > 256) connectByIp.clear();
                    if (!connectWindow.allow(60, 60_000)
                            || !perIp.allow(20, 60_000)
                            || !handshakeSlots.tryAcquire()) {
                        try { sock.close(); } catch (Exception ignored) {}
                        continue;
                    }
                    try {
                        if (!execTask(() -> {
                            try {
                                setupSession(sock, false, null, null);
                            } finally {
                                handshakeSlots.release();
                            }
                        })) throw new IllegalStateException("pool shut down");
                    } catch (Exception e) {
                        handshakeSlots.release();
                        try { sock.close(); } catch (Exception ignored) {}
                    }
                }
            } catch (Exception e) {
                // Port squatting / transient bind failure must not kill
                // incoming connections for the service lifetime: retry
                // with backoff and say so visibly.
                if (running) {
                    connectStatus = "مش قادرين نسمع على بورت "
                            + Protocol.TCP_PORT + " دلوقتي — هنعيد المحاولة تلقائياً";
                    addLog(connectStatus + ": " + e.getMessage());
                    notifyListener();
                    try {
                        if (serverSocket != null) serverSocket.close();
                    } catch (Exception ignored) {}
                    serverSocket = null;
                    try { Thread.sleep(retryMs); }
                    catch (InterruptedException ie) { return; }
                    retryMs = Math.min(30_000, retryMs * 2);
                }
            }
        }
    }

    void connectTo(String ip, int port, boolean guest, String guestCode) {
        // Guest send was removed in round 3 (plaintext code harvested
        // by a fake server + unauthenticated establishment). Pairing
        // covers one-off sends with SAS authentication.
        if (guest) {
            connectStatus = "إرسال الضيف اتشال لأسباب أمنية — اقترن بالجهاز الأول";
            addLog(connectStatus);
            notifyListener();
            return;
        }
        if (ip == null || ip.trim().isEmpty()) {
            connectStatus = "عنوان غير صالح — راجع الـ IP وجرّب تاني";
            addLog(connectStatus);
            notifyListener();
            return;
        }
        ip = ip.trim();
        // The supplied/discovered port is unauthenticated UDP data and
        // is IGNORED: protocol connections always use TCP_PORT, so a
        // forged discovery entry cannot aim our hello at an arbitrary
        // LAN service port.
        Session cur = session;
        if (cur != null && !cur.closed && ip.equals(cur.peerIp)) {
            connectStatus = cur.established
                    ? "متصل أصلاً بـ " + cur.peerName + " ✓"
                    : "فيه إقران شغال مع " + cur.peerName
                            + " — أكد الرمز في الرئيسية";
            addLog(connectStatus);
            notifyListener();
            return;
        }
        if (connecting) {
            connectStatus = "بنتصل أصلاً — استنى ثواني…";
            notifyListener();
            return;
        }
        reconnectSuppressed = false;
        reconnectAttempt = 0;
        connecting = true;
        connectStatus = "بنتصل بـ " + ip + "…";
        notifyListener();
        connectInternal(ip, false, null, null);
    }

    private void connectInternal(String ip, boolean isReconnect,
                                 String expectedId,
                                 String expectedFingerprint) {
        if (!connectInFlight.compareAndSet(false, true)) {
            if (!isReconnect) {
                connecting = false;
                connectStatus = "بنتصل أصلاً — استنى ثواني…";
                notifyListener();
            }
            return;
        }
        startLoopThread("djn-connect", () -> {
            try {
                if (!isReconnect) addLog("بنتصل بـ " + ip + "…");
                Socket sock = new Socket();
                sock.connect(new java.net.InetSocketAddress(
                        ip, Protocol.TCP_PORT), 6000);
                setupSession(sock, true, expectedId, expectedFingerprint);
            } catch (Exception e) {
                connecting = false;
                connectStatus = "فشل الاتصال بـ " + ip + ": " + friendlyError(e)
                        + " — تأكد إن دجن لينك شغال على الكمبيوتر وإنكم على نفس الواي فاي، ودوس «اتصل» تاني.";
                addLog(connectStatus);
                notifyListener();
                if (isReconnect) scheduleReconnect(-1);
            } finally {
                connectInFlight.set(false);
            }
        });
    }

    /**
     * Schedule an auto-reconnect to the last paired PC with backoff
     * (2s, 5s, 10s, 20s, then 30s). delayMs >= 0 forces that delay
     * (discovery saw the PC); -1 means "next backoff step".
     */
    private boolean isTrustedId(String deviceId) {
        for (Store.Trusted t : store.trustedList()) {
            if (t.deviceId.equals(deviceId)) return true;
        }
        return false;
    }

    private void scheduleReconnect(long delayMs) {
        if (!running || reconnectSuppressed || session != null) return;
        String ip = store.lastPeerIp();
        if (ip.isEmpty() || store.lastPeerId().isEmpty()
                || !isTrustedId(store.lastPeerId())) {
            reconnectStatus = "";
            return;
        }
        synchronized (this) {
 // delayMs==0 (discovery) must not re-arm per packet: that
 // flooded the main handler queue + persisted log and kept
 // invalidating/incrementing generations at packet rate.
 // It may expedite a far-off backoff, at most once per 5s.
            long nowMs = System.currentTimeMillis();
            if (reconnectScheduled) {
                boolean expedite = delayMs == 0
                        && reconnectFireAt - nowMs > 5000
                        && nowMs - lastDiscoveryReconnectAt >= 5000;
                if (!expedite) return;
            }
            if (delayMs == 0) lastDiscoveryReconnectAt = nowMs;
            reconnectScheduled = true;
        }
        long delay;
        if (delayMs >= 0) {
            delay = delayMs;
        } else {
            long[] steps = {2000, 5000, 10000, 20000, 30000};
            delay = steps[Math.min(reconnectAttempt, steps.length - 1)];
            reconnectAttempt++;
        }
        reconnectFireAt = System.currentTimeMillis() + delay;
        final int gen = ++reconnectGeneration;
        String name = store.lastPeerName().isEmpty() ? "الكمبيوتر" : store.lastPeerName();
        reconnectStatus = "انقطع الاتصال — بنحاول نرجع نتصل بـ " + name
                + (delay > 0 ? " خلال " + (delay / 1000) + " ثواني…" : " دلوقتي…");
        addLog(reconnectStatus + " (من غير إعادة إقران)");
        notifyListener();
        main.postDelayed(() -> {
            synchronized (LinkService.this) { reconnectScheduled = false; }
            if (gen != reconnectGeneration || !running || reconnectSuppressed
                    || session != null) {
                return;
            }
 // Prefer the freshest discovery address if we have one.
 // Port is ALWAYS the protocol port: a spoofed discovery
 // packet must not aim our hello (device id/name/pubkey) at
 // an arbitrary LAN service port.
            Device d = discovered.get(store.lastPeerId());
            String targetIp = d != null ? d.ip : store.lastPeerIp();
            String expectedFp = null;
            for (Store.Trusted t : store.trustedList()) {
                if (t.deviceId.equals(store.lastPeerId())) {
                    expectedFp = t.fingerprint;
                    break;
                }
            }
            // Auto-reconnect may ONLY reach the pinned id+fingerprint.
            // A spoofed discovery entry presenting a changed key is
            // closed immediately in setupSession, never shown as a
            // 120s pairing prompt.
            connectInternal(targetIp, true, store.lastPeerId(), expectedFp);
        }, delay);
    }

    private void cancelReconnect(boolean suppress) {
        reconnectGeneration++;
        synchronized (this) { reconnectScheduled = false; }
        if (suppress) reconnectSuppressed = true;
        reconnectStatus = "";
    }

    private String friendlyError(Exception e) {
        String m = String.valueOf(e.getMessage());
        if (m.contains("ECONNREFUSED")) return "الجهاز رفض الاتصال — تأكد إن دجن لينك شغال هناك";
        if (m.contains("timed out") || m.contains("ETIMEDOUT"))
            return "مهلة انتهت — تأكد إن الجهازين على نفس الشبكة ومفيش عزل أجهزة في الراوتر";
        if (m.contains("ENETUNREACH") || m.contains("EHOSTUNREACH"))
            return "الشبكة مش واصلة للجهاز ده";
        return m;
    }

    private static int strictVersion(JSONObject o) {
        Object v = o.opt("version");
        if (v instanceof Integer) return (Integer) v;
        if (v instanceof Long) {
            long n = (Long) v;
            return n >= 1 && n <= 1000 ? (int) n : 0;
        }
        return 0;
    }

    private void setupSession(Socket sock, boolean initiator,
                              String expectedId,
                              String expectedFingerprint) {
        Session s = new Session();
        s.socket = sock;
        s.initiator = initiator;
        s.guest = false;
        s.peerIp = sock.getInetAddress() != null ? sock.getInetAddress().getHostAddress() : "?";
        Crypto.Ephemeral eph = null;
        try {
            if (identity == null) throw new IllegalStateException("هوية الجهاز مش جاهزة");
            sock.setTcpNoDelay(true);
            sock.setKeepAlive(true);
            long handshakeDeadline = System.nanoTime() + 15_000_000_000L;
            sock.setSoTimeout(15000);
            s.out = new DataOutputStream(sock.getOutputStream());
            s.in = new DataInputStream(sock.getInputStream());
            eph = Crypto.newEphemeral();
            String ownId = store.deviceId();
            String ownName = store.deviceName();
            byte[] ownCommit = Crypto.helloCommitment(6, ownId, ownName,
                    "android", identity.pubBytes, eph.pubBytes, eph.nonce, false);
            JSONObject ownHelloV6 = new JSONObject()
                    .put("type", "hello").put("version", 6)
                    .put("deviceId", ownId).put("name", ownName)
                    .put("platform", "android")
                    .put("pubKey", Base64.encodeToString(identity.pubBytes, Base64.NO_WRAP))
                    .put("eph", Base64.encodeToString(eph.pubBytes, Base64.NO_WRAP))
                    .put("nonce", Base64.encodeToString(eph.nonce, Base64.NO_WRAP))
                    .put("guest", false);
            JSONObject ownHelloV5 = new JSONObject(ownHelloV6.toString()).put("version", 5);
            JSONObject ownCommitMsg = new JSONObject()
                    .put("type", "commit").put("version", 6)
                    .put("commit", Base64.encodeToString(ownCommit, Base64.NO_WRAP));
            JSONObject peer;
            byte[] peerCommit = null;
            if (initiator) {
                // Commitment BEFORE reveal: a MITM must commit to its
                // keys before learning either endpoint's keys, so it
                // cannot grind a matching 6-digit SAS offline.
                Protocol.writeJsonPlain(s.out, ownCommitMsg);
                JSONObject pc = Protocol.readJsonPlain(sock, s.in, handshakeDeadline);
                if (!"commit".equals(strictString(pc, "type")) || strictVersion(pc) != 6) {
                    throw new IllegalStateException("الجهاز التاني شغال بنسخة قديمة — حدّث دجن لينك على الجهازين للإقران الآمن");
                }
                peerCommit = strictBase64(strictString(pc, "commit"), 32);
                if (peerCommit == null) throw new IllegalStateException("رسالة التزام غير صالحة");
                s.commitProtocol = true;
                Protocol.writeJsonPlain(s.out, ownHelloV6);
                peer = Protocol.readJsonPlain(sock, s.in, handshakeDeadline);
            } else {
                JSONObject first = Protocol.readJsonPlain(sock, s.in, handshakeDeadline);
                if ("commit".equals(strictString(first, "type"))) {
                    if (strictVersion(first) != 6) throw new IllegalStateException("رسالة التزام غير صالحة");
                    peerCommit = strictBase64(strictString(first, "commit"), 32);
                    if (peerCommit == null) throw new IllegalStateException("رسالة التزام غير صالحة");
                    s.commitProtocol = true;
                    Protocol.writeJsonPlain(s.out, ownCommitMsg);
                    peer = Protocol.readJsonPlain(sock, s.in, handshakeDeadline);
                    Protocol.writeJsonPlain(s.out, ownHelloV6);
                } else {
                    // Direct hello = pre-commitment peer; accepted
                    // below only if exact id+fingerprint is trusted.
                    peer = first;
                    Protocol.writeJsonPlain(s.out, ownHelloV5);
                }
            }
            int peerVersion = strictVersion(peer);
            if (!"hello".equals(strictString(peer, "type"))
                    || peerVersion < 1 || peerVersion > 1000
                    || (s.commitProtocol && peerVersion != 6)
                    || (!s.commitProtocol && peerVersion >= 6)) {
                throw new IllegalStateException("رسالة ترحيب غير صالحة");
            }
            s.peerVersion = peerVersion;
            s.peerId = strictString(peer, "deviceId");
            if (!isValidPeerId(s.peerId) || s.peerId.equals(ownId)) {
                throw new IllegalStateException("معرّف جهاز غير صالح في رسالة الترحيب");
            }
            String rawName = strictString(peer, "name");
            String rawPlatform = strictString(peer, "platform");
            if (s.commitProtocol && (rawName == null || rawName.length() > 128
                    || rawPlatform == null || rawPlatform.length() > 32)) {
                throw new IllegalStateException("رسالة ترحيب غير صالحة");
            }
            s.peerName = cleanPeerString(rawName, 64, "جهاز");
            s.peerPlatform = cleanPeerString(rawPlatform, 32, "?");
            Object guestObj = peer.opt("guest");
            if (peer.has("guest") && !(guestObj instanceof Boolean)) {
                throw new IllegalStateException("رسالة ترحيب غير صالحة");
            }
            s.peerGuest = guestObj instanceof Boolean && (Boolean) guestObj;
            if (s.peerGuest) {
                if (guestRejectWindow.allow(5, 60_000)) {
                    addLog("رفضنا اتصال ضيف من " + s.peerName + " — إرسال الضيف اتشال، والإقران بالرمز هو الطريق الوحيد");
                }
                throw new IllegalStateException("اتصال الضيف غير مدعوم");
            }
            byte[] peerPub = strictBase64(strictString(peer, "pubKey"), 65);
            if (peerPub == null) throw new IllegalStateException("مفتاح جهاز غير صالح");
            java.security.PublicKey peerKey = Crypto.decodePublic(peerPub);
            s.peerFingerprint = Crypto.hex(Crypto.sha256(peerPub));
            s.trusted = store.isTrusted(s.peerId, s.peerFingerprint);
            if (!s.commitProtocol && !s.trusted) {
                throw new IllegalStateException("الإقران الجديد لازم نسخة محدثة على الجهازين — حدّث دجن لينك هناك وحاول تاني");
            }
            if (expectedId != null && (!expectedId.equals(s.peerId)
                    || expectedFingerprint == null
                    || !expectedFingerprint.equals(s.peerFingerprint))) {
                throw new IllegalStateException("الجهاز اللي رد مش هو الكمبيوتر المقترن — قفلنا الاتصال");
            }
            if ((peer.has("eph") && strictString(peer, "eph") == null)
                    || (peer.has("nonce") && strictString(peer, "nonce") == null)
                    || (peer.has("nonce") && !peer.has("eph"))
                    || (s.commitProtocol && !peer.has("eph"))) {
                throw new IllegalStateException("رسالة ترحيب غير صالحة");
            }
            String ephB64 = strictString(peer, "eph");
            byte[] staticSecret = Crypto.sharedSecret(identity.keyPair.getPrivate(), peerKey);
            try {
                if (ephB64 != null) {
                    byte[] peerEphPub = strictBase64(ephB64, 65);
                    if (peerEphPub == null) throw new IllegalStateException("مفتاح جلسة غير صالح");
                    java.security.PublicKey peerEphKey = Crypto.decodePublic(peerEphPub);
                    byte[] peerNonce = strictBase64(strictString(peer, "nonce"), 16);
                    if (peerNonce == null) throw new IllegalStateException("رسالة ترحيب ناقصة (nonce)");
                    if (s.commitProtocol && !Crypto.commitmentMatches(peerCommit,
                            peerVersion, s.peerId, rawName, rawPlatform, peerPub,
                            peerEphPub, peerNonce, false)) {
                        throw new IllegalStateException("الجهاز غيّر بياناته بعد الالتزام — قفلنا الاتصال");
                    }
                    byte[] ephemeralSecret = Crypto.sharedSecret(eph.keyPair.getPrivate(), peerEphKey);
                    try {
                        if (s.commitProtocol) {
                            byte[] transcript = initiator
                                    ? Crypto.transcriptHash(ownCommit, peerCommit)
                                    : Crypto.transcriptHash(peerCommit, ownCommit);
                            s.key = Crypto.sessionKeyV2(staticSecret, ephemeralSecret, transcript);
                            s.sas = Crypto.sasV2(transcript);
                        } else {
                            byte[] nI = initiator ? eph.nonce : peerNonce;
                            byte[] nR = initiator ? peerNonce : eph.nonce;
                            s.key = Crypto.sessionKeyV1(staticSecret, ephemeralSecret, nI, nR);
                            s.sas = Crypto.sasV1(
                                    initiator ? identity.pubBytes : peerPub,
                                    initiator ? peerPub : identity.pubBytes,
                                    initiator ? eph.pubBytes : peerEphPub,
                                    initiator ? peerEphPub : eph.pubBytes);
                        }
                    } finally {
                        java.util.Arrays.fill(ephemeralSecret, (byte) 0);
                    }
                } else {
                    if (!Crypto.legacyAllowed(false, s.trusted) || s.peerVersion >= 5
                            || ephPinned(s.peerId, s.peerFingerprint)) {
                        throw new IllegalStateException("الجهاز ده شغال بنسخة قديمة من دجن لينك — الإقران الجديد لازم النسخة الجديدة على الجهازين. حدّث البرنامج هناك وحاول تاني.");
                    }
                    s.legacyPeer = true;
                    s.key = Crypto.sessionKey(staticSecret,
                            initiator ? ownId : s.peerId,
                            initiator ? s.peerId : ownId);
                    s.sas = Crypto.sas(initiator ? identity.pubBytes : peerPub,
                            initiator ? peerPub : identity.pubBytes);
                }
            } finally {
                java.util.Arrays.fill(staticSecret, (byte) 0);
                eph.destroy();
                eph = null;
            }
            if (!s.legacyPeer) {
                byte[][] dk = s.commitProtocol ? Crypto.directionKeysV2(s.key)
                        : Crypto.directionKeys(s.key);
                java.util.Arrays.fill(s.key, (byte) 0);
                s.key = null;
                s.hardened = true;
                s.sendKey = initiator ? dk[0] : dk[1];
                s.recvKey = initiator ? dk[1] : dk[0];
                s.sendDir = initiator ? Crypto.DIR_I2R : Crypto.DIR_R2I;
                s.recvDir = initiator ? Crypto.DIR_R2I : Crypto.DIR_I2R;
            }
            sock.setSoTimeout(0);

 // Session replacement is serialized: two racing handshakes
 // must not both become "the" session.
            synchronized (sessionLock) {
                Session old = session;
                if (old != null && !old.closed) {
                    boolean samePeer = old.peerId != null
                            && old.peerId.equals(s.peerId);
                    boolean oldFresh = System.currentTimeMillis()
                            - old.lastInboundAt < 45_000;
                    boolean oldPairingYoung = !old.established
                            && System.currentTimeMillis() - old.createdAt < 90_000;
 // A different peer must not hijack a pairing at any
 // point before its 120s hard deadline (the 90s
 // window left a 30s hijack gap).
                    boolean oldPairingAlive = !old.established
                            && System.currentTimeMillis() - old.createdAt < 125_000;
 // ROOT CAUSE of the dead SAS button: phone manual connect
 // + PC auto-connect race two TCP sessions to the same
 // peer. SAS depends on who initiated, so each session
 // shows a DIFFERENT code; confirms cross between
 // sessions and get rejected/hang forever. Keep the
 // FIRST live session, reject the duplicate.
                    if (!old.closing && samePeer && (oldPairingYoung
                            || (old.established && oldFresh))) {
                        addLog("تجاهلنا اتصال مكرر من " + s.peerName
                                + " — فيه جلسة شغالة أصلاً (إقران/اتصال) وهنكمل عليها");
                        if (initiator) connecting = false;
                        try { sock.close(); } catch (Exception ignored) {}
                        return;
                    }
                    if (!old.closing && !initiator && old.established
                            && !(samePeer && s.trusted)) {
 // An incoming connection must never kick a live
 // established session (spoofed id + new key after
 // 45s of silence used to replace it with a pairing
 // session). Only a trusted reconnect of the same
 // device, or our own outgoing connect, replaces it.
                        addLog("رفضنا اتصال من " + s.peerName + " لأن فيه جلسة شغالة مع "
                                + old.peerName);
                        if (initiator) connecting = false;
                        try { sock.close(); } catch (Exception ignored) {}
                        return;
                    }
                    if (!old.closing && !initiator && oldPairingAlive && !samePeer) {
 // Don't let a stranger hijack an in-progress pairing.
                        addLog("رفضنا اتصال من " + s.peerName
                                + " لأن فيه إقران شغال مع " + old.peerName);
                        if (initiator) connecting = false;
                        try { sock.close(); } catch (Exception ignored) {}
                        return;
                    }
                    closeSessionQuiet(old);
                    if (session == old) session = null;
 // Replaced session's pending offers / accepted
 // incoming must die here too (previously only the
 // closeSession path did this, so offers from the
 // old peer lingered into the new session).
                    onSessionGone(old);
                }
                session = s;
            }
 // Handshake done: release the outgoing-connect slot now.
 // setupSession blocks in readerLoop for the whole session,
 // so holding it until return would block switching devices.
            if (initiator) connectInFlight.set(false);
            s.lastInboundAt = System.currentTimeMillis();
            s.lastWriteAt = System.currentTimeMillis();
            startLoopThread("djn-writer", () -> writerLoop(s));
            acquireWakeLock();

            if (s.trusted) {
                s.localConfirmed = s.peerConfirmed = s.established = true;
                sendJson(s, new JSONObject().put("type", "pair_confirm").put("sas", s.sas));
                addLog("اتصلنا بجهاز موثوق: " + s.peerName);
 // onEstablished (automation, notification resend, last-peer)
 // is deferred until the peer proves key possession with a
 // first valid encrypted frame — see readerLoop. A spoofed
 // trusted hello must trigger none of it.
            } else {
                boolean knownIdNewKey = isTrustedId(s.peerId);
                pairingStatus = knownIdNewKey
                        ? "تنبيه: " + s.peerName + " معروف عندنا بس مفتاحه اتغير — "
                                + "اتأكد إن ده جهازك فعلاً قبل ما تأكد الرمز."
                        : "مستنيين تأكيد الرمز على الجهازين — "
                                + "أكد هنا وعلى الكمبيوتر.";
 // SAS is shown in the app UI for comparison; it is not
 // written to the persisted log or notifications.
                addLog((knownIdNewKey
                        ? "جهاز معروف بمفتاح متغير عاوز يقترن من جديد: "
                        : "جهاز جديد عاوز يقترن: ") + s.peerName);
                if (pairingNotifyWindow.allow(5, 60_000)) notifyPairing(s);
                schedulePairingTimeout(s);
            }
            if (initiator) connecting = false;
            legacyWarning = s.legacyPeer
                    ? "⚠️ " + s.peerName + " شغال بنسخة قديمة من دجن لينك — "
                            + "الاتصال شغال لأنه جهاز موثوق، بس حدّث البرنامج "
                            + "هناك عشان حماية الجلسات الجديدة."
                    : "";
            if (s.legacyPeer) addLog(legacyWarning);
            connectStatus = s.established
                    ? "اتصلنا بـ " + s.peerName + " ✓"
                    : "وصلنا لـ " + s.peerName + " — أكد رمز الإقران";
            updateNotification();
            notifyListener();
            if (s.established && s.trusted && !s.guest && !s.peerGuest) {
 // A spoofed trusted hello (public id+key) occupies the
 // session slot established-but-unproven. A real peer
 // proves itself immediately (pair_confirm/status/pong);
 // bound the occupation and reconnect to the real PC.
                main.postDelayed(() -> {
                    if (session == s && !s.closed && !s.proofReceived) {
                        addLog("الجهاز ما أثبتش هويته — قفلنا الاتصال وهنحاول نرجع للكمبيوتر المقترن");
                        closeSession(s, "انقطع الاتصال", true);
                    }
                }, 15_000);
            }
            readerLoop(s);
        } catch (Throwable e) {
 // Throwable, not just Exception: a malformed hello must never
 // kill the thread leaving a zombie socket/session behind.
            if (eph != null) { eph.destroy(); eph = null; }
            if (initiator) connecting = false;
            boolean wasPaired = s.established && s.trusted && s.proofReceived
                    && !s.guest && !s.peerGuest;
            if (!s.closed) {
                addLog("انقطع الاتصال مع " + (s.peerName == null ? s.peerIp : s.peerName)
                        + ": " + friendlyError(e instanceof Exception
                                ? (Exception) e : new Exception(String.valueOf(e))));
            }
            closeSessionQuiet(s);
            synchronized (sessionLock) {
                if (session == s) {
                    session = null;
                    if (webcam != null && webcam.active) {
                        webcam.stop("انقطع الاتصال — وقفنا الويب كام");
                    }
                    stopPcCamera("انقطع الاتصال — وقفنا عرض كاميرا اللاب", false);
                    onSessionGone(s);
                    releaseWakeLock();
                    updateNotification();
                    notifyListener();
                    if (wasPaired) {
                        scheduleReconnect(-1);
                    }
                }
            }
        }
    }

    /** Cleanup when the current session ends, however it ends: pending
     *  offers die, accepted incoming transfers are disarmed (raf closed,
     *  .part kept for resume after a fresh offer+accept), so a later peer
     *  can never continue writing into them. */
    private void onSessionGone(Session s) {
        legacyWarning = "";
        pendingOffers.clear();
 // Photo ids offered to the previous peer must not be
 // requestable by the next one.
        try {
            NotificationManager nm = (NotificationManager)
                    getSystemService(Context.NOTIFICATION_SERVICE);
            if (nm != null) { nm.cancel(1005); nm.cancel(1004); }
        } catch (Exception ignored) {}
        for (Incoming inc : incoming.values()) {
            synchronized (inc) {
                inc.accepted = false;
                if (inc.raf != null) {
                    try { inc.raf.close(); } catch (Exception ignored) {}
                    inc.raf = null;
                }
            }
        }
    }
    private void onEstablished(Session s) {
 // Exactly once per session, however confirmPairing (UI thread),
 // pair_confirm and pair_result (reader thread) race: automation,
 // notification resend and backup must not double-fire.
        synchronized (s) {
            if (s.onEstablishedFired) return;
            s.onEstablishedFired = true;
        }
        if (session != s || s.closed || s.closing) return;
 // Lock-screen bug audit: connecting sends hello/pairing/status
 // plus state catch-up (media/DND/notifications) and any user
 // automation rule — NEVER remote_input, media_control, or any
 // lock/key command (none exists in the Android vocabulary).
 // Drop any stale touchpad motion so it cannot flush into the
 // fresh session.
        synchronized (this) {
            pendingMoveDx = pendingMoveDy = pendingScroll = 0;
        }
        if (!s.guest && !s.peerGuest) {
 // Under sessionLock so a racing unpair/panic (which removes
 // trust under the same lock) cannot be undone by this
 // re-adding trust + last-peer after it.
            synchronized (sessionLock) {
                if (session != s || s.closed || s.closing) return;
                store.addTrusted(s.peerId, s.peerName, s.peerFingerprint, s.peerPlatform);
                s.trusted = true;
 // Port is always the protocol port: the discovery entry
 // for this id may be spoofed with an arbitrary port.
                store.setLastPeer(s.peerId, s.peerName, s.peerIp,
                        Protocol.TCP_PORT);
                if (s.hardened) pinEph(s);
            }
            reconnectAttempt = 0;
            reconnectStatus = "";
            cancelReconnect(false);
        }
        sendStatus(s, null);
        if (isPairedSession()) {
 // catch-up: current media, DND (if sync on), active notifs.
            refreshV02();
            if (mediaHub != null) mediaHub.publishForce();
            NotificationMirrorService mirror = NotificationMirrorService.instance;
            if (mirror != null) mirror.resendActive();
        }
        updateNotification();
        notifyListener();
    }

    /**
     * SAS confirm/reject. Synchronous enqueue (no exec pool — a queued
     * task behind blocked session threads made the button look dead),
     * visible status on EVERY tap, and re-tapping re-sends the confirm
     * (idempotent) instead of doing nothing.
     */
    void confirmPairing(boolean accept) {
        Session s = session;
        if (s == null || s.closed || s.closing) {
            pairingStatus = "الاتصال وقع قبل التأكيد — دوس «اتصل» تاني "
                    + "من تبويب الأجهزة وهيظهر رمز جديد.";
            addLog(pairingStatus);
            notifyListener();
            return;
        }
        if (s.established) {
            pairingStatus = "مقترن ومتصل أصلاً بـ " + s.peerName + " ✓";
            notifyListener();
            return;
        }
        try {
            if (!accept) {
                pairingStatus = "رفضت الإقران مع " + s.peerName;
                sendJson(s, new JSONObject().put("type", "pair_result")
                        .put("accepted", false).put("reason", "رفض المستخدم"));
                addLog(pairingStatus);
                gracefulClose(s, "رفض الإقران");
                notifyListener();
                return;
            }
            boolean resend = s.localConfirmed;
            s.localConfirmed = true;
            pairingStatus = resend
                    ? "بعتنا التأكيد تاني — مستنيين تأكيد " + s.peerName
                            + " على الكمبيوتر…"
                    : "بعتنا تأكيدك ✓ — مستنيين تأكيد " + s.peerName
                            + " على الكمبيوتر…";
            sendJson(s, new JSONObject().put("type", "pair_confirm").put("sas", s.sas));
            addLog("أكدت رمز الإقران — مستني تأكيد " + s.peerName);
            if (Protocol.pairingComplete(s.localConfirmed, s.peerConfirmed,
                    s.peerResultAccepted) && !s.closing && session == s) {
                s.peerConfirmed = true;
                s.established = true;
                sendJson(s, new JSONObject().put("type", "pair_result").put("accepted", true));
                pairingStatus = "تم الإقران مع " + s.peerName + " ✓";
                addLog(pairingStatus);
                onEstablished(s);
            }
            notifyListener();
        } catch (Exception e) {
            pairingStatus = "مشكلة في تأكيد الإقران: " + e.getMessage()
                    + " — دوس «الرمز متطابق، اقترن» تاني.";
            addLog(pairingStatus);
            notifyListener();
        }
    }

    /** Pairing must never hang silently: after 45s without establishment,
     *  say so in Arabic and offer retry (re-tap confirm / reconnect). */
    private void schedulePairingTimeout(Session s) {
        main.postDelayed(() -> {
            if (session == s && !s.closed && !s.established) {
                pairingStatus = s.localConfirmed && !s.peerConfirmed
                        ? "تأكيدك وصل، بس الكمبيوتر لسه ما أكدش من عنده. "
                                + "افتح دجن لينك على الكمبيوتر وأكد نفس الرمز، "
                                + "أو دوس «الرمز متطابق، اقترن» تاني لإعادة الإرسال."
                        : "الإقران طول — أكد الرمز هنا وعلى الكمبيوتر، "
                                + "أو اقطع الاتصال واتصل تاني لرمز جديد.";
                addLog(pairingStatus);
                notifyListener();
            }
        }, 45_000);
 // Hard deadline: an unconfirmed pairing session must not occupy
 // the phone (session slot + wake lock) forever, however active
 // the peer keeps it with pings.
        main.postDelayed(() -> {
            if (session == s && !s.closed && !s.established) {
                pairingStatus = "انتهت مهلة الإقران — اتصل تاني وهيظهر رمز جديد.";
                addLog(pairingStatus);
                closeSession(s, "انتهت مهلة الإقران", false);
                notifyListener();
            }
        }, 120_000);
    }

    /**
     * Full unpair: clear trust + last-peer, tell the PC (best effort),
     * close the session, suppress auto-reconnect. Re-pairing the same
     * PC afterwards starts a completely fresh SAS flow.
     */
    void unpair(String deviceId) {
        if (deviceId == null) return;
 // Same lock onEstablished adds trust under: no resurrection race.
        synchronized (sessionLock) {
            store.removeTrusted(deviceId);
            if (deviceId.equals(store.lastPeerId())) store.clearLastPeer();
        }
        purgeTransfersForPeer(deviceId);
        Session s = session;
        if (s != null && deviceId.equals(s.peerId)) {
            s.trusted = false;
            if (!s.closed) {
                try {
                    sendJson(s, new JSONObject().put("type", "unpair"));
                } catch (Exception ignored) {}
            }
            cancelReconnect(true);
            gracefulClose(s, "اتلغى الإقران");
        } else {
            cancelReconnect(true);
        }
        pairingStatus = "";
        connectStatus = "اتلغى الإقران — تقدر تقترن تاني أي وقت من تبويب الأجهزة";
        addLog(connectStatus);
        notifyListener();
    }

    void disconnect() {
        cancelReconnect(true);
        closeSession("قطعت الاتصال");
    }

    private void closeSession(String reason) {
        closeSession(session, reason, false);
    }

    /** Close after a short flush window so a final frame (pair_result
     *  reject / unpair) actually reaches the peer instead of being
     *  cleared from the writer queue by immediate teardown. Dispatch
     *  and sends shut immediately via s.closing. */
    private void gracefulClose(Session s, String reason) {
        if (s == null || s.closed || s.closing) return;
        s.closing = true;
        main.postDelayed(() -> closeSession(s, reason, false), 400);
    }

    /** Unpair/panic: transfers bound to that peer die with the trust.
     *  A stale outgoing offer must not be acceptable after re-pairing,
     *  and a sensitive/plain .part from that peer must not linger. */
    private void purgeTransfersForPeer(String deviceId) {
        if (deviceId == null) return;
        String prefix = deviceId + "|";
        for (Outgoing o : new ArrayList<>(outgoing.values())) {
            if (o.boundPeer != null && o.boundPeer.startsWith(prefix)) {
                outgoing.remove(o.transferId);
                o.cancelled = true;
                if ("sync".equals(o.kind) && syncManager != null) {
                    syncManager.onSyncFileSettled(false);
                }
            }
        }
        for (Map.Entry<String, Offer> e :
                new ArrayList<>(pendingOffers.entrySet())) {
            if (e.getValue().boundPeer != null
                    && e.getValue().boundPeer.startsWith(prefix)) {
                pendingOffers.remove(e.getKey());
            }
        }
        for (Map.Entry<String, Incoming> e :
                new ArrayList<>(incoming.entrySet())) {
            Incoming inc = e.getValue();
            if (inc.offer != null && inc.offer.boundPeer != null
                    && inc.offer.boundPeer.startsWith(prefix)) {
                incoming.remove(e.getKey());
                synchronized (inc) {
                    inc.cancelled = true;
                    inc.done = true;
                    inc.accepted = false;
                    try { if (inc.raf != null) inc.raf.close(); }
                    catch (Exception ignored) {}
                    inc.raf = null;
                }
                if (inc.partFile != null) inc.partFile.delete();
                if (inc.metaFile != null) inc.metaFile.delete();
            }
        }
    }

    /**
     * Close exactly this session (never whatever session happens to be
     * current now — a stale thread failing late must not kill a fresh
     * session). reconnect=true only for unexpected drops of a paired
     * session; manual disconnect/panic/reject pass false.
     */
    private void closeSession(Session s, String reason, boolean reconnect) {
        if (s == null) return;
 // Exactly one teardown per session, however many threads race to
 // close it (reader error + writer error + user disconnect):
 // automation/reconnect/log must fire once, not per racer.
        synchronized (s) {
            if (s.teardownDone) {
                closeSessionQuiet(s);
                return;
            }
            s.teardownDone = true;
        }
        s.closing = true;
        boolean wasEstablished = s.established && s.proofReceived
                && !s.guest && !s.peerGuest;
        boolean wasPaired = wasEstablished && s.trusted;
        boolean isCurrent;
        synchronized (sessionLock) {
            isCurrent = session == s;
            if (isCurrent) session = null;
        }
        if (isCurrent && webcam != null && webcam.active) {
            webcam.stop("انقطع الاتصال — وقفنا الويب كام");
        }
        if (isCurrent) {
            stopPcCamera("انقطع الاتصال — وقفنا عرض كاميرا اللاب", false);
        }
        closeSessionQuiet(s);
        if (isCurrent) {
            addLog(reason + (s.peerName != null ? " (" + s.peerName + ")" : ""));
            onSessionGone(s);
            releaseWakeLock();
            updateNotification();
            notifyListener();
            if (reconnect && wasPaired) scheduleReconnect(-1);
        }
    }

    private void closeSessionQuiet(Session s) {
        s.closed = true;
        s.closing = true;
 // Close the socket FIRST (unblocks a writer stuck in write),
 // then zeroize keys under keyLock so we never fill a key array
 // mid-encrypt/decrypt on the writer/reader threads.
        try { if (s.socket != null) s.socket.close(); } catch (Exception ignored) {}
        OutFrame f;
        while ((f = s.outQueue.poll()) != null) {
            if (f.plain != null) java.util.Arrays.fill(f.plain, (byte) 0);
        }
        synchronized (s.keyLock) {
            if (s.key != null) java.util.Arrays.fill(s.key, (byte) 0);
            if (s.sendKey != null) java.util.Arrays.fill(s.sendKey, (byte) 0);
            if (s.recvKey != null) java.util.Arrays.fill(s.recvKey, (byte) 0);
        }
        s.legacySentHashes.clear();
        s.legacyRecvHashes.clear();
    }

 // ---- outbound writer queue ---------------------------------------------
 // Root cause of the touchpad disconnects: sendRemoteInput ran on the
 // UI thread, wrote straight to the socket under a lock shared with
 // file chunks/webcam/status, and sendJsonSafe closed the WHOLE
 // session on any single write error. Now every frame is enqueued and
 // written by one writer thread per session; a failed droppable frame
 // is shed, and only a real socket failure in the writer ends the
 // session (which then auto-reconnects).
    private static long frameHash(byte[] payload) {
        byte[] h = Crypto.sha256(payload);
        long v = 0;
        for (int i = 0; i < 8; i++) v = (v << 8) | (h[i] & 0xffL);
        return v;
    }

    /** Legacy replay set: 1=added, 0=duplicate, -1=full. NEVER evict. */
    private static int legacyHashAdd(java.util.LinkedHashSet<Long> set, long hash) {
        synchronized (set) {
            if (set.contains(hash)) return 0;
            if (set.size() >= 65536) return -1;
            set.add(hash);
            return 1;
        }
    }

    private void writerLoop(Session s) {
        try {
            while (running && !s.closed) {
                OutFrame f = s.outQueue.poll(1, TimeUnit.SECONDS);
                if (f == null || s.closed) continue;
 // Encrypt under keyLock (closeSessionQuiet zeroizes
 // keys under the same lock); write OUTSIDE it so a
 // peer that stops reading cannot block the reader's
 // decrypt or teardown behind a stuck socket write.
                byte[] payload;
                synchronized (s.keyLock) {
                    if (s.closed) continue;
                    if (s.hardened) {
                        if (s.sendKey == null) continue;
                        long seq = s.sendSeq.getAndIncrement();
                        if (seq < 0) throw new IllegalStateException("seq exhausted");
                        payload = Crypto.encryptV1(
                                s.sendKey, s.sendDir, seq, f.plain);
                    } else {
                        if (s.key == null) continue;
                        payload = Crypto.encrypt(s.key, f.plain);
 // Record BEFORE writing: a reflection can only
 // arrive after the peer sees the frame.
                        if (legacyHashAdd(s.legacySentHashes, frameHash(payload)) < 0) throw new IllegalStateException("legacy replay window full");
                    }
                }
                Protocol.writeFrame(s.out, payload);
                s.lastWriteAt = System.currentTimeMillis();
                if (f.plain.length > 0 && f.plain[0] == 'V') {
                    webcamWrittenFrames++;
                    webcamWrittenBytes += f.plain.length - 1;
                }
            }
        } catch (Throwable e) {
            if (!s.closed) {
                addLog("فشل الكتابة للكمبيوتر: " + friendlyError(
                        e instanceof Exception ? (Exception) e
                                : new Exception(String.valueOf(e))));
                closeSession(s, "انقطع الاتصال", true);
            }
        }
    }

    /** Non-blocking enqueue. Droppable frames shed under load; important
     *  frames first evict queued droppable ones. Never closes the session. */
    private boolean enqueueFrame(Session s, byte[] plain, boolean droppable) {
        if (s == null || s.closed || s.closing || plain == null) return false;
 // Encrypted frame overhead: legacy 12 nonce + 16 tag = 28;
 // hardened adds seq(8)+kind(1) = 37. Must fit MAX_FRAME.
 // Dropping here (with a log) beats sending a frame the peer must
 // reject, which would kill the session.
        if (plain.length > Protocol.MAX_FRAME - (s.hardened ? 37 : 28)) {
            long now0 = System.currentTimeMillis();
            if (now0 - lastQueueDropLogAt > 5000) {
                lastQueueDropLogAt = now0;
                addLog("رسالة أكبر من حد الإطار — ما اتبعتتش بدل ما نقطع الاتصال");
            }
            return false;
        }
        if (s.outQueue.offer(new OutFrame(plain, droppable))) return true;
        if (droppable) return false; // shed touchpad/webcam/ping under load
 // Make room by dropping queued droppable frames, then retry once.
        s.outQueue.removeIf(f -> f.droppable);
        if (s.outQueue.offer(new OutFrame(plain, false))) return true;
        long now = System.currentTimeMillis();
        if (now - lastQueueDropLogAt > 5000) {
            lastQueueDropLogAt = now;
            addLog("صف الإرسال مليان — أجلنا رسالة بدل ما نقطع الاتصال");
        }
        return false;
    }

    /** Blocking enqueue for file chunks (producer thread only): applies
     *  backpressure instead of buffering a whole file in memory.
     *  Wakes up immediately when the user cancels this transfer. */
    private boolean enqueueChunkBlocking(Session s, Outgoing o, byte[] plain) {
        while (running && !s.closed && !o.cancelled) {
            try {
                if (s.outQueue.offer(new OutFrame(plain, false), 500,
                        TimeUnit.MILLISECONDS)) {
                    return true;
                }
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                return false;
            }
        }
        return false;
    }

    private void sendJson(Session s, JSONObject msg) {
        enqueueFrame(s, Protocol.jsonPlain(msg), false);
    }

    private boolean sendJsonDroppable(JSONObject msg) {
        Session s = session;
        if (s == null || s.closed) return false;
        return enqueueFrame(s, Protocol.jsonPlain(msg), true);
    }

    private boolean sendJsonSafe(JSONObject msg) {
        Session s = session;
        if (s == null || s.closed) { addLog("مفيش اتصال — اقترن بجهاز الأول"); return false; }
 // Enqueue only: a full queue or a shed frame must never tear the
 // session down (that was the touchpad disconnect bug).
        return enqueueFrame(s, Protocol.jsonPlain(msg), false);
    }

    private void pingLoop() {
        while (running) {
            try { Thread.sleep(20000); } catch (InterruptedException e) { return; }
            try { sweepTransfers(); } catch (Exception ignored) {}
            // Media catch-up: if a state was shed or the PC tab opened
            // late, the current track re-publishes within 20s instead
            // of staying blank until the track changes.
            try {
                if (mediaHub != null && isPairedSession()) {
                    mediaHub.refresh();
                    mediaHub.publishForce();
                }
            } catch (Exception ignored) {}
            Session s = session;
 // Writer-stall watchdog: a peer that keeps sending pings
 // (inbound fresh) but never reads would block the writer in
 // socket write forever, queue full, wake lock held.
            if (s != null && s.established && !s.closed
                    && !s.outQueue.isEmpty()
                    && System.currentTimeMillis() - s.lastWriteAt > 60_000) {
                addLog("الجهاز مش بيقرأ اللي بنبعته من دقيقة — هنعيد الاتصال");
                closeSession(s, "انقطع الاتصال", !s.guest);
                continue;
            }
            if (s != null && s.established && !s.closed) {
 // Half-open socket (PC vanished without RST): no inbound
 // frame for 2 minutes despite pings => drop. Paired
 // sessions reconnect; guest sessions just end (they used
 // to be exempt and could hold the phone forever).
                if (System.currentTimeMillis() - s.lastInboundAt > 120_000) {
                    addLog(s.guest
                            ? "جلسة الضيف سكتت دقيقتين — قفلناها"
                            : "الكمبيوتر مش بيرد من دقيقتين — هنعيد الاتصال");
                    closeSession(s, "انقطع الاتصال", !s.guest);
                    continue;
                }
                try {
                    enqueueFrame(s, Protocol.jsonPlain(
                            new JSONObject().put("type", "ping")), true);
                } catch (Exception ignored) {}
            }
        }
    }

 // ---- receiving ----------------------------------------------------------
    /** Byte token bucket checked on length header before allocation. */
    private void awaitFrameBytes(Session s, int len) throws Exception {
        final double capacity = 32.0 * 1024 * 1024;
        final double rate = 16.0 * 1024 * 1024;
        while (true) {
            long now = System.nanoTime();
            double elapsed = (now - s.frameByteTokenAt) / 1_000_000_000.0;
            s.frameByteTokenAt = now;
            s.frameByteTokens = Math.min(capacity, s.frameByteTokens + elapsed * rate);
            if (s.frameByteTokens >= len) {
                s.frameByteTokens -= len;
                return;
            }
            long sleepMs = Math.max(1, (long) Math.ceil((len - s.frameByteTokens) / rate * 1000.0));
            Thread.sleep(Math.min(sleepMs, 1000));
            if (s.closed) throw new java.io.IOException("session closed");
        }
    }

    private void readerLoop(Session s) throws Exception {
        while (running && !s.closed) {
 // Frame/decrypt errors are fatal to this session (stream is
 // desynchronized); a bad MESSAGE is not — see below.
            int frameLen = s.in.readInt();
            if (frameLen <= 0 || frameLen > Protocol.MAX_FRAME) {
                throw new java.io.IOException("bad frame length " + frameLen);
            }
            awaitFrameBytes(s, frameLen);
            byte[] payload = new byte[frameLen];
            s.in.readFully(payload);
 // Bound decrypt work before doing it: legit peak is ~500
 // chunk frames/s at gigabit + JSON/video; 2000/s is ample.
 // Excess frames drop (hardened seq gaps are allowed).
            if (!s.frameWindow.allow(2000, 1000)) continue;
            byte[] plain;
            if (s.hardened) {
                try {
                    Crypto.V1Frame vf;
                    synchronized (s.keyLock) {
                        vf = Crypto.decryptV1(
                                s.recvKey, s.recvDir, payload, s.highestRecvSeq);
                    }
 // Advance only after authentication: a forged huge
 // seq must not poison the replay window.
                    s.highestRecvSeq = vf.seq;
                    s.replayStrikes = 0;
                    plain = vf.plain;
                } catch (Crypto.ReplayException replay) {
 // Replayed/reflected frame: drop it, keep the session,
 // but a flood of replays is an attack, not a glitch.
                    if (++s.replayStrikes >= 10) {
                        addLog("إطارات معادة كتير من " + s.peerName
                                + " — قفلنا الاتصال");
                        closeSession(s, "إطارات معادة", false);
                        return;
                    }
                    continue;
                }
            } else {
 // Legacy single-key: reject reflections of our own
 // frames and replays of already-seen frames BEFORE
 // decrypt/proof. A spoofed trusted hello previously
 // reflected our pair_confirm back and counted as proof.
                long hash = frameHash(payload);
                synchronized (s.legacySentHashes) {
                    if (s.legacySentHashes.contains(hash)) continue;
                }
                int legacyAdd = legacyHashAdd(s.legacyRecvHashes, hash);
                if (legacyAdd == 0) continue;
                if (legacyAdd < 0) {
                    addLog("جلسة قديمة طولت بزيادة — هنعيد الاتصال بمفاتيح جديدة");
                    closeSession(s, "انقطع الاتصال", s.trusted);
                    return;
                }
                synchronized (s.keyLock) {
                    plain = Crypto.decrypt(s.key, payload);
                }
            }
 // Empty plaintext is neither activity nor proof (a replayed
 // empty frame must not keep a dead session "alive").
            if (plain.length == 0) continue;
            s.lastInboundAt = System.currentTimeMillis();
 // A stale/replaced session must never dispatch: only the
 // current session's frames act on the phone. A closing
 // session (graceful reject/unpair flushing) dispatches
 // nothing either, but keeps reading until teardown.
            if (session != s) return;
            if (s.closing) continue;
            if (!s.proofReceived) {
 // First valid encrypted frame = proof of private-key
 // possession. Deferred trusted establishment fires now.
                s.proofReceived = true;
                if (s.hardened && s.trusted && !s.guest && !s.peerGuest) {
                    pinEph(s);
                }
                if (s.established && s.trusted && !s.guest && !s.peerGuest) {
                    onEstablished(s);
                }
            }
            try {
                if (plain[0] == 'J') {
                    if (!Protocol.jsonDepthOk(plain, 1, plain.length - 1)) {
                        addLog("تجاهلنا رسالة JSON متداخلة بزيادة من " + s.peerName);
                        continue;
                    }
 // Message flood: drop excess, keep the session.
 // 300/s is far above legitimate bursts (notification
 // resend, sync offers, media state).
                    if (!s.msgWindow.allow(300, 1000)) {
                        long now = System.currentTimeMillis();
                        if (now - lastFloodLogAt > 5000) {
                            lastFloodLogAt = now;
                            addLog("رسائل كتير بسرعة من " + s.peerName
                                    + " — بنتجاهل الزيادة ونكمل الاتصال");
                        }
                        continue;
                    }
                    JSONObject msg = new JSONObject(
                            new String(plain, 1, plain.length - 1, StandardCharsets.UTF_8));
                    handleMessage(s, msg);
                } else if (plain[0] == 'C') {
                    handleChunk(s, plain);
                } else if (plain[0] == 'V') {
 // laptop-camera JPEG frame -> phone preview.
 // Legit is <=30fps; cap well above that.
                    if (s.videoWindow.allow(90, 1000)) onPcCamFrame(plain);
                }
 // Unknown frame kinds are ignored, never fatal.
            } catch (Exception e) {
 // One bad message/handler bug must not kill the session.
                addLog("تجاهلنا رسالة فيها مشكلة من " + s.peerName
                        + " وكملنا الاتصال: " + e.getMessage());
            } catch (Throwable t) {
 // Errors (e.g. StackOverflow from hostile JSON that slipped
 // the depth guard) end this session cleanly instead of
 // killing the reader thread and leaving a zombie session.
                addLog("قفلنا الاتصال مع " + s.peerName
                        + " بعد رسالة تسببت في خطأ داخلي");
                closeSession(s, "انقطع الاتصال", s.trusted && !s.guest);
                return;
            }
        }
    }

    private void handleMessage(Session s, JSONObject msg) throws Exception {
        String rawType = strictString(msg, "type");
        String type = rawType == null ? "" : rawType;
        if (type.length() > 64) type = type.substring(0, 64);
        if (!s.established) {
            switch (type) {
                case "pair_confirm": {
                    if (s.peerConfirmed) return; // idempotent; no log/notify spam
                    String sas = strictString(msg, "sas");
                    boolean sasOk = sas != null && sas.length() == 6
                            && s.sas != null
                            && java.security.MessageDigest.isEqual(
                                    s.sas.getBytes(StandardCharsets.UTF_8),
                                    sas.getBytes(StandardCharsets.UTF_8));
                    if (!sasOk) {
                        addLog("رمز إقران غلط من " + s.peerName + " — قطعنا الاتصال");
                        sendJson(s, new JSONObject().put("type", "pair_result")
                                .put("accepted", false).put("reason", "رمز غير مطابق"));
                        gracefulClose(s, "رمز إقران غير مطابق");
                        return;
                    }
                    s.peerConfirmed = true;
                    addLog(s.peerName + " أكد رمز الإقران");
                    if (s.localConfirmed) {
                        s.established = true;
                        sendJson(s, new JSONObject().put("type", "pair_result")
                                .put("accepted", true));
                        pairingStatus = "تم الإقران مع " + s.peerName + " ✓";
                        addLog(pairingStatus);
                        onEstablished(s);
                    } else {
                        pairingStatus = s.peerName
                                + " أكد الرمز من عنده ✓ — دورك: دوس "
                                + "«الرمز متطابق، اقترن» لو نفس الرمز عندك.";
                        notifyPairing(s);
                    }
                    notifyListener();
                    return;
                }
                case "pair_result": {
                    Object acc = msg.opt("accepted");
                    if (acc instanceof Boolean && (Boolean) acc) {
                        // The peer approved on its side. When the phone
                        // initiated, the laptop sends no pair_confirm —
                        // this result (sent after our confirm reached
                        // it) IS its confirmation. Discarding it because
                        // peerConfirmed was never set deadlocked every
                        // laptop-first pairing. It still never suffices
                        // alone: local SAS confirmation is required, and
                        // if it arrives first we remember it and prompt.
                        s.peerResultAccepted = true;
                        if (Protocol.pairingComplete(s.localConfirmed,
                                s.peerConfirmed, s.peerResultAccepted)) {
                            s.peerConfirmed = true;
                            s.established = true;
                            pairingStatus = "تم الإقران مع " + s.peerName + " ✓";
                            addLog(pairingStatus);
                            onEstablished(s);
                        } else {
                            pairingStatus = s.peerName
                                    + " أكد الإقران من عنده ✓ — دورك: دوس "
                                    + "«الرمز متطابق، اقترن» لو نفس الرمز عندك.";
                            addLog(s.peerName + " أكد الإقران — مستنيين تأكيدك");
                            notifyPairing(s);
                        }
                    } else {
                        addLog(s.peerName + " رفض الإقران"
                                + (strictString(msg, "reason") != null
                                        ? ": " + cleanPeerString(
                                                strictString(msg, "reason"), 200, "")
                                        : ""));
                        closeSession(s, "رفض الإقران من الطرف التاني", false);
                    }
                    notifyListener();
                    return;
                }
                case "ping":
                    if (s.pingWindow.allow(5, 1000)) {
                        enqueueFrame(s, Protocol.jsonPlain(
                                new JSONObject().put("type", "pong")), true);
                    }
                    return;
                default: {
                    long now = System.currentTimeMillis();
                    if (now - lastUnknownLogAt > 5000) {
                        lastUnknownLogAt = now;
                        addLog("تجاهلنا رسالة " + type + " قبل اكتمال الإقران");
                    }
                    return;
                }
            }
        }

        // Removed in round 3 (deny stubs for old peers): guest,
        // storage browsing, tray, DND sync, call banner, receive-side
        // sync and recent-photos pull. Explicitly ignored, never acted on.
        switch (type) {
            case "sync_want": {
                if (syncManager != null) {
                    JSONArray paths = msg.optJSONArray("paths");
                    if (paths == null) paths = new JSONArray();
                    if (paths.length() > 2000) {
                        JSONArray capped = new JSONArray();
                        for (int i = 0; i < 2000; i++) capped.put(paths.opt(i));
                        paths = capped;
                    }
                    String fid = strictString(msg, "folderId");
                    syncManager.onSyncWant(
                            fid == null ? "" : fid.substring(0,
                                    Math.min(fid.length(), MAX_ID_CHARS)), paths);
                }
                break;
            }
            case "webcam_start": {
                if (!s.webcamWindow.allow(30, 60_000)) break;
                String dir = strictString(msg, "direction");
                if (dir == null) dir = "phone"; // pre-v0.5 peers omit it
                if (!"pc".equals(dir) && !"phone".equals(dir)) break;
                if ("pc".equals(dir)) {
 // Unsolicited PC-camera push is refused: frames are accepted
 // only after the user taps «شغّل كاميرا اللاب» on this phone
 // (requestPcCamera sets pcCamRequested locally).
                    if (!pcCamRequested) {
                        addLog("تجاهلنا بث كاميرا لاب ما طلبناهوش من الموبايل");
                        break;
                    }
                    pcCamStatus = "اللاب بيجهّز كاميرته…";
                    notifyListener();
                    break;
                }
                if (!store.pcStartPhoneCameraEnabled()) {
                    addLog("الكمبيوتر طلب تشغيل كاميرا الموبايل — مرفوض، "
                            + "السماح مقفول من مركز الأمان");
                    try {
                        sendJson(s, new JSONObject()
                                .put("type", "webcam_stopped")
                                .put("direction", "phone")
                                .put("reason", "تشغيل كاميرا الموبايل من الكمبيوتر "
                                        + "مقفول من مركز الأمان في التطبيق"));
                    } catch (Exception ignored) {}
                    break;
                }
                int w = (int) clampLong(msg.optInt("width", 1280), 160, 1920);
                int h = (int) clampLong(msg.optInt("height", 720), 120, 1080);
                int fps = (int) clampLong(msg.optInt("fps", 15), 1, 30);
                long nowW = System.currentTimeMillis();
                if (webcam != null && !webcam.busy()
                        && nowW - lastWebcamToggleAt < 1000) break;
                lastWebcamToggleAt = nowW;
                if (webcam != null && !webcam.busy()) {
                    webcamWrittenFrames = 0;
                    webcamWrittenBytes = 0;
                    addLog(s.peerName + " طلب تشغيل الويب كام (" + w + "×" + h
                            + "، " + fps + " إطار/ثانية)");
                }
 // Duplicate starts are ignored + re-acked inside start().
                if (webcam != null) webcam.start(w, h, fps);
                break;
            }
            case "webcam_started": {
                String dir = strictString(msg, "direction");
                if (dir == null) dir = "";
                if (("pc".equals(dir) && pcCamRequested) || (dir.isEmpty() && pcCamRequested)) {
                    pcCamActive = true;
                    int w = (int) clampLong(msg.optInt("width", 0), 0, 7680);
                    int h = (int) clampLong(msg.optInt("height", 0), 0, 4320);
                    if (w > 0) pcCamWidth = w;
                    if (h > 0) pcCamHeight = h;
                    pcCamStatus = "اللاب أكد إن كاميرته شغالة"
                            + (w > 0 ? " (" + w + "×" + h + ")" : "")
                            + " — مستنيين أول إطار…";
                    addLog(pcCamStatus);
                    notifyListener();
                } else if ("phone".equals(dir) && pcCamRequested && !pcCamActive) {
 // Old PC build ignored direction:"pc" and started OUR
 // camera instead. Stop it and say exactly why.
                    stopWebcam("وقفنا كاميرا الموبايل — اللاب فهم الطلب غلط");
                    pcCamRequested = false;
                    pcCamStatus = "نسخة اللاب قديمة: فهمت طلب كاميرا اللاب على إنه "
                            + "تشغيل كاميرا الموبايل. حدّث دجن لينك على اللاب "
                            + "لـ 0.5.0 وبعدين جرّب تاني.";
                    addLog(pcCamStatus);
                    notifyListener();
                }
                break;
            }
            case "webcam_stopped": {
                String dir = strictString(msg, "direction");
                if (dir == null) dir = "";
                String reason = cleanPeerString(
                        strictString(msg, "reason") != null
                                ? strictString(msg, "reason")
                                : strictString(msg, "error") != null
                                        ? strictString(msg, "error")
                                        : strictString(msg, "message"),
                        300, "");
                if ("pc".equals(dir) || (dir.isEmpty() && pcCamRequested)) {
                    boolean neverFlowed = pcCamFramesReceived == 0;
                    pcCamRequested = false;
                    pcCamActive = false;
                    pcCamPendingJpeg = null;
                    pcCamStatus = !reason.isEmpty()
                            ? "كاميرا اللاب وقفت: " + reason
                            : neverFlowed
                                ? "اللاب وقف الكاميرا قبل ما يوصل أي إطار. "
                                    + "غالباً مفيش كاميرا على اللاب، أو الكاميرا "
                                    + "مستخدمة في برنامج تاني، أو ويندوز مانعها "
                                    + "(الإعدادات ← الخصوصية والأمان ← الكاميرا ← "
                                    + "اسمح للتطبيقات). صلّح السبب واضغط «شغّل "
                                    + "كاميرا اللاب» تاني."
                                : "كاميرا اللاب وقفت من ناحية اللاب";
                    addLog(pcCamStatus);
                    notifyListener();
                }
                break;
            }
            case "webcam_stop": {
                if (!s.webcamWindow.allow(30, 60_000)) break;
                String dir = strictString(msg, "direction");
                if (dir == null) dir = "phone";
                if ("pc".equals(dir)) {
                    stopPcCamera("اللاب وقف بث كاميرته", false);
                } else if ("phone".equals(dir)) {
                    stopWebcam("الكمبيوتر وقف الويب كام");
                }
                break;
            }
            case "pair_confirm": {
 // Trusted reconnect: acknowledge (rate-limited).
                String sas = strictString(msg, "sas");
                if (sas != null && sas.length() == 6 && s.sas != null
                        && java.security.MessageDigest.isEqual(
                                s.sas.getBytes(StandardCharsets.UTF_8),
                                sas.getBytes(StandardCharsets.UTF_8))
                        && s.pingWindow.allow(5, 1000)) {
                    sendJson(s, new JSONObject().put("type", "pair_result").put("accepted", true));
                }
                break;
            }
            case "pair_result":
                break;
            case "unpair": {
 // PC unpaired us: mirror it — clear trust + last peer so
 // the next connect is a fresh SAS pairing, no dead end.
                synchronized (sessionLock) {
                    store.removeTrusted(s.peerId);
                    if (s.peerId.equals(store.lastPeerId())) store.clearLastPeer();
                }
                s.trusted = false;
                purgeTransfersForPeer(s.peerId);
                connectStatus = s.peerName
                        + " لغى الإقران من عنده — تقدر تقترن تاني أي وقت";
                addLog(connectStatus);
                cancelReconnect(true);
                closeSession(s, "اتلغى الإقران من الطرف التاني", false);
                notifyListener();
                break;
            }
            case "status": {
 // Throttled: status at message rate previously churned
 // the persisted log (disk write per frame).
                long nowSt = System.currentTimeMillis();
                if (nowSt - lastStatusLogAt > 10_000) {
                    lastStatusLogAt = nowSt;
                    addLog("حالة " + s.peerName + ": بطارية "
                            + clampLong(msg.optInt("battery", -1), -1, 100)
                            + "%" + (msg.optBoolean("charging") ? " (بيشحن)" : ""));
                }
                break;
            }
            case "text": {
                if (!s.contentWindow.allow(120, 60_000)
                        || !globalContentWindow.allow(240, 60_000)) break;
                String body = strictString(msg, "body");
                if (body == null || body.length() > MAX_TEXT_CHARS) {
                    addLog("تجاهلنا رسالة نصية غير صالحة أو طويلة بزيادة من " + s.peerName);
                    break;
                }
                if (strictTrue(msg, "open") && isSafeHttpUrl(body.trim())) {
                    handleIncomingLink(s, body.trim(), true);
                    break;
                }
                store.addClipboard(body, s.peerName);
                addLog("رسالة من " + s.peerName + " (" + body.length() + " حرف)");
                notifyAlert("رسالة من " + s.peerName, body);
                notifyListener();
                break;
            }
            case "link":
            case "link_open": {
                if (!s.contentWindow.allow(120, 60_000)
                        || !globalContentWindow.allow(240, 60_000)) break;
                String url = strictString(msg, "url");
                if (url == null || url.length() > MAX_LINK_CHARS
                        || !isSafeHttpUrl(url)) {
                    addLog("رفضنا رابط غير آمن من " + s.peerName);
                    break;
                }
                boolean direct = "link_open".equals(type)
                        || strictTrue(msg, "open");
                handleIncomingLink(s, url, direct);
                break;
            }
            case "clipboard": {
                if (!s.contentWindow.allow(120, 60_000)
                        || !globalContentWindow.allow(240, 60_000)) break;
                if (!store.clipboardSyncEnabled()) {
                    addLog("وصلت حافظة من " + s.peerName
                            + " بس مزامنة الحافظة مقفولة من مركز الأمان — تجاهلناها");
                    break;
                }
                String body = strictString(msg, "body");
                if (body == null || body.length() > MAX_CLIPBOARD_CHARS) {
                    addLog("تجاهلنا حافظة غير صالحة أو طويلة بزيادة من " + s.peerName);
                    break;
                }
                setClipboard(body);
                Store.ClipItem item = store.addClipboard(body, s.peerName);
                addLog("حافظة من " + s.peerName + " (" + body.length() + " حرف)"
                        + (item != null && item.expiresAt > 0
                                ? " (كود — هيتمسح من السجل بعد 60 ثانية)" : ""));
                if (item != null && item.expiresAt > 0) {
                    main.postDelayed(this::notifyListener, 61_000);
                }
                notifyListener();
                break;
            }
            case "ring":
                if (ringing) break;
                if (System.currentTimeMillis() - lastRingAt < 5000) break;
                lastRingAt = System.currentTimeMillis();
                startRing(s.peerName);
                break;
            case "file_offer":
                handleFileOffer(s, msg);
                break;
            case "transfer_cancel": {
 // Peer cancelled a send to us: discard the partial so it
 // never resurrects as a resumable file.
                String cancelId = strictString(msg, "transferId");
                if (cancelId == null || cancelId.length() > MAX_ID_CHARS) break;
                Incoming incPeek = incoming.get(cancelId);
                if (incPeek != null && incPeek.offer != null
                        && !s.boundPeer().equals(incPeek.offer.boundPeer)) {
                    break; // another peer's transfer: not yours to cancel
                }
                Offer pendingPeek = pendingOffers.get(cancelId);
                if (pendingPeek != null
                        && !s.boundPeer().equals(pendingPeek.boundPeer)) {
                    break;
                }
                Offer pending = pendingOffers.remove(cancelId);
                Incoming inc = incoming.remove(cancelId);
                if (pending == null && inc == null) break;
                String cancelledName = pending != null ? pending.name
                        : inc != null && inc.offer != null ? inc.offer.name : "ملف";
                if (inc != null) {
                    synchronized (inc) {
                        inc.cancelled = true;
                        inc.done = true;
                        inc.accepted = false;
                        try { if (inc.raf != null) inc.raf.close(); }
                        catch (Exception ignored) {}
                        inc.raf = null;
                    }
                    if (inc.partFile != null) inc.partFile.delete();
                    if (inc.metaFile != null) inc.metaFile.delete();
                }
                transferStatus = "ألغى " + s.peerName + " إرسال "
                        + cancelledName + " — رمينا الجزء الناقص";
                transferProgress = -1;
                addLog(transferStatus);
                notifyListener();
                break;
            }
            case "file_accept": {
                String acceptId = strictString(msg, "transferId");
                Outgoing o = acceptId == null ? null : outgoing.get(acceptId);
                if (o != null && !s.boundPeer().equals(o.boundPeer)) o = null;
                if (o != null && !o.started && !o.cancelled) {
                    o.started = true;
                    long offset = Math.max(0, Math.min(msg.optLong("offset"), o.size));
                    final Outgoing accepted = o;
                    execTask(() -> streamFile(s, accepted, offset));
                }
                break;
            }
            case "file_reject": {
                String rejectId = strictString(msg, "transferId");
                Outgoing o = rejectId == null ? null : outgoing.get(rejectId);
                if (o != null && s.boundPeer().equals(o.boundPeer)) {
                    outgoing.remove(rejectId);
                    o.cancelled = true; // stop an in-flight stream too
                } else {
                    o = null;
                }
                if (o != null && "sync".equals(o.kind) && syncManager != null) {
                    syncManager.onSyncFileSettled(false);
                }
                if (o != null) {
                    transferStatus = "اترفض إرسال " + o.name
                            + (strictString(msg, "reason") != null
                                    ? ": " + cleanPeerString(
                                            strictString(msg, "reason"), 200, "")
                                    : "");
                    transferProgress = -1;
                    addLog(transferStatus);
                    notifyListener();
                }
                break;
            }
            case "file_done": {
                String doneId = strictString(msg, "transferId");
                if (doneId != null && doneId.length() <= MAX_ID_CHARS) {
                    finishIncoming(s, doneId);
                }
                break;
            }
            case "file_ack": {
                String ackId = strictString(msg, "transferId");
                Outgoing o = ackId == null ? null : outgoing.get(ackId);
                if (o != null && s.boundPeer().equals(o.boundPeer)) {
                    outgoing.remove(ackId);
                    o.cancelled = true; // early ack: stop streaming
                } else {
                    o = null;
                }
                if (o != null && "sync".equals(o.kind) && syncManager != null) {
                    syncManager.onSyncFileSettled(msg.optBoolean("ok"));
                }
                if (o != null) {
                    transferStatus = msg.optBoolean("ok")
                            ? "وصل " + o.name + " ✓ (" + Protocol.humanBytes(o.size) + ")"
                            : "فشل تأكيد وصول " + o.name + ": "
                                    + cleanPeerString(strictString(msg, "error"), 200, "");
                    transferProgress = msg.optBoolean("ok") ? 100 : -1;
                    addLog(transferStatus);
                    notifyListener();
                }
                break;
            }
            case "notification_posted":
            case "notification_removed":
            case "remote_input":
 // Phone -> PC vocabulary; receiving it is meaningless.
 // Ignore silently instead of logging every frame
 // (remote_input at 100/s would flood the persisted log).
                break;
            default: {
                long now = System.currentTimeMillis();
                if (now - lastUnknownLogAt > 5000) {
                    lastUnknownLogAt = now;
                    addLog("رسالة غير معروفة: " + type);
                }
                break;
            }
        }
    }

    private static boolean strictTrue(JSONObject msg, String key) {
        Object v = msg.opt(key);
        return v instanceof Boolean && (Boolean) v;
    }

    /** «افتح كرابط هناك»: the owner explicitly wants the link to OPEN
     *  on the phone, not sit in clipboard history. Direct open is a
     *  trusted-device power only (established + trusted + key proof +
     *  hardened non-legacy session + user toggle, rate-limited);
     *  anything else is refused or falls back to clipboard+notification
     *  where the user can tap it themselves. */
    private void handleIncomingLink(Session s, String url, boolean direct) {
        if (!direct) {
            store.addClipboard(url, s.peerName);
            addLog("رابط من " + s.peerName + " — محفوظ في سجل الحافظة");
            notifyAlert("رابط من " + s.peerName, url);
            notifyListener();
            return;
        }
        String refusal = Protocol.linkOpenRefusal(
                s.trusted, s.established, s.proofReceived, s.hardened,
                s.legacyPeer, s.guest, s.peerGuest, store.linkOpenEnabled());
        if (refusal != null) {
            store.addClipboard(url, s.peerName);
            addLog("ما فتحناش الرابط مباشرة من " + s.peerName + ": " + refusal
                    + " — حفظناه في سجل الحافظة");
            notifyLinkOpen(s.peerName, url);
            toast("رابط من " + s.peerName + " ما اتفتحش مباشرة: " + refusal
                    + " — دوس على الإشعار لفتحه");
            notifyListener();
            return;
        }
        if (!s.linkOpenWindow.allow(10, 60_000)
                || !globalLinkOpenWindow.allow(20, 60_000)) {
            store.addClipboard(url, s.peerName);
            addLog("روابط كتير بسرعة من " + s.peerName
                    + " — حفظنا الرابط في الحافظة بدل فتحه");
            notifyLinkOpen(s.peerName, url);
            notifyListener();
            return;
        }
        store.addClipboard(url, s.peerName);
        String host = Uri.parse(url).getHost();
        // ROOT CAUSE of "link_open does nothing" on MIUI: startActivity
        // from a background Service is silently blocked by Android's
        // background-activity-launch rules (MIUI is stricter still and
        // wants its own pop-up permission) — no exception, no browser,
        // and our log claimed success. So: post a heads-up/full-screen
        // notification whose tap/action opens the browser (a user tap
        // is never BAL-blocked), AND attempt the direct launch. One of
        // the two always lands; neither fails silently.
        boolean fsi = notifyLinkOpen(s.peerName, url);
        main.post(() -> {
            try {
                Intent view = new Intent(Intent.ACTION_VIEW, Uri.parse(url));
                view.addCategory(Intent.CATEGORY_BROWSABLE);
                view.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
                startActivity(view);
                addLog("طلبنا فتح رابط من " + s.peerName + " مباشرة ("
                        + (host == null ? "رابط" : host) + ")"
                        + (fsi ? " + إشعار ملء شاشة"
                                : " + إشعار ظاهر فوق — لو المتصفح ما فتحش لوحده دوس «افتح الرابط»"));
            } catch (Exception e) {
                addLog("الفتح المباشر اترفض (" + e.getMessage()
                        + ") — دوس «افتح الرابط» في الإشعار، والرابط محفوظ في الحافظة");
                toast("ما عرفناش نفتح الرابط لوحده — دوس «افتح الرابط» في الإشعار");
            }
            notifyListener();
        });
    }

    private void toast(String text) {
        main.post(() -> {
            try {
                android.widget.Toast.makeText(this, text,
                        android.widget.Toast.LENGTH_LONG).show();
            } catch (Exception ignored) {}
        });
    }

    /** Heads-up notification that opens the link on tap/action, with a
     *  full-screen intent when the system allows it. This is the
     *  guaranteed path when background activity launch is blocked.
     *  Returns whether full-screen intent was attached. */
    private boolean notifyLinkOpen(String peerName, String url) {
        NotificationManager nm = (NotificationManager)
                getSystemService(Context.NOTIFICATION_SERVICE);
        if (nm == null) return false;
        Intent view = new Intent(Intent.ACTION_VIEW, Uri.parse(url));
        view.addCategory(Intent.CATEGORY_BROWSABLE);
        view.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
        int code = 7000 + (int) (System.currentTimeMillis() % 20000);
        PendingIntent open = PendingIntent.getActivity(this, code, view,
                PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE);
        String host = Uri.parse(url).getHost();
        Notification.Builder b = new Notification.Builder(this, CH_ALERT)
                .setVisibility(Notification.VISIBILITY_PRIVATE)
                .setSmallIcon(R.drawable.ic_tile)
                .setContentTitle("رابط من " + peerName)
                .setContentText(host == null ? url : host)
                .setStyle(new Notification.BigTextStyle().bigText(url))
                .setAutoCancel(true)
                .setContentIntent(open)
                .addAction(new Notification.Action.Builder(
                        R.drawable.ic_tile, "افتح الرابط", open).build());
        boolean fsi = false;
        try {
            if (Build.VERSION.SDK_INT < 34 || nm.canUseFullScreenIntent()) {
                b.setFullScreenIntent(open, true);
                fsi = true;
            }
        } catch (Exception ignored) {}
        nm.notify(code, b.build());
        return fsi;
    }

    private static boolean isSafeHttpUrl(String url) {
        return Protocol.isSafeHttpUrl(url);
    }

    private void setClipboard(String body) {
        main.post(() -> {
            ClipboardManager cm = (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
            if (cm != null) {
                ClipData clip = ClipData.newPlainText("Djn Link", body);
                if (Build.VERSION.SDK_INT >= 33) {
                    android.os.PersistableBundle extras =
                            new android.os.PersistableBundle();
                    extras.putBoolean("android.content.extra.IS_SENSITIVE", true);
                    clip.getDescription().setExtras(extras);
                }
                cm.setPrimaryClip(clip);
                // Auto-clear after 60s if it is still our clip, so a
                // PC-sent password/OTP does not linger on the system
                // clipboard (and its preview) indefinitely.
                main.postDelayed(() -> {
                    try {
                        ClipData cur = cm.getPrimaryClip();
                        if (cur != null && cur.getItemCount() > 0
                                && body.equals(String.valueOf(
                                        cur.getItemAt(0).getText()))) {
                            cm.setPrimaryClip(ClipData.newPlainText(
                                    "Djn Link", ""));
                        }
                    } catch (Exception ignored) {}
                }, 60_000);
            }
        });
    }

 // ---- sending API (called from UI) ---------------------------------------
    private boolean guardSend(boolean ignoredGuestAllowed, String what) {
        Session s = session;
        if (s == null || s.closed || s.closing) { addLog("مفيش اتصال — اقترن بجهاز الأول"); return false; }
        if (!s.established) { addLog("الإقران لسه ما كملش — أكد الرمز على الجهازين"); return false; }
        if (!s.proofReceived) {
            addLog("لسه بنتحقق من هوية الجهاز — استنى ثانية وجرّب تاني");
            return false;
        }
        return true;
    }

    private static boolean isV02Type(String type) {
        switch (type) {
            case "notification_posted":
            case "notification_removed":
            case "notification_reply":
            case "notification_dismiss":
            case "media_state":
            case "media_control":
            case "remote_input":
                return true;
            default:
                return false;
        }
    }

    private static boolean isV03Type(String type) {
        switch (type) {
            case "sync_want":
            case "webcam_start":
            case "webcam_stop":
            case "webcam_started":
            case "webcam_stopped":
                return true;
            default:
                return false;
        }
    }

    static boolean isV03FileKind(String kind) {
        return "scan".equals(kind) || "sync".equals(kind);
    }

 // ---- sending API -----------------------------------------------------
    boolean sendNotificationPosted(String id, String pkg, String appName,
                                   String title, String body, boolean canReply, long time) {
        if (!isPairedSession()) return false;
        try {
            JSONObject m = msg("notification_posted")
                    .put("id", trunc(id, 512)).put("package", trunc(pkg, 256))
                    .put("appName", trunc(appName, 256))
                    .put("title", trunc(title, 1000)).put("body", trunc(body, 8000))
                    .put("canReply", canReply).put("time", time);
            return sendJsonSafe(m);
        } catch (Exception e) {
            return false;
        }
    }

    private static String trunc(String v, int max) {
        if (v == null) return "";
        return v.length() > max ? v.substring(0, max) : v;
    }

    boolean sendNotificationRemoved(String id) {
        if (!isPairedSession()) return false;
        return sendJsonSafe(with(msg("notification_removed"), "id", id));
    }

    void sendMediaControl(String action) {
        if (!isPairedSession()) {
            addLog("تحكم ميديا الكمبيوتر محتاج جهاز مقترن ومتصل");
            return;
        }
 // Whitelist: media buttons only, never anything that could be
 // mapped to a system/lock action on the PC.
        switch (action == null ? "" : action) {
            case "play_pause": case "next": case "previous":
            case "volume_up": case "volume_down": case "mute":
                break;
            default:
                addLog("رفضنا أمر ميديا غير معروف: " + action);
                return;
        }
        sendJsonSafe(with(msg("media_control"), "action", action));
    }

    /**
     * Touchpad/keyboard input. Move/scroll deltas are coalesced and
     * flushed ~60x/s as summed events (droppable under load); clicks,
     * keys and text flush pending motion first, then send immediately.
     * Nothing here touches the socket on the caller's (UI) thread.
     */
    boolean sendRemoteInput(String kind, int dx, int dy, String button,
                            String key, String body) {
        if (!isPairedSession()) return false;
 // Hard whitelist (lock-screen bug audit): the phone can NEVER
 // send a Windows/meta/lock key or an unknown input kind, from
 // any caller, ever. Only the touchpad/keyboard UI vocabulary.
        if ("key".equals(kind)) {
            switch (key == null ? "" : key) {
                case "enter": case "backspace": case "esc": case "tab":
                case "up": case "down": case "left": case "right":
                case "ctrl+c": case "ctrl+v": case "ctrl+a": case "ctrl+z":
                    break;
                default:
                    addLog("رفضنا مفتاح تحكم غير مسموح: " + key);
                    return false;
            }
        } else if (!"move".equals(kind) && !"scroll".equals(kind)
                && !"click".equals(kind) && !"text".equals(kind)) {
            addLog("رفضنا نوع تحكم غير معروف: " + kind);
            return false;
        }
        if ("click".equals(kind) && !"left".equals(button)
                && !"middle".equals(button) && !"right".equals(button)) {
            return false;
        }
        dx = (int) clampLong(dx, -10_000, 10_000);
        dy = (int) clampLong(dy, -10_000, 10_000);
        if ("move".equals(kind) || "scroll".equals(kind)) {
            synchronized (this) {
                if ("move".equals(kind)) {
                    pendingMoveDx = (int) clampLong(
                            (long) pendingMoveDx + dx, -100_000, 100_000);
                    pendingMoveDy = (int) clampLong(
                            (long) pendingMoveDy + dy, -100_000, 100_000);
                } else {
                    pendingScroll = (int) clampLong(
                            (long) pendingScroll + dy, -100_000, 100_000);
                }
                if (!moveFlushScheduled) {
                    moveFlushScheduled = true;
                    main.postDelayed(this::flushPendingMotion, 16);
                }
            }
            return true;
        }
        flushPendingMotion();
        if (!remoteRateOk()) return false;
        try {
            JSONObject m = msg("remote_input").put("kind", kind);
            if ("click".equals(kind)) m.put("button", button == null ? "left" : button);
            if ("key".equals(kind)) m.put("key", key == null ? "" : key);
            if ("text".equals(kind)) m.put("body", trunc(body == null ? ""
                    : body.replaceAll("[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]", ""), 4000));
            return sendJsonSafe(m);
        } catch (Exception e) {
            return false;
        }
    }

    private boolean remoteRateOk() {
        long now = System.currentTimeMillis();
        synchronized (remoteWindow) {
            while (!remoteWindow.isEmpty() && now - remoteWindow.peekFirst() >= 1000) {
                remoteWindow.pollFirst();
            }
            if (remoteWindow.size() >= 100) return false;
            remoteWindow.addLast(now);
            return true;
        }
    }

    private void flushPendingMotion() {
        int dx, dy, scroll;
        synchronized (this) {
            dx = pendingMoveDx; dy = pendingMoveDy; scroll = pendingScroll;
            pendingMoveDx = pendingMoveDy = pendingScroll = 0;
            moveFlushScheduled = false;
        }
        if (!isPairedSession()) return;
        try {
            if ((dx != 0 || dy != 0) && remoteRateOk()) {
                sendJsonDroppable(msg("remote_input").put("kind", "move")
                        .put("dx", dx).put("dy", dy));
            }
            if (scroll != 0 && remoteRateOk()) {
                sendJsonDroppable(msg("remote_input").put("kind", "scroll")
                        .put("dx", 0).put("dy", scroll));
            }
        } catch (Exception ignored) {}
    }

    void sendText(String body) {
        if (body == null || body.isEmpty()) return;
        if (body.length() > MAX_TEXT_CHARS) {
            addLog("النص طويل بزيادة — الحد " + MAX_TEXT_CHARS + " حرف");
            return;
        }
        if (!guardSend(true, "النص")) return;
        if (sendJsonSafe(with(msg("text"), "body", body))) {
            store.addClipboard(body, "أنا");
            addLog("بعتنا نص (" + body.length() + " حرف)");
            notifyListener();
        }
    }

    void sendLink(String url) {
        if (!guardSend(false, "الرابط")) return;
        if (!isSafeHttpUrl(url)) {
            addLog("الرابط لازم يبدأ بـ http:// أو https:// ويكون له عنوان واضح");
            return;
        }
        if (sendJsonSafe(with(msg("link"), "url", url))) {
            store.addClipboard(url, "أنا");
            addLog("بعتنا رابط — هيظهر في سجل الحافظة هناك من غير فتح تلقائي");
            notifyListener();
        }
    }

    boolean sendClipboard(String body) {
        if (!store.clipboardSyncEnabled()) {
            addLog("مزامنة الحافظة مقفولة من مركز الأمان");
            return false;
        }
        if (body == null || body.isEmpty()) { addLog("الحافظة فاضية"); return false; }
        if (body.length() > MAX_CLIPBOARD_CHARS) {
            addLog("الحافظة طويلة بزيادة — الحد " + MAX_CLIPBOARD_CHARS + " حرف");
            return false;
        }
        if (!guardSend(false, "الحافظة")) return false;
        if (sendJsonSafe(with(msg("clipboard"), "body", body))) {
            store.addClipboard(body, "أنا");
            addLog("بعتنا الحافظة (" + body.length() + " حرف)");
            notifyListener();
            return true;
        }
        return false;
    }

    private JSONObject msg(String type) {
        try { return new JSONObject().put("type", type); }
        catch (Exception e) { throw new IllegalStateException(e); }
    }

    private JSONObject with(JSONObject m, String key, Object value) {
        try { return m.put(key, value); }
        catch (Exception e) { throw new IllegalStateException(e); }
    }

 // ---- file sending ---------------------------------------------------------
    void sendFile(Uri uri, String kind) {
        sendFileInternal(uri, null, kind, 0, null);
    }

    /** Storage download / scan capture: send a real file. */
    void sendLocalFile(File file, String kind) {
        sendFileInternal(null, file, kind, 0, null);
    }

    private void sendSyncEntryInternal(SyncManager.Entry e) {
        sendFileInternal(e.uri, e.file, "sync", 0, e.relPath);
    }

    private InputStream openOutgoing(Uri uri, File file) throws Exception {
        if (file != null) {
 // O_NOFOLLOW: sync/storage paths were validated earlier, but a
 // same-storage attacker can swap in a symlink between check
 // and open. Refuse to follow it at the actual open.
            android.system.StructStat st = android.system.Os.lstat(file.getPath());
            if (android.system.OsConstants.S_ISLNK(st.st_mode)
                    || !android.system.OsConstants.S_ISREG(st.st_mode)) {
                throw new IllegalStateException("الملف مش ملف عادي — رفضنا نبعه");
            }
            java.io.FileDescriptor fd = android.system.Os.open(file.getPath(),
                    android.system.OsConstants.O_RDONLY
                            | android.system.OsConstants.O_NOFOLLOW, 0);
            return new FileInputStream(fd);
        }
        InputStream in = getContentResolver().openInputStream(uri);
        if (in == null) throw new IllegalStateException("مش قادرين نقرأ الملف");
        return in;
    }

    private void sendFileInternal(Uri uri, File file, String kind,
                                  long expiresSeconds, String relPath) {
        sendFileInternal(uri, file, kind, expiresSeconds, relPath, null);
    }

    private void sendFileInternal(Uri uri, File file, String kind,
                                  long expiresSeconds, String relPath,
                                  Session expected) {
        if (expected != null && (session != expected
                || expected.closed || expected.closing)) {
            if ("sync".equals(kind) && syncManager != null) {
                syncManager.onSyncFileSettled(false);
            }
            return;
        }
        if (isV03FileKind(kind) && !isPairedSession()) {
            addLog("النوع ده من الملفات للأجهزة المقترنة بس");
            if ("sync".equals(kind) && syncManager != null) {
                syncManager.onSyncFileSettled(false);
            }
            return;
        }
        if (!guardSend(true, "الملف")) {
            if ("sync".equals(kind) && syncManager != null) {
                syncManager.onSyncFileSettled(false);
            }
            return;
        }
 // Cap check + registration below are atomic under outgoing:
 // concurrent UI/photo/sync senders could each pass a bare
 // size check and exceed MAX_OUTGOING together.
 // Capture the intended session: hashing is async, and the offer
 // must never land on a different peer that connected meanwhile.
        final Session target = expected != null ? expected : session;
 // Register BEFORE hashing so the send is visible + cancellable
 // from the first moment, not only after the offer goes out.
        Outgoing o = new Outgoing();
        o.boundPeer = target == null ? "" : target.boundPeer();
        o.transferId = UUID.randomUUID().toString();
        o.uri = uri; o.file = file; o.kind = kind;
        o.relPath = relPath; o.expiresSeconds = expiresSeconds;
        // queryName() is a provider IPC: never on the caller (UI)
        // thread. Placeholder until the background task resolves it.
        o.name = file != null
                ? Protocol.sanitizeFileName(file.getName()) : "ملف";
        synchronized (outgoing) {
            if (outgoing.size() >= MAX_OUTGOING) {
                addLog("فيه إرسالات كتير شغالة — استنى واحدة تخلص أو ألغي واحدة");
                if ("sync".equals(kind) && syncManager != null) {
                    syncManager.onSyncFileSettled(false);
                }
                return;
            }
            outgoing.put(o.transferId, o);
        }
        if (!execTask(() -> {
            boolean hashAcquired = false;
            try {
                if (file == null && uri != null) o.name = queryName(uri);
                String name = o.name;
                long cap = store.maxFileBytes();
                if (file != null && file.length() > cap) {
                    throw new IllegalStateException("الملف أكبر من الحد المسموح ("
                            + Protocol.humanBytes(cap) + ")");
                }
                long providerSize = file == null ? querySize(uri) : -1;
                if (providerSize > cap) {
                    throw new IllegalStateException("الملف أكبر من الحد المسموح ("
                            + Protocol.humanBytes(cap) + ")");
                }
                // Bound concurrent hashing to 2: 16 parallel hashes
                // saturated the pool/CPU. Cancel wakes the wait.
                while (!o.cancelled) {
                    if (hashSlots.tryAcquire(500, TimeUnit.MILLISECONDS)) {
                        hashAcquired = true;
                        break;
                    }
                }
                if (o.cancelled) return;
                transferStatus = "بنجهز " + name + " (حساب بصمة الملف)…";
                transferProgress = 0;
                notifyListener();
                MessageDigest md = Crypto.sha256Digest();
                long size = 0;
                long hashDeadline = System.currentTimeMillis() + 10 * 60_000L;
                try (InputStream in = openOutgoing(uri, file)) {
                    byte[] buf = new byte[256 * 1024];
                    int n;
                    while ((n = in.read(buf)) > 0) {
                        if (o.cancelled) return;
                        if (System.currentTimeMillis() > hashDeadline) {
                            throw new IllegalStateException(
                                    "قراءة الملف طولت بزيادة — وقفنا الإرسال");
                        }
                        size += n;
                        if (size > cap) {
                            throw new IllegalStateException(
                                    "الملف أكبر من الحد المسموح ("
                                            + Protocol.humanBytes(cap) + ")");
                        }
                        md.update(buf, 0, n);
                        o.size = size;
                    }
                } finally {
                    if (hashAcquired) { hashSlots.release(); hashAcquired = false; }
                }
                if (o.cancelled) return;
                o.size = size;
                o.sha256 = Crypto.hex(md.digest());
                o.state = "waiting";
                o.offerSentAt = System.currentTimeMillis();
                JSONObject offer = msg("file_offer")
                        .put("transferId", o.transferId).put("name", name)
                        .put("size", size).put("sha256", o.sha256).put("kind", kind);
                if (relPath != null) offer.put("path", relPath);
                if (expiresSeconds > 0) offer.put("expiresSeconds", expiresSeconds);
                if (o.cancelled) return;
                if (target == null || target.closed || session != target) {
                    outgoing.remove(o.transferId);
                    transferStatus = "اتقطع الاتصال قبل ما نبعت " + name
                            + " — ابعته تاني بعد ما تتصل";
                    transferProgress = -1;
                    addLog(transferStatus);
                    if ("sync".equals(kind) && syncManager != null) {
                        syncManager.onSyncFileSettled(false);
                    }
                    notifyListener();
                    return;
                }
                if (enqueueFrame(target, Protocol.jsonPlain(offer), false)) {
                    transferStatus = "عرضنا " + name + " (" + Protocol.humanBytes(size)
                            + ") — مستنيين قبول الجهاز التاني";
                    addLog(transferStatus);
                } else {
                    outgoing.remove(o.transferId);
                    if ("sync".equals(kind) && syncManager != null) {
                        syncManager.onSyncFileSettled(false);
                    }
                }
                notifyListener();
            } catch (Exception e) {
                outgoing.remove(o.transferId);
                if (!o.cancelled) {
                    transferStatus = "فشل تجهيز الملف: " + e.getMessage();
                    transferProgress = -1;
                    addLog(transferStatus);
                    if ("sync".equals(kind) && syncManager != null) {
                        syncManager.onSyncFileSettled(false);
                    }
                }
                notifyListener();
            }
        })) {
            outgoing.remove(o.transferId);
            if ("sync".equals(kind) && syncManager != null) {
                syncManager.onSyncFileSettled(false);
            }
        }
    }

    private String queryName(Uri uri) {
        String name = null;
        try (Cursor c = getContentResolver().query(uri,
                new String[]{OpenableColumns.DISPLAY_NAME}, null, null, null)) {
            if (c != null && c.moveToFirst()) name = c.getString(0);
        } catch (Exception ignored) {}
        if (name == null) {
            name = uri.getLastPathSegment();
            if (name != null && name.contains("/")) name = name.substring(name.lastIndexOf('/') + 1);
        }
        return Protocol.sanitizeFileName(name == null ? "file" : name);
    }

    private long querySize(Uri uri) {
        if (uri == null) return -1;
        try (Cursor c = getContentResolver().query(uri,
                new String[]{OpenableColumns.SIZE}, null, null, null)) {
            if (c != null && c.moveToFirst() && !c.isNull(0)) {
                return Math.max(-1, c.getLong(0));
            }
        } catch (Exception ignored) {}
        return -1;
    }

    private void streamFile(Session s, Outgoing o, long offset) {
        try {
            o.state = "sending";
            o.sentBytes = offset;
            addLog("بنبعت " + o.name + (offset > 0
                    ? " (استكمال من " + Protocol.humanBytes(offset) + ")" : ""));
            long sent = offset;
            long startedAt = System.currentTimeMillis();
            try (InputStream in = openOutgoingAt(o, offset)) {
                byte[] buf = new byte[Protocol.CHUNK];
                int n;
 // Never stream past the hashed size: a file that grew
 // after hashing would fail the receiver's sha/size cap;
 // one that shrank must error, not send file_done short.
                while (sent < o.size
                        && (n = in.read(buf, 0,
                                (int) Math.min(buf.length, o.size - sent))) > 0) {
                    if (o.cancelled) return; // cancel already reported
                    if (!enqueueChunkBlocking(s, o,
                            Protocol.chunkPlain(o.transferId, sent, buf, n))) {
                        if (o.cancelled) return;
                        throw new java.io.IOException("انقطع الاتصال أثناء الإرسال");
                    }
                    sent += n;
                    o.sentBytes = sent;
                    transferProgress = o.size == 0 ? 100 : (int) (sent * 100 / o.size);
                    long secs = Math.max(1, (System.currentTimeMillis() - startedAt) / 1000);
                    transferStatus = "بنبعت " + o.name + " — " + transferProgress + "% ("
                            + Protocol.humanBytes(sent) + " / " + Protocol.humanBytes(o.size)
                            + "، " + Protocol.humanBytes((sent - offset) / secs) + "/ث)";
                    notifyListener();
                }
            }
            if (o.cancelled) return;
            if (sent != o.size) {
                throw new java.io.IOException(
                        "الملف اتغير أثناء الإرسال — ابعته تاني");
            }
            sendJson(s, msg("file_done").put("transferId", o.transferId));
            transferStatus = "خلصنا إرسال " + o.name + " — مستنيين تأكيد البصمة";
            notifyListener();
        } catch (Exception e) {
            outgoing.remove(o.transferId);
            if (o.cancelled) return;
            transferStatus = "انقطع إرسال " + o.name + ": " + friendlyError(e)
                    + " — ابعته تاني وهيستكمل من مكان ما وقف";
            transferProgress = -1;
            addLog(transferStatus);
            notifyListener();
        }
    }

    /** Open at resume offset with a real seek where possible; the
     *  fallback reads in 256 KiB blocks (never 1-byte reads, which a
     *  peer-chosen offset could turn into O(offset) syscalls). */
    private InputStream openOutgoingAt(Outgoing o, long offset) throws Exception {
        if (offset <= 0) return openOutgoing(o.uri, o.file);
        if (o.file != null) {
            InputStream in = openOutgoing(null, o.file);
            if (in instanceof FileInputStream) {
                ((FileInputStream) in).getChannel().position(offset);
                return in;
            }
            skipFully(in, offset);
            return in;
        }
        try {
            android.os.ParcelFileDescriptor pfd =
                    getContentResolver().openFileDescriptor(o.uri, "r");
            if (pfd != null) {
                try {
                    android.system.Os.lseek(pfd.getFileDescriptor(), offset,
                            android.system.OsConstants.SEEK_SET);
                    return new android.os.ParcelFileDescriptor
                            .AutoCloseInputStream(pfd);
                } catch (Exception seekFailed) {
                    try { pfd.close(); } catch (Exception ignored) {}
                }
            }
        } catch (Exception ignored) {}
        InputStream in = openOutgoing(o.uri, null);
        skipFully(in, offset);
        return in;
    }

    private void skipFully(InputStream in, long bytes) throws Exception {
        long left = bytes;
        byte[] buf = new byte[256 * 1024];
        while (left > 0) {
            long skipped = in.skip(left);
            if (skipped > 0) { left -= skipped; continue; }
            int n = in.read(buf, 0, (int) Math.min(buf.length, left));
            if (n < 0) break;
            left -= n;
        }
    }

 // ---- file receiving -------------------------------------------------------
    private File partsDir() {
        // Internal storage only: partials (incl. formerly sensitive)
        // must not sit in external storage readable via USB/file
        // managers. Old external partials are deleted at startup.
        File dir = new File(getFilesDir(), "parts");
        try {
            if (java.nio.file.Files.isSymbolicLink(dir.toPath())) dir.delete();
        } catch (Exception ignored) {}
        if (!dir.exists()) dir.mkdirs();
        return dir;
    }

    /**
     * Periodic transfer hygiene (from pingLoop): pending offers expire
     * (5 min — a stale accept button must not accept into a later
     * context), stalled accepted incoming are disarmed (10 min, .part
     * kept for resume), stale outgoing offers expire (30 min), and
     * orphan .part/.meta files older than 7 days are deleted (a
     * sensitive partial must not linger forever). Without this, 8
     * pending offers / 16 incoming slots could be held indefinitely.
     */
    private void sweepTransfers() {
        long now = System.currentTimeMillis();
        for (Map.Entry<String, Offer> e :
                new ArrayList<>(pendingOffers.entrySet())) {
            Offer o = e.getValue();
            if (now - o.createdAt > 5 * 60_000L) {
                pendingOffers.remove(e.getKey());
                Incoming inc = incoming.remove(e.getKey());
                if (inc != null) {
                    synchronized (inc) {
                        inc.cancelled = true;
                        inc.accepted = false;
                        try { if (inc.raf != null) inc.raf.close(); }
                        catch (Exception ignored) {}
                        inc.raf = null;
                    }
                }
                Session cur = session;
                if (cur != null && !cur.closed
                        && cur.boundPeer().equals(o.boundPeer)) {
                    try {
                        sendJson(cur, msg("file_reject")
                                .put("transferId", o.transferId)
                                .put("reason", "انتهت مهلة قبول الملف"));
                    } catch (Exception ignored) {}
                }
                addLog("انتهت مهلة عرض ملف " + o.name + " — اتلغى");
                notifyListener();
            }
        }
        for (Map.Entry<String, Incoming> e :
                new ArrayList<>(incoming.entrySet())) {
            Incoming inc = e.getValue();
            boolean stalled = inc.accepted
                    && now - inc.lastActivityAt > 10 * 60_000L;
            boolean orphan = !inc.accepted
                    && !pendingOffers.containsKey(e.getKey())
                    && now - inc.lastActivityAt > 5 * 60_000L;
            if (stalled || orphan) {
                incoming.remove(e.getKey());
                synchronized (inc) {
                    inc.accepted = false;
                    try { if (inc.raf != null) inc.raf.close(); }
                    catch (Exception ignored) {}
                    inc.raf = null;
                }
                if (stalled && inc.offer != null) {
                    addLog("استقبال " + inc.offer.name
                            + " وقف من 10 دقايق — الجزء محفوظ للاستكمال");
                    notifyListener();
                }
            }
        }
        for (Outgoing o : new ArrayList<>(outgoing.values())) {
            if ("waiting".equals(o.state) && o.offerSentAt > 0
                    && now - o.offerSentAt > 30 * 60_000L) {
                outgoing.remove(o.transferId);
                o.cancelled = true;
                if ("sync".equals(o.kind) && syncManager != null) {
                    syncManager.onSyncFileSettled(false);
                }
                addLog("انتهت مهلة قبول إرسال " + o.name + " — اتلغى");
                notifyListener();
            }
        }
        if (now - lastPartsSweepAt > 3600_000L) {
            lastPartsSweepAt = now;
            try {
                java.util.Set<String> activeSha = new java.util.HashSet<>();
                for (Incoming inc : incoming.values()) {
                    if (inc.offer != null) activeSha.add(inc.offer.sha256);
                }
                File[] files = partsDir().listFiles();
                if (files != null) {
                    for (File f : files) {
                        String name = f.getName();
                        String sha = name.endsWith(".part")
                                ? name.substring(0, name.length() - 5)
                                : name.endsWith(".json")
                                        ? name.substring(0, name.length() - 5)
                                        : null;
                        if (sha != null && !activeSha.contains(sha)
                                && now - f.lastModified() > 7L * 24 * 3600_000L) {
                            f.delete();
                        }
                    }
                }
            } catch (Exception ignored) {}
        }
    }

    private void handleFileOffer(Session s, JSONObject msg) throws Exception {
        // Prune expired pending/incoming first: stale slots must not
        // make every new offer auto-reject as "too many offers".
        sweepTransfers();
        Offer o = new Offer();
        o.transferId = strictString(msg, "transferId");
        o.name = Protocol.sanitizeFileName(strictString(msg, "name"));
        Object sizeObj = msg.opt("size");
        o.size = sizeObj instanceof Number ? ((Number) sizeObj).longValue() : -1;
        String sha = strictString(msg, "sha256");
        o.sha256 = sha == null ? "" : sha.toLowerCase(Locale.US);
        String kind = strictString(msg, "kind");
        o.kind = kind == null ? "file" : kind;
        o.relPath = strictString(msg, "path");
        if (o.relPath != null && o.relPath.length() > 1024) o.relPath = null;
 // Clamp sensitive expiry: an unbounded value overflowed
 // receivedAt + secs*1000 and could make files immortal/expired.
        o.expiresSeconds = clampLong(msg.optLong("expiresSeconds", 0), 0, 7L * 24 * 3600);
        o.from = s.peerName;
        o.boundPeer = s.boundPeer();
        if (!s.offerWindow.allow(600, 60_000)
                || !globalOfferWindow.allow(600, 60_000)
                || pendingOffers.size() >= MAX_PENDING_OFFERS
                || incoming.size() >= MAX_INCOMING) {
            sendJson(s, msg("file_reject")
                    .put("transferId", o.transferId == null ? "" : o.transferId)
                    .put("reason", "فيه عروض ملفات كتير دلوقتي — جرّب كمان شوية"));
            return;
        }
        if ("sensitive".equals(o.kind)) {
            sendJson(s, msg("file_reject").put("transferId", o.transferId)
                    .put("reason", "الإرسال الحساس اتشال — ابعته كملف عادي"));
            addLog("رفضنا ملف حساس من " + s.peerName + " — الميزة اتشالت");
            return;
        }
        if (isV03FileKind(o.kind) && !s.trusted) {
            sendJson(s, msg("file_reject").put("transferId", o.transferId)
                    .put("reason", "النوع ده من الملفات للأجهزة المقترنة بس"));
            addLog("رفضنا ملف " + o.kind + " من جهاز مش مقترن");
            return;
        }
 // sha256 becomes a filename (<sha>.part): it MUST be 64 hex chars.
 // A 64-char string like "../../..." previously traversed out of
 // the parts folder and attacker bytes were written there.
        if (o.transferId == null || o.transferId.isEmpty()
                || o.transferId.length() > MAX_ID_CHARS
                || o.size < 0 || !isHex64(o.sha256)
                || incoming.containsKey(o.transferId)
                || pendingOffers.containsKey(o.transferId)
                || outgoing.containsKey(o.transferId)) {
            sendJson(s, msg("file_reject")
                    .put("transferId", o.transferId == null ? "" : o.transferId)
                    .put("reason", "عرض ملف غير صالح"));
            return;
        }
 // clipboard_image lands on the system clipboard: it must obey
 // the clipboard-sync opt-out like the clipboard message does.
        if ("clipboard_image".equals(o.kind)
                && !store.clipboardSyncEnabled()) {
            sendJson(s, msg("file_reject").put("transferId", o.transferId)
                    .put("reason", "مزامنة الحافظة مقفولة من مركز الأمان"));
            addLog("رفضنا صورة حافظة لأن مزامنة الحافظة مقفولة");
            return;
        }
 // One in-flight transfer per SHA: the .part path is derived
 // from the hash, so two concurrent offers of the same hash
 // would share one file with two writers/counters and corrupt
 // or delete each other's partial.
        for (Map.Entry<String, Incoming> e :
                new ArrayList<>(incoming.entrySet())) {
            Incoming other = e.getValue();
            if (other.offer == null) continue;
            int action = Protocol.duplicateOfferAction(
                    o.sha256.equals(other.offer.sha256),
                    s.boundPeer().equals(other.offer.boundPeer),
                    other.accepted);
            if (action == 1) {
                // Same peer retrying the same file while the first offer
                // still waits for a tap: supersede it instead of
                // auto-rejecting every retry until the 5-minute expiry.
                pendingOffers.remove(e.getKey());
                incoming.remove(e.getKey());
                synchronized (other) { other.cancelled = true; }
                sendJson(s, msg("file_reject")
                        .put("transferId", e.getKey())
                        .put("reason", "اتبدل بعرض أحدث لنفس الملف"));
            } else if (action == 2) {
                sendJson(s, msg("file_reject").put("transferId", o.transferId)
                        .put("reason", "الملف ده بيتنقل أصلاً دلوقتي"));
                return;
            }
        }
 // Aggregate disk guard: per-file cap alone lets repeated
 // auto-accepted files fill the device to zero free space.
        // Aggregate reserve: every pending+accepted incoming counts
        // its declared size, plus a second copy for publish. The old
        // per-offer check let 16 offers each claim the same free
        // space and fill the disk to zero.
        long usable = partsDir().getUsableSpace();
        long reserved = 0;
        for (Incoming other : incoming.values()) {
            if (other.offer != null) {
                reserved += Math.max(0, other.offer.size);
                if (reserved < 0) { reserved = Long.MAX_VALUE / 2; break; }
            }
        }
        if (!Protocol.offerDiskOk(usable, reserved, o.size)) {
            sendJson(s, msg("file_reject").put("transferId", o.transferId)
                    .put("reason", "مفيش مساحة كفاية على الموبايل للملف ده"));
            addLog("رفضنا " + o.name + " — المساحة الفاضية مش كفاية");
            return;
        }
        if (o.size > store.maxFileBytes()) {
            sendJson(s, msg("file_reject").put("transferId", o.transferId)
                    .put("reason", "الملف أكبر من الحد المسموح ("
                            + Protocol.humanBytes(store.maxFileBytes()) + ")"));
            addLog("رفضنا " + o.name + " لأنه أكبر من الحد المسموح");
            return;
        }
        Incoming inc = new Incoming();
        inc.offer = o;
        inc.partFile = new File(partsDir(), o.sha256 + ".part");
        inc.metaFile = new File(partsDir(), o.sha256 + ".json");
        incoming.put(o.transferId, inc);

        String policy = store.acceptPolicy();
        // Trusted-auto accept removed in round 3: standing auto-accept
        // of arbitrary files is high-risk/low-value. Ask/never only.
        // (Outbound manual backup sync_want is unaffected; incoming
        // sync offers ask like any file.)
        boolean autoAccept = false;
        if ("never".equals(policy)) {
            incoming.remove(o.transferId);
            sendJson(s, msg("file_reject").put("transferId", o.transferId)
                    .put("reason", "الاستقبال مقفول من الإعدادات"));
            addLog("رفضنا " + o.name + " (الاستقبال مقفول من الإعدادات)");
            return;
        }
        if (autoAccept) {
            addLog("قبول تلقائي من جهاز موثوق: " + o.name);
            try {
                acceptIncoming(s, inc);
            } catch (Exception e) {
 // Don't leave a stuck unaccepted incoming occupying a
 // slot until expiry.
                incoming.remove(o.transferId);
                sendJson(s, msg("file_reject").put("transferId", o.transferId)
                        .put("reason", "مش قادرين نجهز الاستقبال دلوقتي"));
                addLog("فشل تجهيز استقبال " + o.name + ": " + e.getMessage());
            }
        } else {
            pendingOffers.put(o.transferId, o);
            addLog(s.peerName + " عاوز يبعت " + o.name + " ("
                    + Protocol.humanBytes(o.size) + ") — اقبل أو ارفض");
            notifyFileOffer(o);
            notifyListener();
        }
    }

    void respondOffer(String transferId, boolean accept) {
        if (transferId == null) return;
        Offer o = pendingOffers.remove(transferId);
        Incoming inc = incoming.get(transferId);
        Session s = session;
        execTask(() -> {
            try {
                if (s == null || inc == null || inc.offer == null) return;
 // The session the offer came from must still be current:
 // accepting into a replaced/closed session left a stuck
 // accepted incoming with an open raf.
                if (session != s || s.closed || s.closing) return;
                if (!s.boundPeer().equals(inc.offer.boundPeer)) return;
                if (inc.accepted) return; // double accept must not truncate
                if (accept) {
                    try {
                        acceptIncoming(s, inc);
                    } catch (Exception e) {
                        incoming.remove(transferId);
                        addLog("فشل تجهيز استقبال " + inc.offer.name
                                + ": " + e.getMessage());
                    }
                } else {
                    incoming.remove(transferId);
                    synchronized (inc) { inc.cancelled = true; }
                    sendJson(s, msg("file_reject").put("transferId", transferId)
                            .put("reason", "رفض المستخدم"));
                    addLog("رفضت استقبال " + inc.offer.name);
                }
            } catch (Exception e) {
                addLog("مشكلة في الرد على عرض الملف: " + e.getMessage());
            }
            notifyListener();
        });
    }

    private void acceptIncoming(Session s, Incoming inc) throws Exception {
        synchronized (inc) {
            if (inc.accepted) return;
            inc.done = false;
            acceptIncomingLocked(s, inc);
        }
    }

    private void acceptIncomingLocked(Session s, Incoming inc) throws Exception {
        Offer o = inc.offer;
 // Resume: an existing .part for the same SHA-256 is kept, but
 // ONLY for the peer that produced it (meta boundPeer). Another
 // peer offering the same hash must start from zero: resuming
 // would leak how much of that file we already hold and let it
 // complete a file using bytes it never sent.
        long offset = 0;
        if (inc.partFile.exists() && inc.partFile.length() > 0) {
            String metaPeer = null;
            try {
                byte[] metaBytes = new byte[(int) Math.min(
                        inc.metaFile.length(), 4096)];
                try (FileInputStream mis = new FileInputStream(inc.metaFile)) {
                    int read = mis.read(metaBytes);
                    if (read > 0) {
                        metaPeer = new JSONObject(new String(
                                metaBytes, 0, read, StandardCharsets.UTF_8))
                                .optString("boundPeer", null);
                    }
                }
            } catch (Exception ignored) {}
            if (metaPeer == null || !metaPeer.equals(o.boundPeer)) {
                inc.partFile.delete();
                inc.metaFile.delete();
            }
        }
        if (inc.partFile.exists()) {
            offset = Math.min(inc.partFile.length(), o.size);
            if (inc.partFile.length() > o.size) {
                inc.partFile.delete();
                offset = 0;
            }
        }
        // O_NOFOLLOW everywhere: a planted symlink at <sha>.part/.json
        // must never redirect peer bytes onto another file.
        if (java.nio.file.Files.isSymbolicLink(inc.metaFile.toPath())) {
            inc.metaFile.delete();
        }
        if (java.nio.file.Files.isSymbolicLink(inc.partFile.toPath())) {
            inc.partFile.delete();
            offset = 0;
        }
        java.io.FileDescriptor metaFd = android.system.Os.open(
                inc.metaFile.getAbsolutePath(),
                android.system.OsConstants.O_WRONLY
                        | android.system.OsConstants.O_CREAT
                        | android.system.OsConstants.O_TRUNC
                        | android.system.OsConstants.O_NOFOLLOW, 0600);
        try (FileOutputStream fos = new FileOutputStream(metaFd)) {
            fos.write(new JSONObject().put("name", o.name).put("size", o.size)
                    .put("sha256", o.sha256).put("kind", o.kind)
                    .put("boundPeer", o.boundPeer)
                    .toString().getBytes(StandardCharsets.UTF_8));
        }
        java.io.FileDescriptor partFd = android.system.Os.open(
                inc.partFile.getAbsolutePath(),
                android.system.OsConstants.O_RDWR
                        | android.system.OsConstants.O_CREAT
                        | android.system.OsConstants.O_NOFOLLOW, 0600);
        if (!android.system.OsConstants.S_ISREG(
                android.system.Os.fstat(partFd).st_mode)) {
            android.system.Os.close(partFd);
            throw new IllegalStateException("ملف الاستقبال مش ملف عادي");
        }
        inc.raf = new FileOutputStream(partFd).getChannel();
        inc.raf.truncate(offset);
        inc.raf.position(offset);
        inc.received = offset;
        inc.accepted = true;
        inc.lastActivityAt = System.currentTimeMillis();
        sendJson(s, msg("file_accept").put("transferId", o.transferId).put("offset", offset));
        transferStatus = "بنستقبل " + o.name + (offset > 0
                ? " (استكمال من " + Protocol.humanBytes(offset) + ")" : "");
        transferProgress = o.size == 0 ? 100 : (int) (offset * 100 / o.size);
        addLog(transferStatus);
        notifyListener();
    }

    private void handleChunk(Session s, byte[] plain) throws Exception {
 // Chunks only from an established session that owns the transfer.
        if (!s.established || plain.length < 3) return;
        int headerLen = ((plain[1] & 0xff) << 8) | (plain[2] & 0xff);
        if (headerLen <= 0 || headerLen > 1024 || 3 + headerLen > plain.length) return;
        if (!Protocol.jsonDepthOk(plain, 3, headerLen)) return;
        JSONObject header = new JSONObject(
                new String(plain, 3, headerLen, StandardCharsets.UTF_8));
        String transferId = strictString(header, "transferId");
        if (transferId == null || transferId.length() > MAX_ID_CHARS) return;
        Incoming inc = incoming.get(transferId);
        if (inc == null || inc.offer == null
                || !s.boundPeer().equals(inc.offer.boundPeer)) return;
        Object offsetObj = header.opt("offset");
        if (!(offsetObj instanceof Number)) return;
        long offset = ((Number) offsetObj).longValue();
        int dataLen = plain.length - 3 - headerLen;
 // Protocol chunk data is <=256 KiB; tiny-chunk floods (1-byte
 // chunks = a disk write each) are only legitimate at EOF.
        if (dataLen <= 0 || dataLen > Protocol.CHUNK) return;
        if (!s.chunkWindow.allow(4000, 1000)) return;
        synchronized (inc) {
            if (!inc.accepted || inc.done || inc.raf == null) return;
 // Negative offset used to corrupt the overlap math and skip
 // bytes; offset beyond what we hold is out-of-order. Both drop.
            if (offset < 0 || offset > inc.received) {
                long now = System.currentTimeMillis();
                if (now - lastFloodLogAt > 5000) {
                    lastFloodLogAt = now;
                    addLog("وصلت قطعة بترتيب غلط من " + inc.offer.name + " — تجاهلناها");
                }
                return;
            }
            long overlap = inc.received - offset;
            if (overlap >= dataLen) return; // duplicate
            long fresh = dataLen - overlap;
 // Never write beyond the declared (size-capped) file size:
 // previously chunks could append forever and fill the disk
 // regardless of the offer cap.
            if (inc.received + fresh > inc.offer.size) {
                long now = System.currentTimeMillis();
                if (now - lastFloodLogAt > 5000) {
                    lastFloodLogAt = now;
                    addLog("قطعة أكبر من حجم الملف المعلن من " + inc.offer.name
                            + " — تجاهلناها");
                }
                return;
            }
            if (dataLen < 1024 && offset + dataLen < inc.offer.size) return;
            inc.raf.position(inc.received);
            inc.raf.write(java.nio.ByteBuffer.wrap(plain,
                    3 + headerLen + (int) overlap, (int) fresh));
            inc.received += fresh;
            inc.lastActivityAt = System.currentTimeMillis();
        }
        Offer o = inc.offer;
        transferProgress = o.size == 0 ? 100 : (int) (inc.received * 100 / o.size);
        transferStatus = "بنستقبل " + o.name + " — " + transferProgress + "% ("
                + Protocol.humanBytes(inc.received) + " / " + Protocol.humanBytes(o.size) + ")";
        notifyListener();
    }

    private void sendAckIfCurrent(Session s, JSONObject ack) {
        if (session == s && !s.closed && !s.closing) sendJson(s, ack);
    }

    private void finishIncoming(Session s, String transferId) {
        Incoming inc = incoming.get(transferId);
        if (inc == null || inc.offer == null
                || !s.boundPeer().equals(inc.offer.boundPeer)) return;
        synchronized (inc) {
            if (!inc.accepted || inc.done) return;
            inc.done = true;
            inc.accepted = false;
        }
        incoming.remove(transferId);
        execTask(() -> {
            Offer o = inc.offer;
            try {
                synchronized (inc) {
                    if (inc.raf != null) { inc.raf.close(); inc.raf = null; }
                }
 // Cancel/unpair racing file_done must win over publish.
                if (inc.cancelled) {
                    inc.partFile.delete();
                    inc.metaFile.delete();
                    return;
                }
                if (inc.received != o.size) {
                    sendAckIfCurrent(s, msg("file_ack").put("transferId", transferId).put("ok", false)
                            .put("error", "وصل " + inc.received + " من " + o.size + " بايت"));
                    transferStatus = "ناقص من " + o.name + " — الجزء محفوظ للاستكمال";
                    addLog(transferStatus);
                    notifyListener();
                    return;
                }
                String actual = sha256OfFile(inc.partFile);
                if (!actual.equals(o.sha256)) {
                    inc.partFile.delete();
                    inc.metaFile.delete();
                    sendAckIfCurrent(s, msg("file_ack").put("transferId", transferId).put("ok", false)
                            .put("error", "بصمة SHA-256 غير مطابقة"));
                    transferStatus = "فشل التحقق من سلامة " + o.name + " — اتمسح الجزء التالف";
                    transferProgress = -1;
                    addLog(transferStatus);
                    notifyListener();
                    return;
                }
                if (inc.cancelled) {
                    inc.partFile.delete();
                    inc.metaFile.delete();
                    return;
                }
                String where = publishReceived(inc);
                inc.partFile.delete();
                inc.metaFile.delete();
                sendAckIfCurrent(s, msg("file_ack").put("transferId", transferId).put("ok", true));
                transferStatus = "وصل " + o.name + " ✓ في " + where;
                transferProgress = 100;
                addLog(transferStatus);
                notifyAlert("وصل ملف من " + o.from, o.name + " في " + where);
            } catch (Exception e) {
                try {
                    sendAckIfCurrent(s, msg("file_ack").put("transferId", transferId).put("ok", false)
                            .put("error", String.valueOf(e.getMessage())));
                } catch (Exception ignored) {}
                transferStatus = "مشكلة في إنهاء استقبال " + o.name + ": " + e.getMessage();
                addLog(transferStatus);
            }
            notifyListener();
        });
    }

    private String sha256OfFile(File f) throws Exception {
        MessageDigest md = Crypto.sha256Digest();
        java.io.FileDescriptor fd = android.system.Os.open(
                f.getAbsolutePath(),
                android.system.OsConstants.O_RDONLY
                        | android.system.OsConstants.O_NOFOLLOW, 0);
        try (InputStream in = new FileInputStream(fd)) {
            byte[] buf = new byte[256 * 1024];
            int n;
            while ((n = in.read(buf)) > 0) md.update(buf, 0, n);
        }
        return Crypto.hex(md.digest());
    }

    /**
     * Publish a verified file. .part lives in app-visible external storage
     * (Android/data/.../DjnLink/parts) so resume survives; the finished file
     * lands in the public Downloads/DjnLink folder via MediaStore (API 29+)
     * or direct file (older). Clipboard images go to Pictures/DjnLink and
     * are placed on the clipboard ready to paste.
     */
    private String publishReceived(Incoming inc) throws Exception {
        Offer o = inc.offer;
        if ("sync".equals(o.kind)) return publishSync(inc);
        boolean clipboardImage = "clipboard_image".equals(o.kind);
        if (Build.VERSION.SDK_INT >= 29) {
            ContentValues values = new ContentValues();
            values.put(MediaStore.MediaColumns.DISPLAY_NAME, o.name);
            String mime = guessMime(o.name);
            if (mime != null) values.put(MediaStore.MediaColumns.MIME_TYPE, mime);
            Uri collection;
            if (clipboardImage) {
                values.put(MediaStore.MediaColumns.RELATIVE_PATH,
                        Environment.DIRECTORY_PICTURES + "/DjnLink");
                collection = MediaStore.Images.Media.getContentUri(MediaStore.VOLUME_EXTERNAL_PRIMARY);
            } else {
                values.put(MediaStore.MediaColumns.RELATIVE_PATH,
                        Environment.DIRECTORY_DOWNLOADS + "/DjnLink");
                collection = MediaStore.Downloads.getContentUri(MediaStore.VOLUME_EXTERNAL_PRIMARY);
            }
            values.put(MediaStore.MediaColumns.IS_PENDING, 1);
            Uri uri = getContentResolver().insert(collection, values);
            if (uri == null) throw new IllegalStateException("مش قادرين ننشئ الملف في التنزيلات");
            try (InputStream in = new FileInputStream(inc.partFile);
                 OutputStream out = getContentResolver().openOutputStream(uri)) {
                if (out == null) throw new IllegalStateException("مش قادرين نكتب الملف");
                copy(in, out);
            } catch (Exception e) {
 // Don't leak an IS_PENDING orphan in Downloads/Pictures.
                try { getContentResolver().delete(uri, null, null); }
                catch (Exception ignored) {}
                throw e;
            }
            values.clear();
            values.put(MediaStore.MediaColumns.IS_PENDING, 0);
            getContentResolver().update(uri, values, null, null);
            if (clipboardImage) {
                final Uri imageUri = uri;
                main.post(() -> {
                    ClipboardManager cm = (ClipboardManager)
                            getSystemService(Context.CLIPBOARD_SERVICE);
                    if (cm != null) {
                        ClipData clip = ClipData.newUri(
                                getContentResolver(), "Djn Link", imageUri);
                        if (Build.VERSION.SDK_INT >= 33) {
                            android.os.PersistableBundle extras =
                                    new android.os.PersistableBundle();
                            extras.putBoolean(
                                    "android.content.extra.IS_SENSITIVE", true);
                            clip.getDescription().setExtras(extras);
                        }
                        cm.setPrimaryClip(clip);
                    }
                });
                return "الحافظة (جاهزة للصق) + الصور/DjnLink";
            }
            return "التنزيلات/DjnLink";
        }
        File pubRoot = Environment.getExternalStoragePublicDirectory(
                clipboardImage ? Environment.DIRECTORY_PICTURES : Environment.DIRECTORY_DOWNLOADS);
        File dir = new File(pubRoot, "DjnLink");
        if (java.nio.file.Files.isSymbolicLink(dir.toPath())) {
            throw new IllegalStateException("مجلد الاستقبال رابط — رفضنا الكتابة فيه");
        }
        if (!dir.exists()) dir.mkdirs();
        if (!dir.getCanonicalPath().equals(
                new File(pubRoot.getCanonicalPath(), "DjnLink").getPath())) {
            throw new IllegalStateException("مجلد الاستقبال بره مكانه المتوقع");
        }
        File dest = uniqueFileCreate(dir, o.name);
        try (InputStream in = new FileInputStream(inc.partFile);
             OutputStream out = new FileOutputStream(dest)) {
            copy(in, out);
        }
        return dest.getAbsolutePath();
    }

    /** Sync files rebuild their relative path under Downloads/DjnLink/Sync. */
    private String publishSync(Incoming inc) throws Exception {
        Offer o = inc.offer;
        String rel = o.relPath == null || o.relPath.isEmpty() ? o.name : o.relPath;
 // Confine: strip drive/leading slash and any .. segments.
        StringBuilder safe = new StringBuilder();
        int segments = 0;
        for (String part : rel.replace('\\', '/').split("/")) {
            if (part.isEmpty() || part.equals(".") || part.equals("..")) continue;
            if (++segments > 32 || safe.length() > 512) break;
            if (safe.length() > 0) safe.append('/');
            safe.append(Protocol.sanitizeFileName(part));
        }
        String safeRel = safe.length() == 0 ? o.name : safe.toString();
        if (Build.VERSION.SDK_INT >= 29) {
            int slash = safeRel.lastIndexOf('/');
            String subDir = slash > 0 ? safeRel.substring(0, slash) : "";
            String base = slash > 0 ? safeRel.substring(slash + 1) : safeRel;
            ContentValues values = new ContentValues();
            values.put(MediaStore.MediaColumns.DISPLAY_NAME, base);
            String mime = guessMime(base);
            if (mime != null) values.put(MediaStore.MediaColumns.MIME_TYPE, mime);
            values.put(MediaStore.MediaColumns.RELATIVE_PATH,
                    Environment.DIRECTORY_DOWNLOADS + "/DjnLink/Sync"
                            + (subDir.isEmpty() ? "" : "/" + subDir));
            values.put(MediaStore.MediaColumns.IS_PENDING, 1);
            Uri collection = MediaStore.Downloads
                    .getContentUri(MediaStore.VOLUME_EXTERNAL_PRIMARY);
            Uri uri = getContentResolver().insert(collection, values);
            if (uri == null) throw new IllegalStateException("مش قادرين ننشئ ملف المزامنة");
            try (InputStream in = new FileInputStream(inc.partFile);
                 OutputStream out = getContentResolver().openOutputStream(uri)) {
                if (out == null) throw new IllegalStateException("مش قادرين نكتب ملف المزامنة");
                copy(in, out);
            } catch (Exception e) {
                try { getContentResolver().delete(uri, null, null); }
                catch (Exception ignored) {}
                throw e;
            }
            values.clear();
            values.put(MediaStore.MediaColumns.IS_PENDING, 0);
            getContentResolver().update(uri, values, null, null);
            return "التنزيلات/DjnLink/Sync/" + safeRel;
        }
        File dlRoot = Environment.getExternalStoragePublicDirectory(
                Environment.DIRECTORY_DOWNLOADS);
        File dir = new File(dlRoot, "DjnLink/Sync");
        if (java.nio.file.Files.isSymbolicLink(new File(dlRoot, "DjnLink").toPath())
                || java.nio.file.Files.isSymbolicLink(dir.toPath())) {
            throw new IllegalStateException("مجلد المزامنة رابط — رفضنا الكتابة فيه");
        }
        if (!dir.exists()) dir.mkdirs();
        if (!dir.getCanonicalPath().equals(new File(
                dlRoot.getCanonicalPath(), "DjnLink/Sync").getPath())) {
            throw new IllegalStateException("مجلد المزامنة بره مكانه المتوقع");
        }
        File dest = new File(dir, safeRel);
        File parent = dest.getParentFile();
        if (parent != null && !parent.exists()) parent.mkdirs();
 // Canonical confinement: a symlinked subdir must not redirect
 // the write outside the sync root.
        String rootPath = dir.getCanonicalPath();
        String parentPath = parent == null ? rootPath
                : parent.getCanonicalPath();
        if (!parentPath.equals(rootPath)
                && !parentPath.startsWith(rootPath + File.separator)) {
            throw new IllegalStateException("مسار مزامنة غير آمن");
        }
        dest = uniqueFileCreate(parent, dest.getName());
        try (InputStream in = new FileInputStream(inc.partFile);
             OutputStream out = new FileOutputStream(dest)) {
            copy(in, out);
        }
        return dest.getAbsolutePath();
    }

    /** Atomically create a uniquely-named empty file: two concurrent
     *  finishes with the same name must not truncate/interleave. */
    private File uniqueFileCreate(File dir, String name) throws Exception {
        File f = new File(dir, name);
        if (f.createNewFile()) return f;
        int dot = name.lastIndexOf('.');
        String base = dot > 0 ? name.substring(0, dot) : name;
        String ext = dot > 0 ? name.substring(dot) : "";
        for (int i = 1; i < 1000; i++) {
            f = new File(dir, base + " (" + i + ")" + ext);
            if (f.createNewFile()) return f;
        }
        throw new IllegalStateException("مش قادرين نلاقي اسم ملف فاضي");
    }

    private void copy(InputStream in, OutputStream out) throws Exception {
        byte[] buf = new byte[256 * 1024];
        int n;
        while ((n = in.read(buf)) > 0) out.write(buf, 0, n);
    }

    private String guessMime(String name) {
        String lower = name.toLowerCase(Locale.US);
        if (lower.endsWith(".jpg") || lower.endsWith(".jpeg")) return "image/jpeg";
        if (lower.endsWith(".png")) return "image/png";
        if (lower.endsWith(".gif")) return "image/gif";
        if (lower.endsWith(".webp")) return "image/webp";
        if (lower.endsWith(".pdf")) return "application/pdf";
        if (lower.endsWith(".txt")) return "text/plain";
        if (lower.endsWith(".mp4")) return "video/mp4";
        if (lower.endsWith(".mp3")) return "audio/mpeg";
        if (lower.endsWith(".zip")) return "application/zip";
        return null;
    }

    private final java.util.concurrent.atomic.AtomicBoolean syncQueued =
            new java.util.concurrent.atomic.AtomicBoolean();

    void startSyncBackup() {
        if (!isPairedSession()) {
            addLog("النسخ الاحتياطي محتاج كمبيوتر مقترن ومتصل");
            syncStatus = "اقترن بكمبيوتر واتصل بيه الأول";
            notifyListener();
            return;
        }
        // Single-flight at enqueue time: repeated taps/triggers must
        // not queue duplicate full collects behind the first.
        if (!syncQueued.compareAndSet(false, true)) {
            addLog("النسخ الاحتياطي شغال بالفعل — استنى يخلص");
            return;
        }
        if (!execTask(() -> {
            try { syncManager.startBackup(); }
            finally { syncQueued.set(false); }
        })) syncQueued.set(false);
    }

 // ---- webcam ---------------------------------------------------------------
    private int sendVideoFrameInternal(byte[] jpeg) {
        Session s = session;
        if (s == null || s.closed || !isPairedSession()) {
            return WebcamStreamer.SEND_DISCONNECTED;
        }
 // Droppable: a stale webcam frame is worthless; never let it
 // queue up behind (or block) control traffic. Shedding is NOT a
 // disconnect — treating it as one stopped the whole stream.
        if (s.outQueue.size() > 8) return WebcamStreamer.SEND_SHED;
        return enqueueFrame(s, Protocol.rawPlain((byte) 'V', jpeg), true)
                ? WebcamStreamer.SEND_QUEUED : WebcamStreamer.SEND_SHED;
    }

    void startWebcamManual() {
        if (!isPairedSession()) {
            webcamStatus = "الويب كام محتاج كمبيوتر مقترن ومتصل";
            addLog(webcamStatus);
            notifyListener();
            return;
        }
        if (webcam != null && !webcam.busy()) {
            webcamWrittenFrames = 0;
            webcamWrittenBytes = 0;
        }
        if (webcam != null) webcam.start(1280, 720, 15);
    }

    void stopWebcam(String reason) {
        if (webcam != null) webcam.stop(reason);
    }

 // ---- laptop camera -> phone preview --------------------------------
    /** Ask the paired PC to stream ITS camera to this phone (direction pc). */
    void requestPcCamera() {
        if (!isPairedSession()) {
            pcCamStatus = "كاميرا اللاب محتاجة كمبيوتر مقترن ومتصل الأول — اقترن من تبويب الأجهزة";
            addLog(pcCamStatus);
            notifyListener();
            return;
        }
        if (pcCamRequested && pcCamActive) return; // already streaming
        pcCamGeneration++;
        final int gen = pcCamGeneration;
        pcCamRequested = true;
        pcCamActive = false;
        pcCamBitmap = null;
        pcCamJpeg = null;
        pcCamPendingJpeg = null;
        pcCamFramesReceived = pcCamFramesDecoded = pcCamFramesDropped = 0;
        pcCamDecodeFailed = pcCamBytes = 0;
        pcCamWidth = pcCamHeight = 0;
        pcCamFps = 0;
        pcCamLastFrameAt = 0;
        pcCamFpsWindowStart = 0;
        pcCamFpsWindowCount = 0;
        pcCamStatus = "طلبنا كاميرا اللاب — مستنيين اللاب يشغّلها…";
        JSONObject m = msg("webcam_start");
        with(m, "direction", "pc");
        with(m, "width", 1280);
        with(m, "height", 720);
        with(m, "fps", 15);
        if (!sendJsonSafe(m)) {
            pcCamRequested = false;
            pcCamStatus = "مقدرناش نبعت طلب كاميرا اللاب — الاتصال مش جاهز، جرّب تاني";
            addLog(pcCamStatus);
            notifyListener();
            return;
        }
        addLog("طلبنا كاميرا اللاب (اتجاه pc) — مستنيين تأكيد وإطارات");
        notifyListener();
 // Watchdog: an old PC build ignores direction and either starts the
 // phone camera (we detect that from its ack) or stays silent. Never
 // leave a dead spinner — say exactly what to check.
        main.postDelayed(() -> {
            if (gen != pcCamGeneration || !pcCamRequested || pcCamActive
                    || pcCamFramesReceived > 0) return;
            pcCamStatus = "اللاب ما ردش على طلب الكاميرا خلال 7 ثواني. "
                    + "تأكد إن نسخة دجن لينك على اللاب محدّثة لـ 0.5.0، وإن كاميرا "
                    + "اللاب مش مستخدمة في برنامج تاني ومسموح بيها في إعدادات "
                    + "ويندوز (الخصوصية ← الكاميرا)، وبعدين اضغط «شغّل كاميرا اللاب» تاني.";
            addLog(pcCamStatus);
            notifyListener();
        }, 7000);
    }

    /** Stop the laptop-camera preview; optionally tell the PC to stop. */
    void stopPcCamera(String reason, boolean tellPc) {
        boolean was = pcCamRequested || pcCamActive;
        pcCamGeneration++;
        pcCamRequested = false;
        pcCamActive = false;
        pcCamPendingJpeg = null;
        pcCamFps = 0;
        if (tellPc && isPairedSession()) {
            JSONObject m = msg("webcam_stop");
            with(m, "direction", "pc");
            sendJsonSafe(m);
        }
        pcCamStatus = reason != null ? reason
                : "كاميرا اللاب واقفة — اضغط «شغّل كاميرا اللاب»";
        if (was) addLog(pcCamStatus);
        notifyListener();
    }

    /** Incoming kind=V frame from the PC camera. Paired sessions only. */
    private void onPcCamFrame(byte[] plain) {
        if (!isPairedSession()) return;
        if (!pcCamRequested) {
 // Stray/unsolicited frames: count, drop. pcCamActive alone
 // (set by an ack) never authorizes a stream we did not ask for.
            pcCamFramesDropped++;
            return;
        }
        int len = plain.length - 1;
        if (len <= 4) { pcCamDecodeFailed++; return; }
        byte[] jpeg = new byte[len];
        System.arraycopy(plain, 1, jpeg, 0, len);
 // JPEG SOI/EOI sanity — reject garbage before it reaches the decoder.
        if ((jpeg[0] & 0xFF) != 0xFF || (jpeg[1] & 0xFF) != 0xD8
                || (jpeg[len - 2] & 0xFF) != 0xFF || (jpeg[len - 1] & 0xFF) != 0xD9) {
            pcCamDecodeFailed++;
            if (pcCamFramesReceived == 0) {
                pcCamStatus = "وصلت بيانات من اللاب بس مش صورة JPEG سليمة — "
                        + "حدّث نسخة اللاب لـ 0.5.0 وجرّب تاني";
                notifyListener();
            }
            return;
        }
        pcCamFramesReceived++;
        pcCamBytes += len;
        pcCamLastFrameAt = System.currentTimeMillis();
        if (!pcCamActive) {
            pcCamActive = true;
            pcCamStatus = "كاميرا اللاب شغالة وبتعرض هنا دلوقتي";
            addLog(pcCamStatus);
        }
 // FPS over a rolling 1s window of received frames.
        long now = pcCamLastFrameAt;
        if (pcCamFpsWindowStart == 0) pcCamFpsWindowStart = now;
        pcCamFpsWindowCount++;
        long span = now - pcCamFpsWindowStart;
        if (span >= 1000) {
            pcCamFps = pcCamFpsWindowCount * 1000.0 / span;
            pcCamFpsWindowStart = now;
            pcCamFpsWindowCount = 0;
        }
        pcCamJpeg = jpeg;
 // Latest-frame coalescing: decode off the reader/UI threads, keep at
 // most one pending frame; anything overwritten counts as dropped.
        synchronized (this) {
            if (pcCamPendingJpeg != null) pcCamFramesDropped++;
            pcCamPendingJpeg = jpeg;
            if (pcCamDecoding) { notifyListener(); return; }
            pcCamDecoding = true;
        }
        final int gen = pcCamGeneration;
        execTask(() -> decodePcCamLoop(gen));
        notifyListener();
    }

    private void decodePcCamLoop(int gen) {
        while (true) {
            byte[] jpeg;
            synchronized (this) {
                jpeg = pcCamPendingJpeg;
                pcCamPendingJpeg = null;
                if (jpeg == null || gen != pcCamGeneration) {
                    pcCamDecoding = false;
                    return;
                }
            }
            try {
                BitmapFactory.Options bounds = new BitmapFactory.Options();
                bounds.inJustDecodeBounds = true;
                BitmapFactory.decodeByteArray(jpeg, 0, jpeg.length, bounds);
                if (bounds.outWidth <= 0 || bounds.outHeight <= 0
                        || bounds.outWidth > 2560 || bounds.outHeight > 1440) {
                    pcCamDecodeFailed++;
                    continue;
                }
                Bitmap bmp = BitmapFactory.decodeByteArray(jpeg, 0, jpeg.length);
                if (bmp != null && gen == pcCamGeneration && pcCamRequested) {
                    pcCamBitmap = bmp;
                    pcCamWidth = bmp.getWidth();
                    pcCamHeight = bmp.getHeight();
                    pcCamFramesDecoded++;
                } else if (bmp == null) {
                    pcCamDecodeFailed++;
                }
            } catch (Throwable t) {
                pcCamDecodeFailed++;
            }
            notifyListener();
        }
    }

    String pcCamDiagnostics() {
        return "إطارات وصلت " + pcCamFramesReceived
                + " · اتعرضت " + pcCamFramesDecoded
                + " · اتخطت " + pcCamFramesDropped
                + " · فشل فك " + pcCamDecodeFailed
                + " · " + (pcCamBytes / 1024) + "KB"
                + (pcCamWidth > 0 ? " · " + pcCamWidth + "×" + pcCamHeight : "")
                + " · " + String.format(Locale.US, "%.1f", pcCamFps) + "fps";
    }

    private void updateWebcamNotification() {
        NotificationManager nm = (NotificationManager)
                getSystemService(Context.NOTIFICATION_SERVICE);
        if (nm == null) return;
        if (!webcamActive) {
            nm.cancel(1006);
            return;
        }
 // getForegroundService: a plain getService PendingIntent can be
 // refused as a background service start on Android 12+.
        PendingIntent stop = PendingIntent.getForegroundService(this, 8,
                new Intent(this, LinkService.class).setAction(ACTION_STOP_WEBCAM),
                PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE);
        Notification n = new Notification.Builder(this, CH_ALERT)
                .setVisibility(Notification.VISIBILITY_SECRET)
                .setSmallIcon(R.drawable.ic_tile)
                .setContentTitle("الويب كام شغال")
                .setContentText("كاميرا الموبايل بتبعت للكمبيوتر دلوقتي — اضغط إيقاف في أي وقت")
                .setCategory(Notification.CATEGORY_CALL)
                .setOngoing(true)
                .addAction(new Notification.Action.Builder(
                        R.drawable.ic_tile, "إيقاف الويب كام", stop).build())
                .setContentIntent(openAppIntent())
                .build();
        nm.notify(1006, n);
    }

 // ---- panic disconnect ---------------------------------------------------------
    void panicDisconnect() {
        Session s = session;
        String peerId = s == null ? null : s.peerId;
        String peerName = s == null ? null : s.peerName;
        if (webcam != null) webcam.stop("قطع فوري — وقفنا الويب كام");
        stopPcCamera("قطع فوري — وقفنا عرض كاميرا اللاب", false);
        synchronized (sessionLock) {
            if (peerId != null) store.removeTrusted(peerId);
            store.clearLastPeer();
        }
        if (peerId != null) purgeTransfersForPeer(peerId);
        cancelReconnect(true);
        closeSession("قطع فوري (زر الذعر)");
        addLog("زر الذعر: قطعنا الاتصال"
                + (peerName != null ? " مع " + peerName + " ولغينا إقرانه" : "")
                + " — الاتصال الجاي هيحتاج إقران من الأول");
        notifyListener();
    }

    private void vibrateAlert() {
        try {
            Vibrator v = (Vibrator) getSystemService(Context.VIBRATOR_SERVICE);
            if (v == null) return;
            long[] pattern = {0, 500, 250, 500, 250, 800};
            if (Build.VERSION.SDK_INT >= 26) {
                v.vibrate(VibrationEffect.createWaveform(pattern, -1));
            } else {
                v.vibrate(pattern, -1);
            }
        } catch (Exception ignored) {}
    }

 // ---- ring -----------------------------------------------------------------
    private void startRing(String from) {
        stopRing();
        ringing = true;
        addLog(from + " بيدوّر على الموبايل — بنرن بصوت المنبه");
        try {
            Uri alarm = RingtoneManager.getDefaultUri(RingtoneManager.TYPE_ALARM);
            if (alarm == null) alarm = RingtoneManager.getDefaultUri(RingtoneManager.TYPE_RINGTONE);
            ringtone = RingtoneManager.getRingtone(this, alarm);
            if (ringtone != null) {
                if (Build.VERSION.SDK_INT >= 28) ringtone.setAudioAttributes(new AudioAttributes.Builder()
                        .setUsage(AudioAttributes.USAGE_ALARM)
                        .setContentType(AudioAttributes.CONTENT_TYPE_SONIFICATION)
                        .build());
                ringtone.play(); // alarm stream: sounds even in silent mode
            }
        } catch (Exception e) {
            addLog("مش قادرين نشغل صوت الرنين: " + e.getMessage());
        }
        try {
            Vibrator v = (Vibrator) getSystemService(Context.VIBRATOR_SERVICE);
            if (v != null) {
                long[] pattern = {0, 600, 300, 600, 300, 600};
                if (Build.VERSION.SDK_INT >= 26) {
                    v.vibrate(VibrationEffect.createWaveform(pattern, 0));
                } else {
                    v.vibrate(pattern, 0);
                }
            }
        } catch (Exception ignored) {}
        NotificationManager nm = (NotificationManager) getSystemService(Context.NOTIFICATION_SERVICE);
        if (nm != null) {
            PendingIntent stop = PendingIntent.getService(this, 7,
                    new Intent(this, LinkService.class).setAction(ACTION_STOP_RING),
                    PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE);
            Notification n = new Notification.Builder(this, CH_ALERT)
                    .setVisibility(Notification.VISIBILITY_SECRET)
                    .setSmallIcon(R.drawable.ic_tile)
                    .setContentTitle("📞 " + from + " بيدوّر على موبايلك")
                    .setContentText("دجن لينك بيرن بصوت المنبه — اضغط إيقاف لما تلاقيه")
                    .setCategory(Notification.CATEGORY_ALARM)
                    .setOngoing(true)
                    .addAction(new Notification.Action.Builder(R.drawable.ic_tile, "إيقاف الرنين", stop).build())
                    .setContentIntent(openAppIntent())
                    .build();
            nm.notify(1003, n);
        }
        main.postDelayed(this::stopRing, 60_000);
        notifyListener();
    }

    void stopRing() {
        if (ringtone != null) {
            try { ringtone.stop(); } catch (Exception ignored) {}
            ringtone = null;
        }
        try {
            Vibrator v = (Vibrator) getSystemService(Context.VIBRATOR_SERVICE);
            if (v != null) v.cancel();
        } catch (Exception ignored) {}
        NotificationManager nm = (NotificationManager) getSystemService(Context.NOTIFICATION_SERVICE);
        if (nm != null) nm.cancel(1003);
        if (ringing) {
            ringing = false;
            notifyListener();
        }
    }

 // ---- battery / status -------------------------------------------------------
    private final BroadcastReceiver batteryReceiver = new BroadcastReceiver() {
        @Override public void onReceive(Context ctx, Intent intent) {
            int level = intent.getIntExtra(BatteryManager.EXTRA_LEVEL, -1);
            int scale = intent.getIntExtra(BatteryManager.EXTRA_SCALE, 100);
            int status = intent.getIntExtra(BatteryManager.EXTRA_STATUS, -1);
            batteryLevel = (level >= 0 && scale > 0) ? level * 100 / scale : -1;
            charging = status == BatteryManager.BATTERY_STATUS_CHARGING
                    || status == BatteryManager.BATTERY_STATUS_FULL;
            String alert = null;
            boolean low = batteryLevel >= 0 && batteryLevel <= 20 && !charging;
            boolean full = batteryLevel >= 100 && charging;
            if (low && !wasLow) alert = "low_battery";
            if (full && !wasFull) alert = "charge_complete";
            wasLow = low;
            wasFull = full;
            Session s = session;
            long now = System.currentTimeMillis();
            if (s != null && s.established && !s.guest && s.proofReceived
                    && (alert != null || now - lastStatusSent > 60_000)) {
                sendStatus(s, alert);
                if (alert != null) {
                    addLog("بعتنا تنبيه للكمبيوتر: "
                            + ("low_battery".equals(alert) ? "بطارية منخفضة " + batteryLevel + "%"
                                    : "اكتمل الشحن"));
                }
            }
            notifyListener();
        }
    };

    private void registerBattery() {
        registerReceiver(batteryReceiver, new IntentFilter(Intent.ACTION_BATTERY_CHANGED));
    }

    int batteryLevel() { return batteryLevel; }
    boolean isCharging() { return charging; }

    private void sendStatus(Session s, String alert) {
        try {
            JSONObject m = msg("status")
                    .put("name", store.deviceName())
                    .put("battery", batteryLevel)
                    .put("charging", charging);
            if (alert != null) m.put("alert", alert);
            sendJson(s, m);
            lastStatusSent = System.currentTimeMillis();
        } catch (Exception ignored) {}
    }

    void refreshStatus() {
        Session s = session;
        if (s != null && s.established && !s.guest && s.proofReceived) {
            sendStatus(s, null);
        }
    }

 // ---- notifications ------------------------------------------------------------
    private void createChannels() {
        NotificationManager nm = (NotificationManager) getSystemService(Context.NOTIFICATION_SERVICE);
        if (nm == null) return;
        nm.createNotificationChannel(new NotificationChannel(CH_LINK,
                "اتصال دجن لينك", NotificationManager.IMPORTANCE_LOW));
        nm.createNotificationChannel(new NotificationChannel(CH_ALERT,
                "تنبيهات دجن لينك", NotificationManager.IMPORTANCE_HIGH));
    }

    private PendingIntent openAppIntent() {
        return PendingIntent.getActivity(this, 1,
                new Intent(this, MainActivity.class)
                        .addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP),
                PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE);
    }

    private Notification buildNotification() {
        Session s = session;
        String text;
        if (s != null && s.established) {
            text = "متصل بـ " + s.peerName
                    + " • بطارية " + batteryLevel + "%" + (charging ? " ⚡" : "");
        } else if (s != null) {
 // No SAS in notifications: they are visible on the lock
 // screen and to notification-listener apps. The code lives
 // in the app UI where the user compares it.
            text = "إقران مع " + s.peerName + " — افتح التطبيق لتأكيد الرمز";
        } else {
            text = "بيكتشف الأجهزة على شبكتك المحلية — من غير حساب ومن غير سحابة";
        }
        PendingIntent stop = PendingIntent.getService(this, 2,
                new Intent(this, LinkService.class).setAction(ACTION_STOP),
                PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE);
        PendingIntent clip = PendingIntent.getActivity(this, 3,
                new Intent(this, ClipboardSendActivity.class)
                        .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK),
                PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE);
        return new Notification.Builder(this, CH_LINK)
                .setVisibility(Notification.VISIBILITY_SECRET)
                .setSmallIcon(R.drawable.ic_tile)
                .setContentTitle("دجن لينك")
                .setContentText(text)
                .setOngoing(true)
                .setContentIntent(openAppIntent())
                .addAction(new Notification.Action.Builder(R.drawable.ic_tile, "ابعت الحافظة", clip).build())
                .addAction(new Notification.Action.Builder(R.drawable.ic_tile, "إيقاف", stop).build())
                .build();
    }

    private void updateNotification() {
        NotificationManager nm = (NotificationManager) getSystemService(Context.NOTIFICATION_SERVICE);
        if (nm != null && running) nm.notify(NOTIF_ID, buildNotification());
    }

    private void notifyAlert(String title, String body) {
        NotificationManager nm = (NotificationManager) getSystemService(Context.NOTIFICATION_SERVICE);
        if (nm == null) return;
        Notification n = new Notification.Builder(this, CH_ALERT)
                .setVisibility(Notification.VISIBILITY_SECRET)
                .setSmallIcon(R.drawable.ic_tile)
                .setContentTitle(title)
                .setContentText(body)
                .setStyle(new Notification.BigTextStyle().bigText(body))
                .setAutoCancel(true)
                .setContentIntent(openAppIntent())
                .build();
        nm.notify((int) (System.currentTimeMillis() % 100000) + 2000, n);
    }

    private void notifyPairing(Session s) {
        NotificationManager nm = (NotificationManager) getSystemService(Context.NOTIFICATION_SERVICE);
        if (nm == null) return;
        Notification n = new Notification.Builder(this, CH_ALERT)
                .setVisibility(Notification.VISIBILITY_SECRET)
                .setSmallIcon(R.drawable.ic_tile)
                .setContentTitle("طلب إقران من " + s.peerName)
                .setContentText("افتح دجن لينك وقارن رمز التأكيد باللي على الكمبيوتر قبل ما تأكد")
                .setAutoCancel(true)
                .setContentIntent(openAppIntent())
                .build();
        nm.notify(1004, n);
    }

    private void notifyFileOffer(Offer o) {
        NotificationManager nm = (NotificationManager) getSystemService(Context.NOTIFICATION_SERVICE);
        if (nm == null) return;
        PendingIntent accept = PendingIntent.getService(this, o.transferId.hashCode(),
                new Intent(this, LinkService.class).setAction(ACTION_ACCEPT)
                        .putExtra("transferId", o.transferId),
                PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE);
        PendingIntent reject = PendingIntent.getService(this, o.transferId.hashCode() + 1,
                new Intent(this, LinkService.class).setAction(ACTION_REJECT)
                        .putExtra("transferId", o.transferId),
                PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE);
        Notification n = new Notification.Builder(this, CH_ALERT)
                .setVisibility(Notification.VISIBILITY_SECRET)
                .setSmallIcon(R.drawable.ic_tile)
                .setContentTitle(o.from + " عاوز يبعت ملف")
                .setContentText(o.name + " (" + Protocol.humanBytes(o.size) + ")")
                .setAutoCancel(true)
                .setContentIntent(openAppIntent())
                .addAction(new Notification.Action.Builder(R.drawable.ic_tile, "قبول", accept).build())
                .addAction(new Notification.Action.Builder(R.drawable.ic_tile, "رفض", reject).build())
                .build();
        // One notification per offer: a constant id overwrote the
        // previous offer's accept/reject actions.
        nm.notify(1005 + (o.transferId.hashCode() & 0x3fff), n);
    }

    private void acquireWakeLock() {
        try {
            if (wakeLock == null) {
                PowerManager pm = (PowerManager) getSystemService(Context.POWER_SERVICE);
                if (pm != null) {
                    wakeLock = pm.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "djnlink:session");
                    wakeLock.setReferenceCounted(false);
                }
            }
            if (wakeLock != null && !wakeLock.isHeld()) wakeLock.acquire(6 * 60 * 60 * 1000L);
        } catch (Exception ignored) {}
    }

    private void releaseWakeLock() {
        try {
            if (wakeLock != null && wakeLock.isHeld()) wakeLock.release();
        } catch (Exception ignored) {}
    }
}
