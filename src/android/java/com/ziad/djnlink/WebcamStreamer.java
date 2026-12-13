package com.ziad.djnlink;

import android.Manifest;
import android.content.Context;
import android.content.pm.PackageManager;
import android.graphics.ImageFormat;
import android.graphics.SurfaceTexture;
import android.hardware.camera2.CameraAccessException;
import android.hardware.camera2.CameraCaptureSession;
import android.hardware.camera2.CameraCharacteristics;
import android.hardware.camera2.CameraDevice;
import android.hardware.camera2.CameraManager;
import android.hardware.camera2.CaptureRequest;
import android.media.Image;
import android.media.ImageReader;
import android.os.Handler;
import android.os.HandlerThread;
import android.util.Size;
import android.view.Surface;

import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;

/**
 * Phone-as-webcam sender: Camera2 JPEG frames streamed as encrypted
 * kind 'V' frames to the paired PC preview.
 *
 * v0.4.1 audit fixes (Ziad: PC preview black, phone said streaming):
 *  - The PC was never told the stream started/stopped (it listens for
 *    webcam_started/webcam_stopped), so it kept re-requesting start every
 *    few seconds. Host now acks every start/stop, duplicates included.
 *  - A momentarily full send queue shed a frame by returning false, and
 *    the streamer treated that as "connection dropped" and stopped the
 *    whole stream. Shed != disconnected now: only a dead session stops us.
 *  - Duplicate webcam_start while opening created extra camera threads;
 *    start is now idempotent in both opening and streaming states.
 *  - Counters (captured / queued / written-to-socket / shed / oversize)
 *    plus actual fps are surfaced in التحكم and the activity log, so a
 *    black preview is diagnosable from the phone alone.
 *  - No first frame within 4s of session configure = honest failure with
 *    a stopped ack, instead of claiming "streaming" forever.
 */
final class WebcamStreamer {
    /** sendVideoFrame result: frame queued for the writer thread. */
    static final int SEND_QUEUED = 1;
    /** Frame shed under load (queue full). Stream must keep going. */
    static final int SEND_SHED = 0;
    /** No live paired session. Only this may stop the stream. */
    static final int SEND_DISCONNECTED = -1;

    interface Host {
        int sendVideoFrame(byte[] jpeg);
        /** forceAck: re-send webcam_started/stopped even if state unchanged
         *  (duplicate start/stop requests from the PC). */
        void onWebcamState(boolean active, String status, boolean forceAck);
        void log(String msg);
        /** Transport counters owned by LinkService (written frames/bytes,
         *  queue depth) for the combined stats line. */
        String transportStats();
    }

    private final Context ctx;
    private final Host host;
    private HandlerThread thread;
    private Handler handler;
    private CameraDevice camera;
    private CameraCaptureSession session;
    private ImageReader reader;
    private SurfaceTexture dummyTexture;
    private Surface dummySurface;
    volatile boolean active = false;
    private volatile boolean starting = false;
    private long lastFrameAt = 0;
    private int minFrameGapMs = 1000 / 15;
    private int jpegQuality = 72;
    private CaptureRequest.Builder requestBuilder;

 // Requested vs actual stream parameters (reported honestly).
    volatile int reqWidth = 0, reqHeight = 0, reqFps = 0;
    volatile int streamWidth = 0, streamHeight = 0, streamFpsCap = 0;
 // Counters, reset per start.
    volatile long framesCaptured = 0, framesQueued = 0, framesShed = 0,
            framesOversize = 0, framesRateSkipped = 0, framesInvalid = 0,
            bytesQueued = 0;
    private long statsWindowStart = 0, statsWindowQueued = 0, statsWindowShed = 0;
    private volatile double actualFps = 0;
    private long lastStatsLogAt = 0, lastDuplicateLogAt = 0;
    private volatile int generation = 0;
    private long lastStopAt = 0, lastDuplicateAckAt = 0;

    WebcamStreamer(Context ctx, Host host) {
        this.ctx = ctx.getApplicationContext();
        this.host = host;
    }

    boolean busy() { return active || starting; }

    boolean hasPermission() {
        return ctx.checkSelfPermission(Manifest.permission.CAMERA)
                == PackageManager.PERMISSION_GRANTED;
    }

    synchronized void start(int reqW, int reqH, int reqFpsIn) {
        if (active || starting) {
 // Duplicate start (PC retry loop): never open a second camera,
 // just re-ack so the PC leaves its "camera stopped" state.
            long now = System.currentTimeMillis();
            if (now - lastDuplicateLogAt > 5000) {
                lastDuplicateLogAt = now;
                host.log("طلب تشغيل ويب كام مكرر — الستريم شغال أصلاً، أكدنا للكمبيوتر بس");
            }
 // Throttle duplicate acks too: a peer spamming start must
 // not spam the state notification/log path at line rate.
            if (now - lastDuplicateAckAt >= 2000) {
                lastDuplicateAckAt = now;
                host.onWebcamState(active, statusLine(), active);
            }
            return;
        }
 // Start/stop flapping (peer loop) flashes the camera and
 // churns threads; enforce a short cooldown after any stop.
        if (System.currentTimeMillis() - lastStopAt < 1500) {
            host.onWebcamState(false,
                    "الويب كام لسه واقف من لحظة — استنى ثانية وجرّب تاني", true);
            return;
        }
        if (!hasPermission()) {
            host.onWebcamState(false,
                    "الويب كام محتاج إذن الكاميرا — فعّله من تبويب التحكم في التطبيق", true);
            host.log("الكمبيوتر طلب الويب كام بس إذن الكاميرا مش ممنوح");
            return;
        }
 // Normalize portrait requests (720x1280) to the landscape stream the
 // PC preview expects; cap fps at what JPEG-over-LAN can sustain.
        int w = reqW <= 0 ? 1280 : reqW;
        int h = reqH <= 0 ? 720 : reqH;
        if (w < h) { int t = w; w = h; h = t; }
        reqWidth = Math.max(320, Math.min(1280, w));
        reqHeight = Math.max(240, Math.min(720, h));
        reqFps = reqFpsIn <= 0 ? 15 : reqFpsIn;
        streamFpsCap = Math.max(1, Math.min(30, reqFps));
        minFrameGapMs = 1000 / streamFpsCap;
        jpegQuality = streamFpsCap > 15 ? 60 : 72;
        framesCaptured = framesQueued = framesShed = framesOversize = 0;
        framesRateSkipped = framesInvalid = bytesQueued = 0;
        actualFps = 0;
        statsWindowStart = System.currentTimeMillis();
        statsWindowQueued = statsWindowShed = 0;
        lastStatsLogAt = 0;
        lastFrameAt = 0;
        starting = true;
        final int gen = ++generation;
        thread = new HandlerThread("djn-webcam");
        thread.start();
        handler = new Handler(thread.getLooper());
        final int fw = reqWidth, fh = reqHeight;
        handler.post(() -> openCamera(gen, fw, fh));
 // Hard 30-minute cap: a forgotten/peer-held stream must not run
 // the camera indefinitely.
        handler.postDelayed(() -> {
            if (gen == generation && (active || starting)) {
                stop("الويب كام وقف تلقائياً بعد 30 دقيقة — شغّله تاني لو محتاجه");
            }
        }, 30L * 60 * 1000);
    }

    private void openCamera(int gen, int reqW, int reqH) {
 // stop() may have run before this posted task: opening now
 // would flash the camera on after the user/PC stopped it.
        if (gen != generation) return;
        try {
            CameraManager cm = (CameraManager) ctx.getSystemService(Context.CAMERA_SERVICE);
            if (cm == null) throw new IllegalStateException("خدمة الكاميرا مش متاحة");
            String chosen = null;
            Size chosenSize = null;
            for (String id : cm.getCameraIdList()) {
                CameraCharacteristics ch = cm.getCameraCharacteristics(id);
                Integer facing = ch.get(CameraCharacteristics.LENS_FACING);
                if (facing == null || facing != CameraCharacteristics.LENS_FACING_BACK) continue;
                chosen = id;
                Size[] sizes = ch.get(CameraCharacteristics.SCALER_STREAM_CONFIGURATION_MAP)
                        .getOutputSizes(ImageFormat.JPEG);
                chosenSize = pickSize(sizes, reqW, reqH);
                break;
            }
            if (chosen == null) { // fall back to any camera
                String[] ids = cm.getCameraIdList();
                if (ids.length == 0) throw new IllegalStateException("مفيش كاميرا على الجهاز");
                chosen = ids[0];
                CameraCharacteristics ch = cm.getCameraCharacteristics(chosen);
                Size[] sizes = ch.get(CameraCharacteristics.SCALER_STREAM_CONFIGURATION_MAP)
                        .getOutputSizes(ImageFormat.JPEG);
                chosenSize = pickSize(sizes, reqW, reqH);
            }
            if (chosenSize == null) {
                throw new IllegalStateException(
                        "كاميرا الجهاز ما بتدعمش مقاس بث آمن (لحد 1920×1080)");
            }
            final Size size = chosenSize;
            streamWidth = size.getWidth();
            streamHeight = size.getHeight();
 // Locals first: a stop+restart may run a newer openCamera
 // concurrently, and this stale attempt must only ever close
 // its OWN objects, never the new stream's fields.
            ImageReader myReader = ImageReader.newInstance(
                    size.getWidth(), size.getHeight(), ImageFormat.JPEG, 3);
            Handler myHandler = handler;
            myReader.setOnImageAvailableListener(r -> onFrame(gen, r), myHandler);
 // Some OEMs require a preview surface in the session.
            SurfaceTexture myTexture = new SurfaceTexture(0);
            myTexture.setDefaultBufferSize(size.getWidth(), size.getHeight());
            Surface mySurface = new Surface(myTexture);
            synchronized (this) {
            if (gen != generation) { // stopped while we were setting up
                try { myReader.close(); } catch (Exception ignored) {}
                try { mySurface.release(); } catch (Exception ignored) {}
                try { myTexture.release(); } catch (Exception ignored) {}
                return;
            }
            reader = myReader;
            dummyTexture = myTexture;
            dummySurface = mySurface;
            cm.openCamera(chosen, new CameraDevice.StateCallback() {
                @Override public void onOpened(CameraDevice device) {
 // Check-and-assign under the same lock as stop():
 // previously stop() could run between the gen check
 // and the assignment, resurrecting a live camera
 // after the user/PC stopped it.
                    synchronized (WebcamStreamer.this) {
                        if (gen != generation) { device.close(); return; }
                        camera = device;
                    }
                    createSession(gen, size);
                }
                @Override public void onDisconnected(CameraDevice device) {
                    device.close();
                    fail(gen, "الكاميرا اتفصلت");
                }
                @Override public void onError(CameraDevice device, int error) {
                    device.close();
                    fail(gen, "خطأ في الكاميرا (" + error + ") — ممكن تكون مستخدمة من تطبيق تاني");
                }
            }, myHandler);
            } // synchronized: stale-check + open are atomic vs stop/start
        } catch (SecurityException e) {
            fail(gen, "إذن الكاميرا مش ممنوح");
        } catch (Exception e) {
            fail(gen, "مش قادرين نشغل الكاميرا: " + e.getMessage());
        }
    }

    private Size pickSize(Size[] sizes, int reqW, int reqH) {
        if (sizes == null || sizes.length == 0) return null;
        Size best = null;
        double bestScore = Double.MAX_VALUE;
        double reqAspect = (double) reqW / reqH;
        for (Size s : sizes) {
            if (s.getWidth() > 1280 || s.getHeight() > 720) continue;
 // Prefer requested size, then 16:9-ish aspect for the PC preview.
            double score = Math.abs(s.getWidth() - reqW) + Math.abs(s.getHeight() - reqH)
                    + 300 * Math.abs((double) s.getWidth() / s.getHeight() - reqAspect);
            if (score < bestScore) { bestScore = score; best = s; }
        }
        if (best != null) return best;
 // Nothing within caps: smallest available, but never an
 // unbounded size (a 4K-only HAL would produce oversize
 // frames forever / OOM the trim copy).
        Size smallest = sizes[0];
        for (Size s : sizes) {
            if ((long) s.getWidth() * s.getHeight()
                    < (long) smallest.getWidth() * smallest.getHeight()) smallest = s;
        }
        return smallest.getWidth() <= 1920 && smallest.getHeight() <= 1080
                ? smallest : null;
    }

    private void createSession(int gen, Size size) {
        try {
            synchronized (this) {
                if (gen != generation || camera == null || reader == null
                        || dummySurface == null) return;
            }
            List<Surface> surfaces = new ArrayList<>(
                    Arrays.asList(reader.getSurface(), dummySurface));
            camera.createCaptureSession(surfaces, new CameraCaptureSession.StateCallback() {
                @Override public void onConfigured(CameraCaptureSession s) {
                  synchronized (WebcamStreamer.this) {
                    if (gen != generation) { s.close(); return; }
                    session = s;
                    try {
                        CaptureRequest.Builder b =
                                camera.createCaptureRequest(CameraDevice.TEMPLATE_RECORD);
                        requestBuilder = b;
                        b.addTarget(reader.getSurface());
                        b.addTarget(dummySurface);
                        b.set(CaptureRequest.CONTROL_AF_MODE,
                                CaptureRequest.CONTROL_AF_MODE_CONTINUOUS_VIDEO);
                        b.set(CaptureRequest.JPEG_QUALITY, (byte) jpegQuality);
                        s.setRepeatingRequest(b.build(), null, handler);
                        starting = false;
                        active = true;
                        host.onWebcamState(true, statusLine(), true);
                        host.log("الويب كام اشتغل " + size.getWidth() + "×" + size.getHeight()
                                + " (المطلوب " + reqWidth + "×" + reqHeight + "، "
                                + reqFps + " إطار/ثانية — هنبعت لحد " + streamFpsCap + ")");
 // Watchdog: "streaming" with zero frames is the black
 // preview bug — fail honestly instead of lying.
                        handler.postDelayed(() -> {
                            if (gen == generation && active && framesCaptured == 0) {
                                fail(gen, "الكاميرا فتحت بس مفيش إطارات وصلت — جرّب تقفل أي تطبيق بيستخدم الكاميرا وتشغّل تاني");
                            }
                        }, 4000);
                    } catch (CameraAccessException e) {
                        fail(gen, "مش قادرين نبدأ بث الكاميرا: " + e.getMessage());
                    }
                  }
                }
                @Override public void onConfigureFailed(CameraCaptureSession s) {
                    fail(gen, "إعداد جلسة الكاميرا فشل على الجهاز ده");
                }
            }, handler);
        } catch (Exception e) {
            fail(gen, "مش قادرين نجهز الكاميرا: " + e.getMessage());
        }
    }

    private void onFrame(int gen, ImageReader r) {
        Image image = null;
        try {
            image = r.acquireLatestImage();
            if (image == null || !active || gen != generation) return;
            framesCaptured++;
            long now = System.currentTimeMillis();
            if (now - lastFrameAt < minFrameGapMs) { framesRateSkipped++; return; }
            ByteBuffer buf = image.getPlanes()[0].getBuffer();
            if (buf.remaining() > 1536 * 1024) {
                framesOversize++;
                lastFrameAt = now;
                stepQualityDown("إطار أكبر من الحد");
                return;
            }
            byte[] raw = new byte[buf.remaining()];
            buf.get(raw);
            byte[] jpeg = trimJpeg(raw);
            if (jpeg == null) { framesInvalid++; lastFrameAt = now; return; }
            if (jpeg.length > 950 * 1024) {
                framesOversize++;
                lastFrameAt = now;
                stepQualityDown("إطار أكبر من الحد");
                return;
            }
            lastFrameAt = now;
            int result;
 // Send under the stop() lock with a fresh gen check: a
 // frame must never leave after stop was acknowledged.
            synchronized (this) {
                if (!active || gen != generation) return;
                result = host.sendVideoFrame(jpeg);
            }
            if (result == SEND_QUEUED) {
                framesQueued++;
                bytesQueued += jpeg.length;
                statsWindowQueued++;
            } else if (result == SEND_SHED) {
 // Queue momentarily full: drop this frame, keep streaming.
 // (Previously this stopped the whole webcam.)
                framesShed++;
                statsWindowShed++;
            } else {
                stop("الاتصال بالكمبيوتر وقع — وقفنا الويب كام");
                return;
            }
            maybeReportStats(now);
        } catch (Exception ignored) {
        } finally {
            if (image != null) image.close();
        }
    }

    /** Some HALs pad the JPEG buffer; trim to the EOI marker and validate SOI. */
    private static byte[] trimJpeg(byte[] raw) {
        if (raw.length < 4 || (raw[0] & 0xff) != 0xff || (raw[1] & 0xff) != 0xd8) return null;
        for (int i = raw.length - 2; i >= 2; i--) {
            if ((raw[i] & 0xff) == 0xff && (raw[i + 1] & 0xff) == 0xd9) {
                if (i + 2 == raw.length) return raw;
                byte[] trimmed = new byte[i + 2];
                System.arraycopy(raw, 0, trimmed, 0, i + 2);
                return trimmed;
            }
        }
        return null; // no EOI: truncated frame, do not send garbage
    }

    private synchronized void stepQualityDown(String why) {
        if (jpegQuality <= 40 || session == null || requestBuilder == null) return;
        jpegQuality = Math.max(40, jpegQuality - 8);
        requestBuilder.set(CaptureRequest.JPEG_QUALITY, (byte) jpegQuality);
        try {
            session.setRepeatingRequest(requestBuilder.build(), null, handler);
            host.log("قللنا جودة الويب كام لـ " + jpegQuality + " (" + why + ")");
        } catch (Exception ignored) {}
    }

    private void maybeReportStats(long now) {
        long windowMs = now - statsWindowStart;
        if (windowMs < 2000) return;
        actualFps = statsWindowQueued * 1000.0 / windowMs;
 // Adapt: shedding a lot means frames are too big for the link.
        if (statsWindowShed > Math.max(4, statsWindowQueued / 2)) {
            stepQualityDown("صف الإرسال بيتملي");
        }
        statsWindowStart = now;
        statsWindowQueued = 0;
        statsWindowShed = 0;
        host.onWebcamState(true, statusLine(), false);
        if (now - lastStatsLogAt >= 5000) {
            lastStatsLogAt = now;
            host.log("إحصائيات الويب كام: " + statsLine());
        }
    }

    String statusLine() {
        if (!active) return starting ? "الويب كام بيفتح…" : "الويب كام واقف";
        return "الويب كام شغال: " + streamWidth + "×" + streamHeight
                + " — الكاميرا بتبعت للكمبيوتر دلوقتي\n" + statsLine();
    }

    String statsLine() {
        return String.format(Locale.US,
                "إطارات: اتصور %d • اتبعت للصف %d (%.1f/ثانية فعلياً، الحد %d)"
                        + " • اتسقط %d • كبير %d • غير صالح %d • %.1f MB",
                framesCaptured, framesQueued, actualFps, streamFpsCap,
                framesShed, framesOversize, framesInvalid,
                bytesQueued / 1048576.0)
                + " • " + host.transportStats();
    }

    synchronized void stop(String reason) {
        lastStopAt = System.currentTimeMillis();
        boolean wasActive = active || starting;
        active = false;
        starting = false;
        generation++;
        teardownQuietly();
 // Always ack a stop (idempotent): the PC may be waiting on
 // webcam_stopped even if we were already idle.
        host.onWebcamState(false, reason == null ? "الويب كام واقف" : reason, true);
        if (wasActive) {
            host.log((reason == null ? "وقفنا الويب كام" : reason)
                    + " — " + statsLine());
        }
    }

    /** Synchronized + generation-checked: camera callbacks, the
     *  watchdog, and stop() race each other; a stale fail must not
     *  tear down (or re-ack over) a newer stream. */
    private synchronized void fail(int gen, String msg) {
        if (gen != generation) return;
        lastStopAt = System.currentTimeMillis();
        boolean wasActive = active || starting;
        active = false;
        starting = false;
        generation++;
        teardownQuietly();
        host.onWebcamState(false, msg, true);
        host.log("الويب كام: " + msg);
        if (wasActive) host.log("إحصائيات الويب كام عند الوقوف: " + statsLine());
    }

    private void teardownQuietly() {
        try { if (session != null) session.close(); } catch (Exception ignored) {}
        session = null;
        try { if (camera != null) camera.close(); } catch (Exception ignored) {}
        camera = null;
        try { if (reader != null) reader.close(); } catch (Exception ignored) {}
        reader = null;
        try { if (dummySurface != null) dummySurface.release(); } catch (Exception ignored) {}
        dummySurface = null;
        try { if (dummyTexture != null) dummyTexture.release(); } catch (Exception ignored) {}
        dummyTexture = null;
        requestBuilder = null;
        if (thread != null) { thread.quitSafely(); thread = null; }
        handler = null;
    }
}
