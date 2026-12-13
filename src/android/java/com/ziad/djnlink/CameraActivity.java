package com.ziad.djnlink;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.Intent;
import android.graphics.Bitmap;
import android.graphics.BitmapFactory;
import android.graphics.Canvas;
import android.graphics.Color;
import android.graphics.ColorMatrix;
import android.graphics.ColorMatrixColorFilter;
import android.graphics.ImageFormat;
import android.graphics.Paint;
import android.graphics.RectF;
import android.graphics.SurfaceTexture;
import android.hardware.camera2.CameraCaptureSession;
import android.hardware.camera2.CameraCharacteristics;
import android.hardware.camera2.CameraDevice;
import android.hardware.camera2.CameraManager;
import android.hardware.camera2.CaptureRequest;
import android.media.Image;
import android.media.ImageReader;
import android.net.Uri;
import android.os.Bundle;
import android.os.Handler;
import android.os.HandlerThread;
import android.util.Size;
import android.view.Gravity;
import android.view.Surface;
import android.view.TextureView;
import android.view.View;
import android.view.ViewGroup;
import android.widget.Button;
import android.widget.FrameLayout;
import android.widget.LinearLayout;
import android.widget.TextView;
import android.widget.Toast;

import com.google.zxing.BinaryBitmap;
import com.google.zxing.MultiFormatReader;
import com.google.zxing.RGBLuminanceSource;
import com.google.zxing.Result;
import com.google.zxing.common.HybridBinarizer;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileOutputStream;
import java.nio.ByteBuffer;
import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Date;
import java.util.List;
import java.util.Locale;

/**
 * Camera screen: photo capture (mode=photo — shoot and send to the
 * PC immediately), document scanner (mode=scan) and QR/barcode reader
 * (mode=qr, ZXing core vendored in libs/).
 *
 * Scan: guide frame overlay, capture crops to the guide and boosts
 * contrast, then sends as file_offer kind=scan (PC makes the PDF). If
 * processing fails the full capture is sent, honestly logged.
 * QR: periodic JPEG frames decoded with ZXing; result actions send it as
 * clipboard, type it on the PC (remote_input text), open it as a link,
 * or copy it locally. Camera permission is explained in MainActivity
 * before this screen opens.
 */
public class CameraActivity extends Activity {
    static final String EXTRA_MODE = "mode";
    static final String MODE_SCAN = "scan";
    static final String MODE_QR = "qr";
    static final String MODE_PHOTO = "photo";

    private String mode = MODE_SCAN;
    private TextureView preview;
    private TextView statusText;
    private Button captureBtn;
    private HandlerThread thread;
    private Handler handler;
    private volatile CameraDevice camera;
    private volatile CameraCaptureSession session;
    private volatile ImageReader reader;
    private Surface previewSurface;
    /** Serializes stop vs async camera callbacks (check-and-assign). */
    private final Object cameraLock = new Object();
    private volatile boolean resumed = false;
    private Size previewSize;
    private volatile boolean capturing = false;
    private volatile boolean dialogShown = false;
    /** Bumped on every stop; async camera callbacks from a stopped
     *  attempt must not resurrect/leak the camera after onPause. */
    private volatile int cameraGeneration = 0;
    private volatile boolean opening = false;
    private AlertDialog qrDialog = null;
    private long lastDecodeAt = 0;
    private String lastResult = "";
    /** After dismissing a QR result, suppress the same code briefly so
     *  the dialog does not instantly re-open while still pointing at it. */
    private String suppressedResult = "";
    private long suppressedUntil = 0;
    private final MultiFormatReader qrReader = new MultiFormatReader();

    @Override protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        getWindow().addFlags(android.view.WindowManager.LayoutParams.FLAG_SECURE);
        getWindow().getDecorView().setFilterTouchesWhenObscured(true);
        if (getIntent() != null) {
            String m = getIntent().getStringExtra(EXTRA_MODE);
            if (MODE_QR.equals(m) || MODE_PHOTO.equals(m)) mode = m;
        }
        try { LinkService.ensureStarted(this); } catch (Exception ignored) {}
        buildUi();
        cleanupOldCaptures();
    }

    /** Cache captures (scans/photos) are sensitive documents: prune
     *  anything older than a day so they do not accumulate forever.
     *  Files being sent are minutes old at most, never pruned here. */
    private void cleanupOldCaptures() {
        new Thread(() -> {
            long cutoff = System.currentTimeMillis() - 24L * 60 * 60 * 1000;
            for (String sub : new String[]{"scans", "photos"}) {
                try {
                    File[] files = new File(getCacheDir(), sub).listFiles();
                    if (files == null) continue;
                    for (File f : files) {
                        if (f.isFile() && f.lastModified() < cutoff) f.delete();
                    }
                } catch (Exception ignored) {}
            }
        }).start();
    }

    private void buildUi() {
        FrameLayout root = new FrameLayout(this);
        root.setBackgroundColor(Color.BLACK);
        root.setLayoutDirection(View.LAYOUT_DIRECTION_RTL);

        preview = new TextureView(this);
        preview.setLayoutParams(new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT));
        root.addView(preview);

        if (MODE_SCAN.equals(mode)) {
            GuideView guide = new GuideView(this);
            guide.setLayoutParams(new FrameLayout.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT));
            root.addView(guide);
        }

        LinearLayout bottom = Ui.column(this);
        bottom.setBackgroundColor(Ui.BG2);
        bottom.setPadding(Ui.dp(this, 16), Ui.dp(this, 12), Ui.dp(this, 16), Ui.dp(this, 16));
        FrameLayout.LayoutParams blp = new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT,
                Gravity.BOTTOM);
        bottom.setLayoutParams(blp);

        statusText = Ui.body(this, MODE_SCAN.equals(mode)
                ? "حط الورقة جوه الإطار واضغط «صوّر وابعت» — هتوصل الكمبيوتر وتتحول PDF هناك."
                : MODE_PHOTO.equals(mode)
                    ? "اضغط «صوّر وابعت للاب» والصورة هتروح للاب على طول، "
                        + "وهتتحفظ نسخة منها في معرض الموبايل كمان."
                    : "وجّه الكاميرا على أي QR أو باركود وهنقراه لوحده.");
        bottom.addView(statusText);

        LinearLayout row = Ui.row(this);
        if (MODE_SCAN.equals(mode) || MODE_PHOTO.equals(mode)) {
            captureBtn = Ui.flexButton(this, MODE_PHOTO.equals(mode)
                    ? "صوّر وابعت للاب" : "صوّر وابعت للكمبيوتر", true);
            captureBtn.setOnClickListener(v -> captureScan());
            captureBtn.setEnabled(false); // enabled when preview is live
            row.addView(captureBtn);
        }
        Button close = Ui.flexButton(this, "إغلاق", false);
        close.setOnClickListener(v -> finish());
        row.addView(close);
        bottom.addView(row);
        root.addView(bottom);

        setContentView(root);

        preview.setSurfaceTextureListener(new TextureView.SurfaceTextureListener() {
            @Override public void onSurfaceTextureAvailable(SurfaceTexture st, int w, int h) {
                startCamera();
            }
            @Override public void onSurfaceTextureSizeChanged(SurfaceTexture st, int w, int h) {}
            @Override public boolean onSurfaceTextureDestroyed(SurfaceTexture st) {
                stopCamera();
                return true;
            }
            @Override public void onSurfaceTextureUpdated(SurfaceTexture st) {}
        });
    }

    /** Document guide frame: gold rounded rect with dimmed surroundings. */
    private static final class GuideView extends View {
        private final Paint dim = new Paint();
        private final Paint border = new Paint(Paint.ANTI_ALIAS_FLAG);
        GuideView(Context c) {
            super(c);
            dim.setColor(Color.argb(120, 0, 0, 0));
            border.setColor(Ui.GOLD);
            border.setStyle(Paint.Style.STROKE);
            border.setStrokeWidth(Ui.dp(c, 3));
        }
        static RectF guideRect(int w, int h) {
            float gw = w * 0.86f;
            float gh = Math.min(h * 0.62f, gw * 1.35f);
            float left = (w - gw) / 2f;
            float top = (h - gh) / 2.6f;
            return new RectF(left, top, left + gw, top + gh);
        }
        @Override protected void onDraw(Canvas canvas) {
            super.onDraw(canvas);
            RectF g = guideRect(getWidth(), getHeight());
            canvas.drawRect(0, 0, getWidth(), g.top, dim);
            canvas.drawRect(0, g.bottom, getWidth(), getHeight(), dim);
            canvas.drawRect(0, g.top, g.left, g.bottom, dim);
            canvas.drawRect(g.right, g.top, getWidth(), g.bottom, dim);
            canvas.drawRoundRect(g, Ui.dp(getContext(), 18), Ui.dp(getContext(), 18), border);
        }
    }

 // ---- camera plumbing -------------------------------------------------------
    private void startCamera() {
 // Retryable: a failed open (permission/busy) used to leave the
 // thread alive so every later startCamera() was a no-op and the
 // screen stayed dead until pause/resume.
        if (opening || camera != null) return;
        if (thread == null) {
            thread = new HandlerThread("djn-camera");
            thread.start();
            handler = new Handler(thread.getLooper());
        }
        opening = true;
        final int gen = cameraGeneration;
        handler.post(() -> openCamera(gen));
    }

    private void openCamera(int gen) {
        try {
            if (gen != cameraGeneration) { opening = false; return; }
            CameraManager cm = (CameraManager) getSystemService(Context.CAMERA_SERVICE);
            if (cm == null) throw new IllegalStateException("خدمة الكاميرا مش متاحة");
            String chosen = null;
            Size jpegSize = null;
            for (String id : cm.getCameraIdList()) {
                CameraCharacteristics ch = cm.getCameraCharacteristics(id);
                Integer facing = ch.get(CameraCharacteristics.LENS_FACING);
                if (facing == null || facing != CameraCharacteristics.LENS_FACING_BACK) continue;
                chosen = id;
                android.hardware.camera2.params.StreamConfigurationMap map =
                        ch.get(CameraCharacteristics.SCALER_STREAM_CONFIGURATION_MAP);
                Size[] sizes = map == null ? null : map.getOutputSizes(ImageFormat.JPEG);
                jpegSize = pickJpegSize(sizes);
                previewSize = pickPreviewSize(ch);
                break;
            }
            if (chosen == null) {
                String[] ids = cm.getCameraIdList();
                if (ids.length == 0) throw new IllegalStateException("مفيش كاميرا على الجهاز");
                chosen = ids[0];
                CameraCharacteristics ch = cm.getCameraCharacteristics(chosen);
                android.hardware.camera2.params.StreamConfigurationMap map =
                        ch.get(CameraCharacteristics.SCALER_STREAM_CONFIGURATION_MAP);
                jpegSize = pickJpegSize(map == null ? null
                        : map.getOutputSizes(ImageFormat.JPEG));
                previewSize = pickPreviewSize(ch);
            }
            if (jpegSize == null) {
                showStatus("كاميرا الجهاز ما بتدعمش مقاس تصوير آمن");
                opening = false;
                return;
            }
            ImageReader myReader = ImageReader.newInstance(
                    jpegSize.getWidth(), jpegSize.getHeight(), ImageFormat.JPEG, 3);
            myReader.setOnImageAvailableListener(this::onJpeg, handler);
            if (gen != cameraGeneration) {
                myReader.close();
                opening = false;
                return;
            }
            reader = myReader;
            cm.openCamera(chosen, new CameraDevice.StateCallback() {
                @Override public void onOpened(CameraDevice device) {
 // Check-and-assign under the stop lock: stopCamera
 // could otherwise run between the gen check and
 // the assignment, leaving a live camera behind a
 // paused/finished UI.
                    synchronized (cameraLock) {
                        if (gen != cameraGeneration) {
                            device.close();
                            return;
                        }
                        camera = device;
                    }
                    createSession(gen);
                }
                @Override public void onDisconnected(CameraDevice device) {
                    device.close();
                    if (gen != cameraGeneration) return;
                    camera = null;
                    opening = false;
                    setCaptureEnabled(false);
                    showStatus("الكاميرا اتفصلت — اقفل وافتح تاني");
                }
                @Override public void onError(CameraDevice device, int error) {
                    device.close();
                    if (gen != cameraGeneration) return;
                    camera = null;
                    opening = false;
                    setCaptureEnabled(false);
                    showStatus("خطأ في الكاميرا (" + error
                            + ") — ممكن تكون مستخدمة من تطبيق تاني أو الويب كام شغال. "
                            + "اقفل اللي بيستخدمها وارجع للشاشة دي وهنحاول تاني.");
                }
            }, handler);
        } catch (SecurityException e) {
            opening = false;
            showStatus("إذن الكاميرا مش ممنوح — فعّله من: الإعدادات ← التطبيقات "
                    + "← Djn Link ← الأذونات ← الكاميرا، وبعدين ارجع هنا.");
        } catch (Exception e) {
            opening = false;
            showStatus("مش قادرين نشغل الكاميرا: " + e.getMessage()
                    + " — تأكد إن مفيش تطبيق تاني أو الويب كام بيستخدمها وارجع للشاشة.");
        }
    }

    private void setCaptureEnabled(boolean enabled) {
        runOnUiThread(() -> {
            if (captureBtn != null && !capturing) captureBtn.setEnabled(enabled);
        });
    }

    private Size pickJpegSize(Size[] sizes) {
        if (sizes == null || sizes.length == 0) return null;
        Size best = null;
        for (Size s : sizes) {
            long px = (long) s.getWidth() * s.getHeight();
 // Scan wants detail; QR wants speed. Cap both sensibly.
            long cap = MODE_QR.equals(mode) ? 2_100_000L : 12_000_000L;
            if (px > cap) continue;
            if (best == null || px > (long) best.getWidth() * best.getHeight()) best = s;
        }
        if (best != null) return best;
 // All sizes above cap: smallest, never the largest (the old
 // fallback could pick 50MP and OOM the scan/QR decode).
        Size smallest = sizes[0];
        for (Size sz : sizes) {
            if ((long) sz.getWidth() * sz.getHeight()
                    < (long) smallest.getWidth() * smallest.getHeight()) {
                smallest = sz;
            }
        }
        return (long) smallest.getWidth() * smallest.getHeight() <= 16_000_000L
                ? smallest : null;
    }

    private Size pickPreviewSize(CameraCharacteristics ch) {
        android.hardware.camera2.params.StreamConfigurationMap map =
                ch.get(CameraCharacteristics.SCALER_STREAM_CONFIGURATION_MAP);
        Size[] sizes = map == null ? null : map.getOutputSizes(SurfaceTexture.class);
        if (sizes == null || sizes.length == 0) return new Size(1280, 720);
        Size best = null;
        for (Size s : sizes) {
            if (s.getWidth() > 1920 || s.getHeight() > 1080) continue;
            if (best == null || s.getWidth() > best.getWidth()) best = s;
        }
        return best != null ? best : sizes[0];
    }

    private void createSession(int gen) {
        try {
            if (gen != cameraGeneration || camera == null || reader == null) return;
            SurfaceTexture st = preview.getSurfaceTexture();
            if (st == null) { opening = false; return; }
            st.setDefaultBufferSize(previewSize.getWidth(), previewSize.getHeight());
            previewSurface = new Surface(st);
            List<Surface> surfaces = new ArrayList<>(
                    Arrays.asList(previewSurface, reader.getSurface()));
            camera.createCaptureSession(surfaces, new CameraCaptureSession.StateCallback() {
                @Override public void onConfigured(CameraCaptureSession s) {
                    synchronized (cameraLock) {
                        if (gen != cameraGeneration) { s.close(); return; }
                        session = s;
                        opening = false;
                    }
                    startPreview(previewSurface);
                    setCaptureEnabled(true);
                }
                @Override public void onConfigureFailed(CameraCaptureSession s) {
                    if (gen != cameraGeneration) { s.close(); return; }
                    opening = false;
                    showStatus("إعداد الكاميرا فشل على الجهاز ده — اقفل وافتح تاني");
                }
            }, handler);
        } catch (Exception e) {
            opening = false;
            showStatus("مش قادرين نجهز الكاميرا: " + e.getMessage());
        }
    }

    private void startPreview(Surface previewSurface) {
        if (camera == null || session == null || reader == null) return;
        try {
            CaptureRequest.Builder b =
                    camera.createCaptureRequest(CameraDevice.TEMPLATE_PREVIEW);
            b.addTarget(previewSurface);
            if (MODE_QR.equals(mode)) b.addTarget(reader.getSurface());
            b.set(CaptureRequest.CONTROL_AF_MODE,
                    CaptureRequest.CONTROL_AF_MODE_CONTINUOUS_PICTURE);
            if (MODE_QR.equals(mode)) b.set(CaptureRequest.JPEG_QUALITY, (byte) 70);
            session.setRepeatingRequest(b.build(), null, handler);
        } catch (Exception e) {
            showStatus("مش قادرين نبدأ المعاينة: " + e.getMessage());
        }
    }

    private void captureScan() {
        if (camera == null || session == null || handler == null || capturing) {
            if (!capturing) showStatus("الكاميرا لسه بتجهز أو مش شغالة — استنى لحظة أو اقفل وافتح تاني");
            return;
        }
        capturing = true;
        if (captureBtn != null) captureBtn.setEnabled(false);
        showStatus("بنصوّر…");
 // A capture that never delivers a JPEG must not wedge the
 // button forever.
        handler.postDelayed(() -> {
            if (capturing) {
                capturing = false;
                showStatus("التصوير اتأخر وماوصلتش صورة — جرّب تصوّر تاني");
                setCaptureEnabled(camera != null && session != null);
            }
        }, 6000);
        final CameraDevice cam = camera;
        final CameraCaptureSession sess = session;
        final ImageReader rdr = reader;
        final Handler h = handler;
        handler.post(() -> {
            try {
                if (cam == null || sess == null || rdr == null) {
                    capturing = false;
                    return;
                }
                CaptureRequest.Builder b =
                        cam.createCaptureRequest(CameraDevice.TEMPLATE_STILL_CAPTURE);
                b.addTarget(rdr.getSurface());
                b.set(CaptureRequest.CONTROL_AF_MODE,
                        CaptureRequest.CONTROL_AF_MODE_CONTINUOUS_PICTURE);
                b.set(CaptureRequest.JPEG_QUALITY, (byte) 92);
                sess.capture(b.build(), null, h);
            } catch (Exception e) {
                capturing = false;
                showStatus("التصوير فشل: " + e.getMessage());
                setCaptureEnabled(true);
            }
        });
    }

    private void onJpeg(ImageReader r) {
        Image image = null;
        try {
            image = r.acquireLatestImage();
            if (image == null || image.getPlanes() == null
                    || image.getPlanes().length == 0) return;
            ByteBuffer buf = image.getPlanes()[0].getBuffer();
            if (buf == null) return;
            byte[] jpeg = new byte[buf.remaining()];
            buf.get(jpeg);
            if (MODE_SCAN.equals(mode) || MODE_PHOTO.equals(mode)) {
                if (capturing) {
                    capturing = false;
                    if (MODE_PHOTO.equals(mode)) processPhoto(jpeg);
                    else processScan(jpeg);
                }
            } else {
                decodeQr(jpeg);
            }
        } catch (Exception ignored) {
        } finally {
            if (image != null) image.close();
        }
    }

 // ---- document scan -----------------------------------------------------------
    private void processScan(byte[] jpeg) {
        new Thread(() -> {
            String note = "اتقصّت على الإطار واتحسّن تباينها";
            byte[] out = jpeg;
            try {
                Bitmap full = BitmapFactory.decodeByteArray(jpeg, 0, jpeg.length);
                if (full == null) throw new IllegalStateException("صورة غير صالحة");
 // Map the on-screen guide (portrait preview) onto the JPEG.
 // JPEGs from the back camera are usually landscape-rotated;
 // crop the centered guide proportion either way — honest
 // best-effort without EXIF rotation handling.
                RectF g = GuideView.guideRect(preview.getWidth(), preview.getHeight());
                float fx = g.left / Math.max(1, preview.getWidth());
                float fy = g.top / Math.max(1, preview.getHeight());
                float fw = g.width() / Math.max(1, preview.getWidth());
                float fh = g.height() / Math.max(1, preview.getHeight());
                boolean rotated = full.getWidth() > full.getHeight();
                int x = (int) ((rotated ? fy : fx) * full.getWidth());
                int y = (int) ((rotated ? fx : fy) * full.getHeight());
                int w = (int) ((rotated ? fh : fw) * full.getWidth());
                int h = (int) ((rotated ? fw : fh) * full.getHeight());
                x = Math.max(0, Math.min(x, full.getWidth() - 2));
                y = Math.max(0, Math.min(y, full.getHeight() - 2));
                w = Math.max(2, Math.min(w, full.getWidth() - x));
                h = Math.max(2, Math.min(h, full.getHeight() - y));
                Bitmap cropped = Bitmap.createBitmap(full, x, y, w, h);
                Bitmap enhanced = enhanceContrast(cropped);
                ByteArrayOutputStream bos = new ByteArrayOutputStream();
                enhanced.compress(Bitmap.CompressFormat.JPEG, 90, bos);
                out = bos.toByteArray();
                if (enhanced != cropped) enhanced.recycle();
                if (cropped != full) cropped.recycle();
                full.recycle();
            } catch (OutOfMemoryError | Exception e) {
 // Never fall back to sending the FULL frame: the user framed
 // the document to exclude surroundings. Fail honestly instead.
                runOnUiThread(() -> {
                    if (captureBtn != null) captureBtn.setEnabled(true);
                    showStatus("معالجة المسح فشلت — ما اتبعتش حاجة. قرّب من الورقة وجرّب تاني.");
                    toast("فشل المسح — ما اتبعتش الصورة الكاملة");
                });
                return;
            }
            try {
 // Millis suffix: two captures in one second used to
 // overwrite the file the first send was still reading.
                String stamp = new SimpleDateFormat("yyyyMMdd-HHmmss-SSS", Locale.US)
                        .format(new Date());
                File dir = new File(getCacheDir(), "scans");
                if (!dir.exists()) dir.mkdirs();
                File file = new File(dir, "scan-" + stamp + ".jpg");
                try (FileOutputStream fos = new FileOutputStream(file)) {
                    fos.write(out);
                }
                LinkService svc = LinkService.instance;
                String finalNote = note;
                runOnUiThread(() -> {
                    if (captureBtn != null) captureBtn.setEnabled(true);
                    if (svc == null || !svc.isPairedSession()) {
                        showStatus("اتصوّرت بس مفيش كمبيوتر مقترن متصل — اقترن الأول وابعت تاني. "
                                + finalNote);
                        toast("مفيش كمبيوتر مقترن متصل");
                        return;
                    }
                    svc.sendLocalFile(file, "scan");
                    showStatus("اتبعتت للكمبيوتر ✓ (" + finalNote
                            + ") — هتتحول PDF هناك. صوّر ورقة تانية أو اقفل.");
                    toast("اتبعت المسح للكمبيوتر");
                });
            } catch (Exception e) {
                runOnUiThread(() -> {
                    if (captureBtn != null) captureBtn.setEnabled(true);
                    showStatus("حفظ الصورة فشل: " + e.getMessage());
                });
            }
        }).start();
    }

 // ---- photo capture: shoot -> send to PC immediately ---------------------
    private void processPhoto(byte[] jpeg) {
        new Thread(() -> {
            try {
                String stamp = new SimpleDateFormat("yyyyMMdd-HHmmss-SSS", Locale.US)
                        .format(new Date());
                File dir = new File(getCacheDir(), "photos");
                if (!dir.exists()) dir.mkdirs();
                File file = new File(dir, "photo-" + stamp + ".jpg");
                try (FileOutputStream fos = new FileOutputStream(file)) {
                    fos.write(jpeg);
                }
                boolean savedToGallery = saveToGallery(file.getName(), jpeg);
                LinkService svc = LinkService.instance;
                runOnUiThread(() -> {
                    if (captureBtn != null) captureBtn.setEnabled(true);
                    if (svc == null || !svc.isPairedSession()) {
                        showStatus("اتصوّرت واتحفظت"
                                + (savedToGallery ? " في المعرض" : "")
                                + " بس مفيش لاب مقترن متصل دلوقتي — اقترن "
                                + "باللاب من تبويب الأجهزة وبعدين صوّر وابعت تاني، "
                                + "أو ابعتها من «أحدث الصور» في الرئيسية.");
                        toast("اتحفظت الصورة — مفيش لاب متصل");
                        return;
                    }
                    svc.sendLocalFile(file, "photo");
                    showStatus("اتبعتت للاب ✓ — شوف تقدم الإرسال في تبويب النقل. "
                            + (savedToGallery ? "واتحفظت نسخة في المعرض. " : "")
                            + "صوّر واحدة تانية أو اقفل.");
                    toast("اتبعتت الصورة للاب");
                });
            } catch (Exception e) {
                runOnUiThread(() -> {
                    if (captureBtn != null) captureBtn.setEnabled(true);
                    showStatus("حفظ الصورة فشل: " + e.getMessage());
                });
            }
        }).start();
    }

    /** Keep a gallery copy in Pictures/DjnLink; false if MediaStore refuses. */
    private boolean saveToGallery(String name, byte[] jpeg) {
        try {
            android.content.ContentValues cv = new android.content.ContentValues();
            cv.put(android.provider.MediaStore.Images.Media.DISPLAY_NAME, name);
            cv.put(android.provider.MediaStore.Images.Media.MIME_TYPE, "image/jpeg");
            if (android.os.Build.VERSION.SDK_INT >= 29) {
                cv.put(android.provider.MediaStore.Images.Media.RELATIVE_PATH,
                        android.os.Environment.DIRECTORY_PICTURES + "/DjnLink");
                cv.put(android.provider.MediaStore.Images.Media.IS_PENDING, 1);
            }
            Uri uri = getContentResolver().insert(
                    android.provider.MediaStore.Images.Media.EXTERNAL_CONTENT_URI, cv);
            if (uri == null) return false;
            try (java.io.OutputStream os = getContentResolver().openOutputStream(uri)) {
                if (os == null) throw new java.io.IOException("no stream");
                os.write(jpeg);
            } catch (Exception e) {
 // Never leave a broken/empty gallery entry behind.
                try { getContentResolver().delete(uri, null, null); }
                catch (Exception ignored) {}
                return false;
            }
            if (android.os.Build.VERSION.SDK_INT >= 29) {
                android.content.ContentValues done = new android.content.ContentValues();
                done.put(android.provider.MediaStore.Images.Media.IS_PENDING, 0);
                getContentResolver().update(uri, done, null, null);
            }
            return true;
        } catch (Exception e) {
            return false;
        }
    }

    private Bitmap enhanceContrast(Bitmap src) {
        Bitmap out = Bitmap.createBitmap(src.getWidth(), src.getHeight(),
                Bitmap.Config.ARGB_8888);
        Canvas canvas = new Canvas(out);
        Paint paint = new Paint();
        float contrast = 1.35f;
        float translate = (-0.5f * contrast + 0.5f) * 255f;
        ColorMatrix cm = new ColorMatrix(new float[]{
                contrast, 0, 0, 0, translate,
                0, contrast, 0, 0, translate,
                0, 0, contrast, 0, translate,
                0, 0, 0, 1, 0});
 // Slight desaturation helps documents read cleaner.
        ColorMatrix sat = new ColorMatrix();
        sat.setSaturation(0.35f);
        cm.postConcat(sat);
        paint.setColorFilter(new ColorMatrixColorFilter(cm));
        canvas.drawBitmap(src, 0, 0, paint);
        return out;
    }

 // ---- QR / barcode ---------------------------------------------------------------
    private void decodeQr(byte[] jpeg) {
        if (dialogShown || !resumed || jpeg.length > 8 * 1024 * 1024) return;
        long now = System.currentTimeMillis();
        if (now - lastDecodeAt < 450) return;
        lastDecodeAt = now;
        try {
 // Bounds first: sample down to <=1600px so a huge frame
 // cannot allocate a giant pixel array before we check.
            BitmapFactory.Options bounds = new BitmapFactory.Options();
            bounds.inJustDecodeBounds = true;
            BitmapFactory.decodeByteArray(jpeg, 0, jpeg.length, bounds);
            if (bounds.outWidth <= 0 || bounds.outHeight <= 0) return;
            int sample = 1;
            while (bounds.outWidth / sample > 1600
                    || bounds.outHeight / sample > 1600) sample *= 2;
            BitmapFactory.Options opts = new BitmapFactory.Options();
            opts.inSampleSize = sample;
            Bitmap bmp = BitmapFactory.decodeByteArray(jpeg, 0, jpeg.length, opts);
            if (bmp == null) return;
            int w = bmp.getWidth();
            int h = bmp.getHeight();
            int[] pixels = new int[w * h];
            bmp.getPixels(pixels, 0, w, 0, 0, w, h);
            bmp.recycle();
            RGBLuminanceSource source = new RGBLuminanceSource(w, h, pixels);
            Result result = qrReader.decodeWithState(
                    new BinaryBitmap(new HybridBinarizer(source)));
            String text = result.getText();
            if (text == null || text.trim().isEmpty()) return;
            if (text.length() > 8192) return; // pathological payload
            if (text.equals(suppressedResult)
                    && System.currentTimeMillis() < suppressedUntil) return;
            lastResult = text;
            dialogShown = true;
            runOnUiThread(() -> showQrResult(text.trim(),
                    result.getBarcodeFormat().name()));
        } catch (Exception ignored) {
 // NotFound / checksum etc. — keep scanning quietly.
            try { qrReader.reset(); } catch (Exception ignored2) {}
        }
    }

    /**
     * QR/barcode result: NEVER auto-open, auto-send, or auto-type.
     * Only http/https with a real host gets an "open" action (intent:,
     * tel:, sms:, market:, file: etc. are shown as text only). Wi-Fi
     * QR codes carry a plaintext password: it is masked in the dialog
     * and the user is warned before any send/copy/type action.
     */
    private void showQrResult(String text, String format) {
        if (isFinishing() || isDestroyed() || !resumed) {
            dialogShown = false;
            return;
        }
        String lower = text.toLowerCase(Locale.US);
        boolean wifi = lower.startsWith("wifi:");
        boolean sensitive = wifi || lower.startsWith("otpauth:")
                || lower.contains("password") || lower.contains("passwd")
                || lower.contains("pwd=") || lower.contains("api_key")
                || lower.contains("apikey") || lower.contains("secret")
                || lower.contains("token=")
                || lower.contains("private key") || lower.contains("seed phrase")
                || text.contains("كلمة السر") || text.contains("كلمة المرور");
        boolean isLink = false;
        boolean linkWarn = false;
        if (lower.startsWith("http://") || lower.startsWith("https://")) {
            try {
                Uri u = Uri.parse(text);
 // No bidi/control/space in a tappable link: what is
 // shown must be byte-for-byte what opens (a U+202E
 // can visually reverse the host). Userinfo
 // (http://trusted@evil) and plain http get a warning.
                boolean clean = text.equals(Ui.cleanDisplay(text))
                        && text.indexOf(' ') < 0;
                isLink = clean && u.getHost() != null && !u.getHost().isEmpty();
                linkWarn = isLink && (u.getUserInfo() != null
                        || lower.startsWith("http://"));
            } catch (Exception ignored) {}
        }
        String shown = wifi ? maskWifiPassword(text)
                : Ui.cap(maskSecrets(text), 1000);
        String message = (linkWarn
                ? "تنبيه: الرابط ده http غير مشفر أو فيه اسم مستخدم قبل @ "
                        + "ممكن يخدعك في اسم الموقع الحقيقي. راجع العنوان كويس.\n\n"
                : "")
                + (sensitive
                ? "تنبيه: الكود ده شكله فيه بيانات حساسة (كلمة سر واي فاي أو "
                        + "مفتاح تحقق). ما تبعتهوش ولا تنسخه إلا لو متأكد.\n\n"
                : "")
                + shown
                + (text.length() > 1000
                        ? "\n\n(النص الكامل " + text.length() + " حرف)" : "");
        java.util.List<String> labels = new ArrayList<>(Arrays.asList(
                "ابعت للكمبيوتر كحافظة",
                "انسخ هنا على الموبايل", "كمّل مسح"));
        if (isLink) labels.add(2, "افتح الرابط على الموبايل");
        qrDialog = new AlertDialog.Builder(this)
                .setTitle("لقينا كود (" + format + ")")
                .setMessage(message)
                .setItems(labels.toArray(new CharSequence[0]), (d, which) -> {
                    onQrDialogClosed(text);
                    String choice = labels.get(which);
 // Fresh service/state at tap time, not dialog-show
 // time: disconnect while the dialog was open must
 // not produce a fake "sent" toast.
                    LinkService svc = LinkService.instance;
                    if (choice.startsWith("ابعت")) {
                        boolean ok = svc != null && svc.isPairedSession()
                                && svc.sendClipboard(text);
                        toast(ok ? "اتبعت لحافظة الكمبيوتر"
                                : "ما اتبعتش — مفيش كمبيوتر مقترن متصل أو مزامنة الحافظة مقفولة");
                    } else if (choice.startsWith("افتح")) {
                        try {
                            startActivity(new Intent(Intent.ACTION_VIEW, Uri.parse(text)));
                        } catch (Exception e) {
                            toast("مش قادرين نفتح الرابط");
                        }
                    } else if (choice.startsWith("انسخ")) {
                        ClipboardManager cm = (ClipboardManager)
                                getSystemService(Context.CLIPBOARD_SERVICE);
                        if (cm != null) {
                            ClipData clip = ClipData.newPlainText("Djn Link", text);
                            if (sensitive && android.os.Build.VERSION.SDK_INT >= 33) {
                                android.os.PersistableBundle extras =
                                        new android.os.PersistableBundle();
                                extras.putBoolean(
                                        "android.content.extra.IS_SENSITIVE", true);
                                clip.getDescription().setExtras(extras);
                            }
                            cm.setPrimaryClip(clip);
                        }
                        toast(sensitive
                                ? "اتنسخ — خلي بالك، فيه بيانات حساسة"
                                : "اتنسخ");
                    }
                })
                .setOnCancelListener(d -> onQrDialogClosed(text))
                .show();
        showStatus("لقينا كود — اختار تعمل بيه ايه، أو كمّل مسح.");
    }

    private void onQrDialogClosed(String text) {
        dialogShown = false;
        qrDialog = null;
 // Suppress the same code for a few seconds so dismissing the
 // dialog while still pointing at it does not reopen it at once.
        suppressedResult = text;
        suppressedUntil = System.currentTimeMillis() + 4000;
    }

    /** WIFI:T:WPA;S:name;P:secret;; -> mask the P: field for display.
     *  Escape-aware: a password containing \; previously split into
     *  segments and the tail was shown in plaintext. */
    private static String maskWifiPassword(String text) {
        StringBuilder out = new StringBuilder();
        int i = 0;
        while (i < text.length()) {
            int semi = i;
            while (semi < text.length()) {
                char c = text.charAt(semi);
                if (c == '\\' && semi + 1 < text.length()) { semi += 2; continue; }
                if (c == ';') break;
                semi++;
            }
            String part = text.substring(i, semi);
            if (out.length() > 0) out.append(';');
            if (part.regionMatches(true, 0, "P:", 0, 2) && part.length() > 2) {
                out.append(part.substring(0, 2)).append("••••••");
            } else {
                out.append(part);
            }
            i = semi + 1;
        }
        return Ui.cap(out.toString(), 1000);
    }

    /** Mask secret=/password=/token= values in the DISPLAY copy
     *  (otpauth seeds etc. must not sit readable on screen). The
     *  original text is untouched for the user's chosen action. */
    private static String maskSecrets(String text) {
        String masked = text.replaceAll(
                "(?i)(secret|password|passwd|pwd|token|api[_-]?key)=[^&\\s;]+",
                "$1=••••••");
        // Long high-entropy-looking tokens (keys/seeds) masked in display.
        return masked.replaceAll("[A-Za-z0-9+/=_-]{40,}", "••••••");
    }

    private void showStatus(String s) {
        String capped = Ui.cap(s, 600);
        runOnUiThread(() -> {
            if (statusText != null && !isDestroyed()) statusText.setText(capped);
        });
    }

    private void toast(String s) {
        Toast.makeText(this, Ui.cap(s, 300), Toast.LENGTH_LONG).show();
    }

    private void stopCamera() {
      synchronized (cameraLock) {
        cameraGeneration++;
        opening = false;
        capturing = false;
        try { if (session != null) session.close(); } catch (Exception ignored) {}
        session = null;
        try { if (camera != null) camera.close(); } catch (Exception ignored) {}
        camera = null;
        try { if (reader != null) reader.close(); } catch (Exception ignored) {}
        reader = null;
        try { if (previewSurface != null) previewSurface.release(); }
        catch (Exception ignored) {}
        previewSurface = null;
      }
        if (thread != null) {
            thread.quitSafely();
            thread = null;
            handler = null;
        }
        setCaptureEnabled(false);
    }

    @Override protected void onPause() {
        resumed = false;
        super.onPause();
 // Dismiss the QR dialog with the screen: leaving it up across
 // pause/finish risks a window-token crash and a stale action.
        if (qrDialog != null) {
            try { qrDialog.dismiss(); } catch (Exception ignored) {}
            qrDialog = null;
            dialogShown = false;
        }
        stopCamera();
    }

    @Override protected void onResume() {
        super.onResume();
        resumed = true;
        if (preview != null && preview.isAvailable()) startCamera();
    }
}
