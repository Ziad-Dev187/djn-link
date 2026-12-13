package com.ziad.djnlink;

import android.Manifest;
import android.app.Activity;
import android.app.AlertDialog;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.graphics.Bitmap;
import android.net.Uri;
import android.os.Build;
import android.os.PowerManager;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.provider.Settings;
import android.text.InputType;
import android.view.Gravity;
import android.view.MotionEvent;
import android.view.View;
import android.view.ViewGroup;
import android.widget.Button;
import android.widget.EditText;
import android.widget.FrameLayout;
import android.widget.HorizontalScrollView;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.ProgressBar;
import android.widget.ScrollView;
import android.widget.Switch;
import android.widget.TextView;
import android.widget.Toast;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/**
 * Main screen: fixed bottom-nav tabs — الرئيسية، الأجهزة، النقل،
 * الحافظة، التحكم (touchpad/media), الإعدادات — instead of one
 * long scroll. All screens stay in the hierarchy (visibility toggled), so
 * scroll positions, typed text and live updates survive tab switches.
 * Every action goes through LinkService; permission cards live in
 * الإعدادات and explain each permission before asking for it.
 */
public class MainActivity extends Activity {
    private static final int REQ_FILE = 10;
    private static final int REQ_NOTIF = 11;
    private static final int REQ_PHOTOS = 12;
    private static final int REQ_CAMERA = 14;
    private static final int REQ_SYNC_FOLDER = 16;

    private static final int TAB_HOME = 0;
    private static final int TAB_DEVICES = 1;
    private static final int TAB_TRANSFER = 2;
    private static final int TAB_CLIPBOARD = 3;
    private static final int TAB_CONTROL = 4;
    private static final int TAB_SETTINGS = 5;
    private static final String[] TAB_LABELS =
            {"الرئيسية", "الأجهزة", "النقل", "الحافظة", "التحكم", "الإعدادات"};
    private static final int[] TAB_ICONS = {
            R.drawable.ic_tab_home, R.drawable.ic_tab_devices,
            R.drawable.ic_tab_transfer, R.drawable.ic_tab_clipboard,
            R.drawable.ic_tab_control, R.drawable.ic_tab_settings};

    private Store store;
    private final Handler handler = new Handler(Looper.getMainLooper());

    private int currentTab = TAB_HOME;
    private final ScrollView[] tabScreens = new ScrollView[TAB_LABELS.length];
    private final LinearLayout[] tabButtons = new LinearLayout[TAB_LABELS.length];

 // Header / hero
    private LinearLayout headerPillBox;
    private TextView heroTitle, heroSubtitle, heroMeta;
    private LinearLayout heroPillBox, pairingBox, heroActionsBox;
 // Transfer (mirrored on home + transfer tab)
    private TextView homeTransferText, transferText;
    private ProgressBar homeTransferBar, transferBar;
    private LinearLayout offersBox;
 // Active/queued sends with per-file cancel (home + transfer tab)
    private LinearLayout homeSendsBox, sendsBox;
    private String sigSends = "";
 // Auto-backup-is-on alert (home) — one-tap disable
 // In-app update (GitHub Releases)
    private LinearLayout updateBannerBox;
    private TextView updateStatusText;
    private ProgressBar updateProgressBar;
    private Button updateCheckBtn, updateDownloadBtn, updateCancelBtn,
            updateInstallBtn;
    private final UpdateManager updateManager = new UpdateManager();
    private UpdateManager.Release latestRelease = null;
    private java.io.File downloadedApk = null;
    private boolean updateChecking = false, updateDownloading = false;
    private boolean pendingInstallAfterGrant = false;
    private String sigUpdateBanner = "";
 // Lists
    private LinearLayout devicesBox, clipBox, photosBox;
    private LinearLayout trustedDevicesBox, trustedSettingsBox;
 // Inputs
    private EditText manualIp, sendInput, nameInput;
 // Settings / log
    private TextView policyText, policyShortcutText, identityText, logText, activityText;
 // control tab + permission cards
    private TextView pcMediaText, phoneMediaText, controlStatusText;
    private TextView notifAccessText, mediaPermText;
    private LinearLayout notifAppsBox;
    private EditText remoteTextInput;
    private Switch notifMirrorSwitch, mediaSwitch;
    private String sigNotifApps = "", sigV02 = "";
    private TextView syncStatusText, syncSourceText, webcamStatusText,
            securitySummaryText;
    private Switch clipboardSwitch, linkOpenSwitch;
    private String pendingCameraMode = null;
 // activation wizard (home + settings containers, same rows)
    private LinearLayout wizardHomeBox, wizardSettingsBox;
 // laptop-camera preview
    private ImageView pcCamPreview;
    private TextView pcCamStatusText, pcCamDiagText;
    private Button pcCamStartBtn, pcCamStopBtn, pcCamSnapBtn, pcCamShareBtn;
    private Bitmap pcCamShownBitmap = null;
 // «فعّل الكل» guided sequential activation flow
    private boolean guidedActive = false;
    private boolean guidedAwaitingReturn = false;
    /** Restricted-settings unlock is unreadable: it earns its ✓ only
     *  when notification access is actually granted afterwards. */
    private boolean guidedRestrictedVisited = false;
    private AlertDialog guidedDialog = null;
    private final java.util.List<String> guidedQueue = new ArrayList<>();
    private int guidedTotal = 0, guidedProcessed = 0, guidedSucceeded = 0;
    private final java.util.List<String> guidedSkipped = new ArrayList<>();
    private String sigWizard = "";
    private boolean syncingSwitches = false;

    private final Set<String> shownDialogs = new HashSet<>();
    /** One peer-triggered dialog at a time (pairing/offer/share):
     *  stacking them invites tap-through on the wrong prompt. */
    private boolean peerDialogShowing = false;
    private boolean localDialogShowing = false;
    private AlertDialog activePeerDialog = null;

    private boolean guidedShowing() {
        return guidedDialog != null && guidedDialog.isShowing();
    }
    /** Single dialog arbiter: peer prompts (pairing/offer/share),
     *  guided activation, and local explain dialogs never stack —
     *  a tap meant for one must not land on another. */
    private boolean dialogBusy() {
        return peerDialogShowing || localDialogShowing || guidedShowing();
    }
    /** Tapjacking: every dialog window filters obscured touches. */
    private AlertDialog harden(AlertDialog d) {
        try {
            if (d != null && d.getWindow() != null) {
                d.getWindow().getDecorView()
                        .setFilterTouchesWhenObscured(true);
            }
        } catch (Exception ignored) {}
        return d;
    }
    private long lastPairDialogAt = 0;
    private boolean pairDialogRetryScheduled = false;
    private final List<Uri> pendingShareUris = new ArrayList<>();
    private String pendingShareText;
    private long pendingShareAt = 0;
    private boolean photosLoaded = false;
    private int photosGeneration = 0;
    /** Stored so onDestroy can clear exactly our listener: the static
     *  LinkService.listener otherwise keeps a destroyed activity (and
     *  its dialogs/views) alive and refresh() runs on a dead window. */
    private final LinkService.Listener uiListener = this::refresh;
    private long lastExplainAt = 0;
    private long lastConnectTapAt = 0;
 // In-place progress updates for the sends lists: rebuilding the
 // rows on every % change recreated the cancel button under the
 // user's finger. Rows rebuild only when the set/state changes.
    private final java.util.Map<String, ProgressBar> sendsBarsHome =
            new java.util.HashMap<>();
    private final java.util.Map<String, ProgressBar> sendsBarsTransfer =
            new java.util.HashMap<>();
    private final java.util.Map<String, TextView> sendsTextsHome =
            new java.util.HashMap<>();
    private final java.util.Map<String, TextView> sendsTextsTransfer =
            new java.util.HashMap<>();

 // Rebuild signatures: lists rebuild only when their content changes,
 // so the 3s tick never disturbs scrolling, focus or button presses.
    private String sigPairing = "", sigDevices = "", sigClip = "",
            sigTrusted = "", sigOffers = "", sigHeroActions = "";

    @Override protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        // Clipboard history, SAS and PC-camera preview must not
        // leak via screenshots, screen recording or recents thumbnails.
        getWindow().addFlags(android.view.WindowManager.LayoutParams.FLAG_SECURE);
        getWindow().getDecorView().setFilterTouchesWhenObscured(true);
        store = new Store(this);
        try { LinkService.ensureStarted(this); } catch (Exception ignored) {}
        buildUi();
        if (savedInstanceState != null) {
 // Process-death restore: tab + pending camera mode survive;
 // the share intent is NOT re-handled (it was already
 // consumed before death, re-sending would surprise).
            int tab = savedInstanceState.getInt("tab", TAB_HOME);
            if (tab >= 0 && tab < TAB_LABELS.length) selectTab(tab);
            pendingCameraMode = savedInstanceState.getString("pendingCameraMode");
        } else {
            handleShareIntent(getIntent());
        }
 // No unexplained permission request on first launch: the
 // wizard «فعّل الكل» explains POST_NOTIFICATIONS before asking.
        LinkService.listener = uiListener;
        handler.postDelayed(this::tick, 2000);
        refresh();
        initUpdateState();
    }

    @Override protected void onSaveInstanceState(Bundle outState) {
        super.onSaveInstanceState(outState);
        outState.putInt("tab", currentTab);
        outState.putString("pendingCameraMode", pendingCameraMode);
    }

    private boolean resumed = false;

    private boolean canShowDialog() {
        return resumed && !isFinishing() && !isDestroyed();
    }

    private static String trunc(String s, int max) {
 // Bidi/control strip + surrogate-safe cap for every peer /
 // provider / stored string rendered directly (hero, dialogs,
 // toasts) bypassing Ui labels.
        return Ui.cap(s, max);
    }

    @Override protected void onNewIntent(Intent intent) {
        super.onNewIntent(intent);
        setIntent(intent);
        handleShareIntent(intent);
        refresh();
    }

    @Override protected void onResume() {
        super.onResume();
        resumed = true;
        LinkService.listener = uiListener;
 // Pick up permission grants made in system settings.
        if (svc() != null) svc().refreshV02();
        sigNotifApps = "";
        sigWizard = ""; // re-read every permission after returning from settings
        refresh();
        guidedOnReturn();
 // If we were backgrounded while a guided step was due (dialog
 // suppressed while paused), re-show it instead of stranding
 // the flow with guidedActive=true and no dialog.
        if (guidedActive && !guidedAwaitingReturn
                && (guidedDialog == null || !guidedDialog.isShowing())) {
            handler.postDelayed(() -> {
                if (guidedActive && !guidedAwaitingReturn && canShowDialog()
                        && (guidedDialog == null || !guidedDialog.isShowing())) {
                    showGuidedStep(null);
                }
            }, 500);
        }
 // Back from the install-unknown-apps grant page with a verified
 // APK waiting: offer the installer right away.
        if (pendingInstallAfterGrant && downloadedApk != null
                && UpdateManager.canInstall(this)) {
            pendingInstallAfterGrant = false;
            confirmInstallUpdate();
        }
    }

    @Override protected void onPause() {
        resumed = false;
 // Laptop-camera frame must not linger in a paused/recents view.
        pcCamShownBitmap = null;
        if (pcCamPreview != null) pcCamPreview.setImageBitmap(null);
        try {
            android.app.KeyguardManager km = (android.app.KeyguardManager)
                    getSystemService(Context.KEYGUARD_SERVICE);
            if (km != null && km.isKeyguardLocked() && svc() != null) {
                svc().stopPcCamera("كاميرا اللاب وقفت — الموبايل اتقفل", true);
                svc().stopWebcam("الويب كام وقف — الموبايل اتقفل");
            }
        } catch (Exception ignored) {}
        super.onPause();
    }

    @Override protected void onDestroy() {
        handler.removeCallbacksAndMessages(null);
        if (LinkService.listener == uiListener) LinkService.listener = null;
        super.onDestroy();
    }

    private void tick() {
        refresh();
        handler.postDelayed(this::tick, 3000);
    }

    private LinkService svc() { return LinkService.instance; }

    private void toast(String s) {
        Toast.makeText(this, trunc(s, 300), Toast.LENGTH_LONG).show();
    }

    /** Manual host entry: IPv4 or a plain hostname, never a URL/space/
     *  scheme string that would fail opaquely inside the socket code. */
    private static boolean isPlausibleHost(String ip) {
        if (ip == null || ip.isEmpty() || ip.length() > 253) return false;
        if (ip.contains(" ") || ip.contains("/") || ip.contains(":")
                || ip.contains("\\")) return false;
        return ip.matches("[A-Za-z0-9][A-Za-z0-9.\\-]*");
    }

    /** Duplicate connect taps queued duplicate connectTo calls. */
    private boolean connectTapAllowed() {
        long now = System.currentTimeMillis();
        LinkService s = svc();
        if (s != null && s.connecting) {
            toast("بنتصل أصلاً — استنى ثواني…");
            return false;
        }
        if (now - lastConnectTapAt < 1500) return false;
        lastConnectTapAt = now;
        return true;
    }

 // ---- shell: app bar + tab screens + bottom navigation ----------------------
    private void buildUi() {
        LinearLayout root = Ui.column(this);
        root.setBackgroundColor(Ui.BG);
        root.setLayoutDirection(View.LAYOUT_DIRECTION_RTL);

        root.addView(buildAppBar());

        FrameLayout content = new FrameLayout(this);
        content.setLayoutParams(new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f));
        tabScreens[TAB_HOME] = screen(buildHomeTab());
        tabScreens[TAB_DEVICES] = screen(buildDevicesTab());
        tabScreens[TAB_TRANSFER] = screen(buildTransferTab());
        tabScreens[TAB_CLIPBOARD] = screen(buildClipboardTab());
        tabScreens[TAB_CONTROL] = screen(buildControlTab());
        tabScreens[TAB_SETTINGS] = screen(buildSettingsTab());
        for (ScrollView s : tabScreens) content.addView(s);
        root.addView(content);

        root.addView(buildBottomNav());
 // Stable ids so typed text survives process death (programmatic
 // EditTexts without ids lose their state on recreate).
        EditText[] inputs = {manualIp, sendInput, nameInput, remoteTextInput};
        for (int i = 0; i < inputs.length; i++) {
            if (inputs[i] != null) inputs[i].setId(0x7f0a0001 + i);
        }
        setContentView(root);
        selectTab(TAB_HOME);
    }

    /** One tab = one independently scrolling screen with 16dp side padding. */
    private ScrollView screen(LinearLayout body) {
        ScrollView scroll = new ScrollView(this);
        scroll.setLayoutDirection(View.LAYOUT_DIRECTION_RTL);
        scroll.setFillViewport(true);
        body.setPadding(Ui.dp(this, 16), Ui.dp(this, 8), Ui.dp(this, 16), Ui.dp(this, 20));
        scroll.addView(body);
        scroll.setLayoutParams(new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT));
        return scroll;
    }

    private View buildAppBar() {
        LinearLayout bar = Ui.row(this);
        bar.setPadding(Ui.dp(this, 20), Ui.dp(this, 16), Ui.dp(this, 20), Ui.dp(this, 10));
        LinearLayout titles = Ui.column(this);
        titles.setLayoutParams(new LinearLayout.LayoutParams(
                0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        titles.addView(Ui.bold(this, "دجن لينك", Ui.TEXT, 24));
        titles.addView(Ui.caption(this, "موبايلك وكمبيوترك على نفس الشبكة"));
        bar.addView(titles);
        headerPillBox = Ui.column(this);
        bar.addView(headerPillBox);
        return bar;
    }

    private View buildBottomNav() {
        LinearLayout wrap = Ui.column(this);
        View hairline = new View(this);
        hairline.setBackgroundColor(Ui.BORDER);
        hairline.setLayoutParams(new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, Math.max(1, Ui.dp(this, 1))));
        wrap.addView(hairline);

        LinearLayout nav = Ui.row(this);
        nav.setBackgroundColor(Ui.BG2);
        nav.setPadding(Ui.dp(this, 8), Ui.dp(this, 8), Ui.dp(this, 8), Ui.dp(this, 10));
        for (int i = 0; i < TAB_LABELS.length; i++) {
            final int tab = i;
            LinearLayout item = Ui.column(this);
            item.setGravity(Gravity.CENTER_HORIZONTAL);
            item.setPadding(Ui.dp(this, 4), Ui.dp(this, 8), Ui.dp(this, 4), Ui.dp(this, 6));
            item.setMinimumHeight(Ui.dp(this, 56));
            item.setLayoutParams(new LinearLayout.LayoutParams(
                    0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
            ImageView icon = Ui.icon(this, TAB_ICONS[i], 24, Ui.FAINT);
            item.addView(icon);
            TextView label = Ui.bold(this, TAB_LABELS[i], Ui.FAINT, 12);
            label.setGravity(Gravity.CENTER);
            label.setPadding(0, Ui.dp(this, 4), 0, 0);
            item.addView(label);
            item.setOnClickListener(v -> selectTab(tab));
            tabButtons[i] = item;
            nav.addView(item);
        }
        wrap.addView(nav);
        return wrap;
    }

    private void selectTab(int tab) {
        currentTab = tab;
        for (int i = 0; i < tabScreens.length; i++) {
            tabScreens[i].setVisibility(i == tab ? View.VISIBLE : View.GONE);
            boolean selected = i == tab;
            LinearLayout item = tabButtons[i];
            item.setBackground(selected
                    ? Ui.rounded(Ui.CARD2, Ui.BORDER, 16, this) : null);
            ((ImageView) item.getChildAt(0)).setColorFilter(selected ? Ui.GOLD : Ui.FAINT);
            ((TextView) item.getChildAt(1)).setTextColor(selected ? Ui.GOLD : Ui.FAINT);
        }
        if (tab == TAB_HOME && !photosLoaded) loadRecentPhotos(false);
        refresh();
    }

 // ---- الرئيسية ---------------------------------------------------------------
    /**
     * Prominent capture card (home + transfer): photo / document scan
     * shoot and send to the PC immediately; QR; laptop camera preview.
     */
    private LinearLayout captureCard() {
        LinearLayout card = Ui.card(this, "كاميرا وتصوير");
        card.addView(Ui.caption(this,
                "صوّر بالموبايل والصورة أو المستند يروح للاب على طول."));
        Button photo = Ui.wideButton(this, "صوّر وابعت للاب", true);
        photo.setTextSize(17);
        photo.setMinHeight(Ui.dp(this, 58));
        photo.setOnClickListener(v ->
                ensureCameraPermission(CameraActivity.MODE_PHOTO));
        card.addView(photo);
        LinearLayout row = Ui.row(this);
        Button scan = Ui.flexButton(this, "امسح مستند", false);
        scan.setMinHeight(Ui.dp(this, 54));
        scan.setOnClickListener(v ->
                ensureCameraPermission(CameraActivity.MODE_SCAN));
        Button qr = Ui.flexButton(this, "قارئ QR وباركود", false);
        qr.setMinHeight(Ui.dp(this, 54));
        qr.setOnClickListener(v ->
                ensureCameraPermission(CameraActivity.MODE_QR));
        row.addView(scan);
        row.addView(qr);
        card.addView(row);
        Button pcCam = Ui.wideButton(this, "كاميرا اللاب — شوف كاميرا اللابتوب هنا", false);
        pcCam.setMinHeight(Ui.dp(this, 54));
        pcCam.setOnClickListener(v -> {
            selectTab(TAB_CONTROL);
            LinkService s = svc();
            if (s == null) {
                toast("الخدمة لسه بتبدأ — استنى لحظة وجرّب تاني");
            } else if (s.pcCamRequested || s.pcCamActive) {
                toast("كاميرا اللاب شغالة أو بتتطلب أصلاً");
            } else {
                s.requestPcCamera();
            }
            refresh();
        });
        card.addView(pcCam);
        return card;
    }

    private LinearLayout buildHomeTab() {
        LinearLayout body = Ui.column(this);

 // Hero connection card
        LinearLayout hero = Ui.column(this);
        hero.setBackground(Ui.heroGradient(this));
        hero.setPadding(Ui.dp(this, 20), Ui.dp(this, 20), Ui.dp(this, 20), Ui.dp(this, 20));
        LinearLayout.LayoutParams heroLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        heroLp.setMargins(0, Ui.dp(this, 6), 0, Ui.dp(this, 6));
        hero.setLayoutParams(heroLp);

        heroPillBox = Ui.column(this);
        hero.addView(heroPillBox);
        heroTitle = Ui.bold(this, "…", Ui.TEXT, 24);
        heroTitle.setPadding(0, Ui.dp(this, 12), 0, Ui.dp(this, 2));
        hero.addView(heroTitle);
        heroSubtitle = Ui.text(this, "", Ui.MUTED, 14);
        hero.addView(heroSubtitle);
        heroMeta = Ui.text(this, "", Ui.FAINT, 13);
        heroMeta.setPadding(0, Ui.dp(this, 8), 0, 0);
        hero.addView(heroMeta);

        pairingBox = Ui.column(this);
        hero.addView(pairingBox);

        heroActionsBox = Ui.column(this);
        heroActionsBox.setPadding(0, Ui.dp(this, 14), 0, 0);
        hero.addView(heroActionsBox);
        body.addView(hero);

 // In-app update banner (only when a newer GitHub release exists)
        updateBannerBox = Ui.column(this);
        body.addView(updateBannerBox);

 // capture actions FIRST after the hero — Ziad could not find
 // photo/document sending when it was buried in التحكم.
        body.addView(captureCard());

 // «تفعيل كل المميزات» — prominent until everything is on
        wizardHomeBox = Ui.column(this);
        body.addView(wizardHomeBox);

 // Quick actions
        LinearLayout quick = Ui.card(this, "إجراءات سريعة");
        LinearLayout row1 = Ui.row(this);
        Button sendFile = Ui.flexButton(this, "ابعت ملف", true);
        sendFile.setOnClickListener(v -> pickFiles());
        Button sendClip = Ui.flexButton(this, "ابعت الحافظة", false);
        sendClip.setOnClickListener(v ->
                startActivity(new Intent(this, ClipboardSendActivity.class)));
        row1.addView(sendFile);
        row1.addView(sendClip);
        quick.addView(row1);
        LinearLayout row2 = Ui.row(this);
        Button goDevices = Ui.flexButton(this, "الأجهزة", false);
        goDevices.setOnClickListener(v -> selectTab(TAB_DEVICES));
        Button goTransfer = Ui.flexButton(this, "ابعت نص أو رابط", false);
        goTransfer.setOnClickListener(v -> selectTab(TAB_TRANSFER));
        row2.addView(goDevices);
        row2.addView(goTransfer);
        quick.addView(row2);
        Button goControl = Ui.wideButton(this, "تاتش باد وتحكم في الكمبيوتر", false);
        goControl.setOnClickListener(v -> selectTab(TAB_CONTROL));
        quick.addView(goControl);
        body.addView(quick);

 // Transfer summary + every active/queued send with its cancel
        LinearLayout transferCard = Ui.card(this, "النقل الحالي");
        homeTransferText = Ui.caption(this, "مفيش نقل شغال دلوقتي.");
        transferCard.addView(homeTransferText);
        homeTransferBar = progressBar();
        transferCard.addView(homeTransferBar);
        homeSendsBox = Ui.column(this);
        transferCard.addView(homeSendsBox);
        body.addView(transferCard);

 // Recent photos
        LinearLayout photosCard = Ui.card(this, "أحدث الصور");
        photosCard.addView(Ui.caption(this,
                "اضغط صورة عشان تتبعت للكمبيوتر بجودتها الكاملة."));
        photosBox = Ui.column(this);
        photosBox.setPadding(0, Ui.dp(this, 8), 0, 0);
        photosCard.addView(photosBox);
        LinearLayout photoRow = Ui.row(this);
        Button loadPhotos = Ui.flexButton(this, "اعرض أحدث الصور", false);
        loadPhotos.setOnClickListener(v -> loadRecentPhotos(true));
        photoRow.addView(loadPhotos);
        photosCard.addView(photoRow);
        body.addView(photosCard);

 // Recent activity
        LinearLayout activityCard = Ui.card(this, "آخر النشاط");
        activityText = Ui.caption(this, "لسه مفيش نشاط — اقترن بكمبيوترك وابدأ.");
        activityCard.addView(activityText);
        body.addView(activityCard);

        return body;
    }

    private ProgressBar progressBar() {
        ProgressBar bar = new ProgressBar(this, null,
                android.R.attr.progressBarStyleHorizontal);
        bar.setMax(100);
        bar.setVisibility(View.GONE);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        lp.setMargins(0, Ui.dp(this, 8), 0, Ui.dp(this, 4));
        bar.setLayoutParams(lp);
        return bar;
    }

    /** Shared pre-checks for text/link sends: previously a tap
     *  with no service/session (or a huge paste) failed silently in
     *  the log and the text stayed, inviting duplicate sends. */
    private boolean sendInputReady(String text) {
        if (text.isEmpty()) { toast("اكتب حاجة الأول"); return false; }
        if (text.length() > 20000) {
            toast("النص طويل جداً (" + text.length()
                    + " حرف) — ابعته كملف من «ابعت ملف أو صورة»");
            return false;
        }
        if (svc() == null || !svc().isEstablished()) {
            toast("مش متصل بكمبيوتر — اقترن واتصل الأول من تبويب الأجهزة");
            return false;
        }
        return true;
    }

    private void pickFiles() {
        Intent pick = new Intent(Intent.ACTION_OPEN_DOCUMENT)
                .addCategory(Intent.CATEGORY_OPENABLE)
                .setType("*/*")
                .putExtra(Intent.EXTRA_ALLOW_MULTIPLE, true)
                .addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION);
        try {
            startActivityForResult(pick, REQ_FILE);
        } catch (Exception e) {
            toast("مش قادرين نفتح منتقي الملفات على الجهاز ده");
        }
    }

 // ---- الأجهزة ------------------------------------------------------------------
    private LinearLayout buildDevicesTab() {
        LinearLayout body = Ui.column(this);

        LinearLayout devicesCard = Ui.card(this, "على شبكتك دلوقتي");
        devicesCard.addView(Ui.caption(this,
                "الأجهزة اللي عليها دجن لينك وفاتحة على نفس الواي فاي بتظهر هنا لوحدها."));
        devicesBox = Ui.column(this);
        devicesBox.setPadding(0, Ui.dp(this, 8), 0, 0);
        devicesCard.addView(devicesBox);
        body.addView(devicesCard);

        LinearLayout manualCard = Ui.card(this, "اتصال يدوي");
        manualCard.addView(Ui.caption(this,
                "مش ظاهر جهازك؟ ممكن الراوتر عازل الأجهزة عن بعض. اكتب IP الكمبيوتر يدوياً:"));
        manualIp = Ui.input(this, "مثال: 192.168.1.10");
        manualIp.setInputType(InputType.TYPE_CLASS_TEXT);
        manualCard.addView(manualIp);
        Button connectManual = Ui.wideButton(this, "اتصل بالـ IP ده", true);
        connectManual.setOnClickListener(v -> {
            String ip = manualIp.getText().toString().trim();
            if (!isPlausibleHost(ip)) {
                toast("اكتب IP صحيح للكمبيوتر (مثال 192.168.1.10) من غير مسافات أو روابط");
                return;
            }
            if (!connectTapAllowed()) return;
            toast("بنتصل بـ " + ip + "…");
            try { LinkService.ensureStarted(this); } catch (Exception ignored) {}
            handler.postDelayed(() -> {
                if (svc() != null) svc().connectTo(ip, Protocol.TCP_PORT, false, null);
                else toast("الخدمة ما بدأتش — اقفل التطبيق وافتحه تاني");
                if (canShowDialog()) { selectTab(TAB_HOME); refresh(); }
            }, 300);
        });
        manualCard.addView(connectManual);
        body.addView(manualCard);

        LinearLayout trustedCard = Ui.card(this, "أجهزة موثوقة");
        trustedCard.addView(Ui.caption(this,
                "الأجهزة اللي اقترنت بيها قبل كده. إلغاء الإقران بيمسح الثقة فوراً."));
        trustedDevicesBox = Ui.column(this);
        trustedDevicesBox.setPadding(0, Ui.dp(this, 8), 0, 0);
        trustedCard.addView(trustedDevicesBox);
        body.addView(trustedCard);

        return body;
    }

 // ---- النقل --------------------------------------------------------------------
    private LinearLayout buildTransferTab() {
        LinearLayout body = Ui.column(this);

        body.addView(captureCard());

        LinearLayout sendCard = Ui.card(this, "ابعت للكمبيوتر");
        sendInput = Ui.input(this, "اكتب نص أو رابط هنا…");
        sendInput.setMinLines(2);
        sendInput.setGravity(Gravity.TOP);
        sendCard.addView(sendInput);
        LinearLayout sendRow = Ui.row(this);
        Button sendText = Ui.flexButton(this, "ابعت نص", true);
        sendText.setOnClickListener(v -> {
            String text = sendInput.getText().toString().trim();
            if (!sendInputReady(text)) return;
            svc().sendText(text);
            sendInput.setText("");
            toast("اتبعت النص للكمبيوتر");
        });
        Button sendLink = Ui.flexButton(this, "افتح كرابط هناك", false);
        sendLink.setOnClickListener(v -> {
            String text = sendInput.getText().toString().trim();
            String lower = text.toLowerCase(java.util.Locale.US);
            if (!lower.startsWith("http://") && !lower.startsWith("https://")) {
                toast("الرابط لازم يبدأ بـ http:// أو https://");
                return;
            }
            if (!sendInputReady(text)) return;
            svc().sendLink(text);
            sendInput.setText("");
            toast("اتبعت الرابط — هيفتح على الكمبيوتر");
        });
        sendRow.addView(sendText);
        sendRow.addView(sendLink);
        sendCard.addView(sendRow);
        Button pickFile = Ui.wideButton(this, "ابعت ملف أو صورة", false);
        pickFile.setOnClickListener(v -> pickFiles());
        sendCard.addView(pickFile);
        body.addView(sendCard);

        LinearLayout activeCard = Ui.card(this, "النقل الحالي");
        transferText = Ui.caption(this, "مفيش نقل شغال دلوقتي.");
        activeCard.addView(transferText);
        transferBar = progressBar();
        activeCard.addView(transferBar);
 // Every active/queued send: progress + «إلغاء الإرسال» beside it,
 // plus «إلغاء الكل» — cancelling stops the upload immediately.
        sendsBox = Ui.column(this);
        activeCard.addView(sendsBox);
        offersBox = Ui.column(this);
        activeCard.addView(offersBox);
        body.addView(activeCard);

 // photo backup / folder sync
        LinearLayout syncCard = Ui.card(this, "النسخ الاحتياطي والمزامنة");
        syncCard.addView(Ui.caption(this,
                "بنبعت للكمبيوتر قائمة ملفات المجلد، وهو يطلب الناقص أو المتغير بس — مش كل حاجة كل مرة. الملفات بتوصل بنفس ترتيب مجلداتها."));
        syncSourceText = Ui.body(this, "");
        syncCard.addView(syncSourceText);
        LinearLayout syncRow = Ui.row(this);
        Button cycleSource = Ui.flexButton(this, "غيّر المجلد", false);
        cycleSource.setOnClickListener(v -> cycleSyncSource());
        Button pickFolder = Ui.flexButton(this, "اختار مجلد بنفسك", false);
        pickFolder.setOnClickListener(v -> {
            Intent pick = new Intent(Intent.ACTION_OPEN_DOCUMENT_TREE)
                    .addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION
                            | Intent.FLAG_GRANT_PERSISTABLE_URI_PERMISSION);
            startActivityForResult(pick, REQ_SYNC_FOLDER);
        });
        syncRow.addView(cycleSource);
        syncRow.addView(pickFolder);
        syncCard.addView(syncRow);
        syncCard.addView(Ui.caption(this,
                "النسخ يدوي بس: مفيش صور بتتبعت لوحدها. دوس «ابدأ النسخ الاحتياطي» لما تحب، وتقدر تلغي الدفعة وهي شغالة."));
        Button startBackup = Ui.wideButton(this, "ابدأ النسخ الاحتياطي دلوقتي", true);
        startBackup.setOnClickListener(v -> {
            if (svc() == null || !svc().isPairedSession()) {
                toast("النسخ الاحتياطي محتاج كمبيوتر مقترن ومتصل — شوف تبويب الأجهزة");
                return;
            }
            svc().startSyncBackup();
        });
        syncCard.addView(startBackup);
        Button cancelBackup = Ui.wideButton(this, "إلغاء النسخ الاحتياطي الشغال", false);
        cancelBackup.setOnClickListener(v -> {
            if (svc() != null && svc().syncRunning()) {
                svc().cancelSyncBackup();
                toast("اتلغى النسخ الاحتياطي");
            } else {
                toast("مفيش نسخ احتياطي شغال دلوقتي");
            }
            refresh();
        });
        syncCard.addView(cancelBackup);
        syncStatusText = Ui.caption(this, "");
        syncCard.addView(syncStatusText);
        body.addView(syncCard);

        LinearLayout policyCard = Ui.card(this, "استقبال الملفات");
        policyShortcutText = Ui.body(this, "");
        policyCard.addView(policyShortcutText);
        Button cyclePolicy = Ui.wideButton(this, "غيّر سياسة الاستقبال", false);
        cyclePolicy.setOnClickListener(v -> cycleAcceptPolicy());
        policyCard.addView(cyclePolicy);
        policyCard.addView(Ui.caption(this,
                "الملفات المستلمة بتروح التنزيلات/DjnLink بعد التحقق من بصمتها، والجزء الناقص بيتحفظ عشان الاستكمال."));
        body.addView(policyCard);

        return body;
    }

    private void cycleAcceptPolicy() {
        String cur = store.acceptPolicy();
        String next = "ask".equals(cur) ? "never" : "ask";
        store.setAcceptPolicy(next);
        refresh();
    }

    private String policyLabel() {
        String policy = store.acceptPolicy();
        return "سياسة استقبال الملفات: "
                + ("ask".equals(policy) ? "اسألني كل مرة" : "رفض الكل");
    }

 // ---- الحافظة ------------------------------------------------------------------
    private LinearLayout buildClipboardTab() {
        LinearLayout body = Ui.column(this);

        LinearLayout sendCard = Ui.card(this, "حافظة الموبايل");
        Button sendClip = Ui.wideButton(this, "ابعت الحافظة الحالية للكمبيوتر", true);
        sendClip.setOnClickListener(v ->
                startActivity(new Intent(this, ClipboardSendActivity.class)));
        sendCard.addView(sendClip);
        sendCard.addView(Ui.caption(this,
                "بصراحة: أندرويد بيمنع قراءة الحافظة في الخلفية، فالإرسال من الموبايل بيكون بضغطة منك (الزرار ده، أو بلاطة الإعدادات السريعة «حافظة دجن لينك»، أو قائمة المشاركة). اللي بييجي من الكمبيوتر بيتحط في حافظتك تلقائياً."));
        body.addView(sendCard);

        LinearLayout clipCard = Ui.card(this, "سجل الحافظة");
        clipCard.addView(Ui.caption(this,
                "الأكواد اللي شكلها أكواد تحقق بتتمسح من السجل بعد 60 ثانية لوحدها."));
        clipBox = Ui.column(this);
        clipBox.setPadding(0, Ui.dp(this, 8), 0, 0);
        clipCard.addView(clipBox);
        body.addView(clipCard);

        return body;
    }

 // ---- التحكم -------------------------------------------------------------
    private LinearLayout buildControlTab() {
        LinearLayout body = Ui.column(this);

        controlStatusText = Ui.caption(this, "");
        body.addView(controlStatusText);

 // laptop camera -> phone preview (the reversed webcam).
        LinearLayout pcCamCard = Ui.card(this, "كاميرا اللاب");
        pcCamCard.addView(Ui.caption(this,
                "شغّل كاميرا اللابتوب وشوفها هنا على الموبايل مباشرة. "
                + "الصورة بتيجي من اللاب المقترن بس، على شبكتك المحلية ومشفرة، "
                + "واللاب بيظهر عنده مؤشر إن كاميرته شغالة."));
        FrameLayout pcCamWrap = new FrameLayout(this);
        LinearLayout.LayoutParams pcCamLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, Ui.dp(this, 210));
        pcCamLp.setMargins(0, Ui.dp(this, 10), 0, Ui.dp(this, 6));
        pcCamWrap.setLayoutParams(pcCamLp);
        pcCamPreview = new ImageView(this);
        pcCamPreview.setBackground(Ui.rounded(android.graphics.Color.BLACK,
                Ui.BORDER, 16, this));
        pcCamPreview.setScaleType(ImageView.ScaleType.FIT_CENTER);
        pcCamPreview.setClipToOutline(true);
        pcCamPreview.setLayoutParams(new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT));
        pcCamWrap.addView(pcCamPreview);
        pcCamCard.addView(pcCamWrap);
        pcCamStatusText = Ui.body(this, "");
        pcCamCard.addView(pcCamStatusText);
        pcCamDiagText = Ui.faint(this, "");
        pcCamCard.addView(pcCamDiagText);
        LinearLayout pcCamRow = Ui.row(this);
        pcCamStartBtn = Ui.flexButton(this, "شغّل كاميرا اللاب", true);
        pcCamStartBtn.setMinHeight(Ui.dp(this, 54));
        pcCamStartBtn.setOnClickListener(v -> {
            LinkService s = svc();
            if (s == null) toast("الخدمة لسه بتبدأ — استنى لحظة وجرّب تاني");
            else if (s.pcCamRequested || s.pcCamActive) {
                toast("كاميرا اللاب شغالة أو بتتطلب أصلاً");
            } else s.requestPcCamera();
            refresh();
        });
        pcCamStopBtn = Ui.flexButton(this, "وقف كاميرا اللاب", false);
        pcCamStopBtn.setOnClickListener(v -> {
            if (svc() != null) svc().stopPcCamera(null, true);
            refresh();
        });
        pcCamRow.addView(pcCamStartBtn);
        pcCamRow.addView(pcCamStopBtn);
        pcCamCard.addView(pcCamRow);
        LinearLayout pcCamRow2 = Ui.row(this);
        pcCamSnapBtn = Ui.flexButton(this, "احفظ لقطة", false);
        pcCamSnapBtn.setOnClickListener(v -> savePcCamSnapshot(false));
        pcCamShareBtn = Ui.flexButton(this, "شارك لقطة", false);
        pcCamShareBtn.setOnClickListener(v -> savePcCamSnapshot(true));
        pcCamRow2.addView(pcCamSnapBtn);
        pcCamRow2.addView(pcCamShareBtn);
        pcCamCard.addView(pcCamRow2);
        body.addView(pcCamCard);

 // PC now-playing + remote media control
        LinearLayout pcCard = Ui.card(this, "شغال على الكمبيوتر");
        pcMediaText = Ui.body(this, "مفيش حاجة شغالة على الكمبيوتر دلوقتي.");
        pcCard.addView(pcMediaText);
        LinearLayout pcRow = Ui.row(this);
        Button pcPrev = Ui.flexButton(this, "السابق", false);
        pcPrev.setOnClickListener(v -> mediaControlPc("previous"));
        Button pcPlay = Ui.flexButton(this, "تشغيل / إيقاف", true);
        pcPlay.setOnClickListener(v -> mediaControlPc("play_pause"));
        Button pcNext = Ui.flexButton(this, "التالي", false);
        pcNext.setOnClickListener(v -> mediaControlPc("next"));
        pcRow.addView(pcPrev);
        pcRow.addView(pcPlay);
        pcRow.addView(pcNext);
        pcCard.addView(pcRow);
        LinearLayout volRow = Ui.row(this);
        Button volDown = Ui.flexButton(this, "الصوت −", false);
        volDown.setOnClickListener(v -> mediaControlPc("volume_down"));
        Button volMute = Ui.flexButton(this, "كتم", false);
        volMute.setOnClickListener(v -> mediaControlPc("mute"));
        Button volUp = Ui.flexButton(this, "الصوت +", false);
        volUp.setOnClickListener(v -> mediaControlPc("volume_up"));
        volRow.addView(volDown);
        volRow.addView(volMute);
        volRow.addView(volUp);
        pcCard.addView(volRow);
        body.addView(pcCard);

 // Phone now-playing (also mirrored to the PC)
        LinearLayout phoneCard = Ui.card(this, "شغال على الموبايل");
        phoneMediaText = Ui.body(this, "مفيش ميديا شغالة على الموبايل، أو صلاحية الإشعارات مقفولة.");
        phoneCard.addView(phoneMediaText);
        LinearLayout phoneRow = Ui.row(this);
        Button phPrev = Ui.flexButton(this, "السابق", false);
        phPrev.setOnClickListener(v -> mediaControlPhone("previous"));
        Button phPlay = Ui.flexButton(this, "تشغيل / إيقاف", true);
        phPlay.setOnClickListener(v -> mediaControlPhone("play_pause"));
        Button phNext = Ui.flexButton(this, "التالي", false);
        phNext.setOnClickListener(v -> mediaControlPhone("next"));
        phoneRow.addView(phPrev);
        phoneRow.addView(phPlay);
        phoneRow.addView(phNext);
        phoneCard.addView(phoneRow);
        phoneCard.addView(Ui.caption(this,
                "اللي شغال على الموبايل بيظهر على الكمبيوتر كمان، وتقدر تتحكم فيه من هناك. قراءة جلسات الميديا محتاجة صلاحية الإشعارات من الإعدادات."));
        body.addView(phoneCard);

 // Touchpad
        LinearLayout padCard = Ui.card(this, "تاتش باد");
        padCard.addView(Ui.caption(this,
                "حرّك صباعك لتحريك المؤشر، ضغطة = كليك شمال، ضغطة بصابعين = كليك يمين، اسحب بصابعين للتمرير."));
        FrameLayout padWrap = new FrameLayout(this);
        LinearLayout.LayoutParams padLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, Ui.dp(this, 320));
        padLp.setMargins(0, Ui.dp(this, 10), 0, Ui.dp(this, 6));
        padWrap.setLayoutParams(padLp);
        View pad = new View(this);
        pad.setBackground(Ui.rounded(Ui.BG2, Ui.BORDER, 20, this));
        pad.setLayoutParams(new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT));
        attachTouchpad(pad);
        padWrap.addView(pad);
        TextView padHint = Ui.faint(this, "اسحب هنا");
        padHint.setClickable(false);
        padHint.setFocusable(false);
        padHint.setGravity(Gravity.CENTER);
        padHint.setLayoutParams(new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT));
        padWrap.addView(padHint);
        padCard.addView(padWrap);
        LinearLayout clickRow = Ui.row(this);
        Button leftClick = Ui.flexButton(this, "كليك شمال", true);
        leftClick.setOnClickListener(v -> remoteClick("left"));
        Button middleClick = Ui.flexButton(this, "كليك أوسط", false);
        middleClick.setOnClickListener(v -> remoteClick("middle"));
        Button rightClick = Ui.flexButton(this, "كليك يمين", false);
        rightClick.setOnClickListener(v -> remoteClick("right"));
        clickRow.addView(leftClick);
        clickRow.addView(middleClick);
        clickRow.addView(rightClick);
        padCard.addView(clickRow);
        body.addView(padCard);

 // Keyboard
        LinearLayout kbCard = Ui.card(this, "كيبورد");
        remoteTextInput = Ui.input(this, "اكتب هنا وابعت للكمبيوتر…");
        kbCard.addView(remoteTextInput);
        Button sendRemoteText = Ui.wideButton(this, "ابعت النص للكمبيوتر", true);
        sendRemoteText.setOnClickListener(v -> {
            String text = remoteTextInput.getText().toString();
            if (text.isEmpty()) { toast("اكتب حاجة الأول"); return; }
            if (text.length() > 2000) {
                toast("النص طويل على الكتابة مكان المؤشر — ابعته كحافظة أو نص من تبويب النقل");
                return;
            }
            LinkService s = svc();
            if (s != null && s.sendRemoteInput("text", 0, 0, null, null, text)) {
                remoteTextInput.setText("");
            } else {
                toast("التحكم محتاج جهاز مقترن ومتصل");
            }
        });
        kbCard.addView(sendRemoteText);
        String[][] keys = {
                {"Enter", "enter"}, {"مسح", "backspace"}, {"Esc", "esc"}, {"Tab", "tab"},
                {"↑", "up"}, {"↓", "down"}, {"←", "left"}, {"→", "right"},
                {"نسخ", "ctrl+c"}, {"لصق", "ctrl+v"}, {"تحديد الكل", "ctrl+a"},
                {"تراجع", "ctrl+z"}};
        for (int r = 0; r < keys.length; r += 4) {
            LinearLayout row = Ui.row(this);
            for (int i = r; i < Math.min(r + 4, keys.length); i++) {
                final String key = keys[i][1];
                Button b = Ui.chip(this, keys[i][0]);
                b.setOnClickListener(v -> remoteKey(key));
                row.addView(b);
            }
            kbCard.addView(row);
        }
        body.addView(kbCard);

 // webcam
        LinearLayout webcamCard = Ui.card(this, "كاميرا الموبايل كويب كام");
        webcamCard.addView(Ui.caption(this,
                "الكاميرا بتبعت صورة حية لمعاينة على الكمبيوتر (1280×720 كحد أقصى، لحد 30 إطار/ثانية حسب ما الشبكة تستحمل، والمعدل الفعلي وعدادات الإطارات ظاهرة تحت). الكمبيوتر يقدر يطلب التشغيل، وانت تقدر توقف في أي وقت من هنا أو من الإشعار. ملحوظة بصراحة: دي معاينة على الكمبيوتر مع لقطة للحافظة، مش كاميرا افتراضية بتظهر في Zoom وغيره — دي خطوة تعريف منفصلة لاحقاً."));
        webcamStatusText = Ui.body(this, "");
        webcamCard.addView(webcamStatusText);
        LinearLayout webcamRow = Ui.row(this);
        Button webcamStart = Ui.flexButton(this, "شغّل الويب كام", true);
        webcamStart.setOnClickListener(v -> ensureCameraPermission("webcam"));
        Button webcamStop = Ui.flexButton(this, "وقف الويب كام", false);
        webcamStop.setOnClickListener(v -> {
            if (svc() != null) svc().stopWebcam("وقفت الويب كام من التطبيق");
        });
        webcamRow.addView(webcamStart);
        webcamRow.addView(webcamStop);
        webcamCard.addView(webcamRow);
        body.addView(webcamCard);

 // scanner + QR
        LinearLayout cameraCard = Ui.card(this, "ماسح مستندات وقارئ أكواد");
        cameraCard.addView(Ui.caption(this,
                "الماسح: صوّر ورقة جوه إطار، هتتقص ويتحسّن تباينها وتوصل الكمبيوتر PDF. قارئ الأكواد: امسح QR أو باركود وابعت نتيجته لحافظة الكمبيوتر أو اكتبها مكان المؤشر هناك."));
        LinearLayout cameraRow = Ui.row(this);
        Button scanBtn = Ui.flexButton(this, "ماسح مستندات", true);
        scanBtn.setOnClickListener(v -> ensureCameraPermission(CameraActivity.MODE_SCAN));
        Button qrBtn = Ui.flexButton(this, "قارئ QR وباركود", false);
        qrBtn.setOnClickListener(v -> ensureCameraPermission(CameraActivity.MODE_QR));
        cameraRow.addView(scanBtn);
        cameraRow.addView(qrBtn);
        cameraCard.addView(cameraRow);
        body.addView(cameraCard);

        return body;
    }

    private void mediaControlPc(String action) {
        LinkService s = svc();
        if (s == null || !s.isPairedSession()) {
            toast("تحكم ميديا الكمبيوتر محتاج جهاز مقترن ومتصل");
            return;
        }
        s.sendMediaControl(action);
    }

    private void mediaControlPhone(String action) {
        LinkService s = svc();
        if (!store.mediaSyncEnabled()) {
            toast("مزامنة الميديا مقفولة — فعّلها من الإعدادات الأول");
            return;
        }
        boolean ok = s != null && s.mediaHub != null && s.mediaHub.control(action);
        if (!ok) {
            if (!NotificationMirrorService.accessGranted(this)) {
                showFeatureOffDialog("مزامنة الميديا",
                        "قراءة جلسات الميديا محتاجة صلاحية الوصول إلى الإشعارات.");
            } else {
                toast("مفيش جلسة ميديا شغالة على الموبايل");
            }
        }
        if (s != null && s.mediaHub != null) s.mediaHub.publishForce();
        refresh();
    }

    private void remoteClick(String button) {
        LinkService s = svc();
        if (s == null || !s.sendRemoteInput("click", 0, 0, button, null, null)) {
            toast("التاتش باد محتاج جهاز مقترن ومتصل");
        }
    }

    private void remoteKey(String key) {
        LinkService s = svc();
        if (s == null || !s.sendRemoteInput("key", 0, 0, null, key, null)) {
            toast("الكيبورد محتاج جهاز مقترن ومتصل");
        }
    }

    /**
     * Touchpad gestures: 1-finger move (smoothed, scaled), tap = left click,
     * 2-finger tap = right click, 2-finger drag = scroll. Sends are
     * throttled here to ~80/s and hard-capped in LinkService at 100/s.
     */
    private void attachTouchpad(View pad) {
        pad.setOnTouchListener(new View.OnTouchListener() {
            private float lastX, lastY, downX, downY, accumX, accumY, scrollAccum;
            private long downAt, lastSendAt;
            private int maxPointers;
            private boolean moved;

            @Override public boolean onTouch(View v, MotionEvent e) {
                LinkService s = svc();
                int action = e.getActionMasked();
                switch (action) {
                    case MotionEvent.ACTION_DOWN:
                        downAt = System.currentTimeMillis();
                        downX = lastX = e.getX();
                        downY = lastY = e.getY();
                        accumX = accumY = scrollAccum = 0;
                        maxPointers = 1;
                        moved = false;
                        return true;
                    case MotionEvent.ACTION_POINTER_DOWN:
                        maxPointers = Math.max(maxPointers, e.getPointerCount());
                        lastX = avgX(e);
                        lastY = avgY(e);
                        return true;
                    case MotionEvent.ACTION_MOVE: {
                        float x = avgX(e), y = avgY(e);
                        float dx = x - lastX, dy = y - lastY;
                        lastX = x;
                        lastY = y;
                        if (Math.abs(e.getX() - downX) > Ui.dp(MainActivity.this, 10)
                                || Math.abs(e.getY() - downY) > Ui.dp(MainActivity.this, 10)) {
                            moved = true;
                        }
                        if (s == null) return true;
                        long now = System.currentTimeMillis();
                        if (e.getPointerCount() >= 2) {
                            scrollAccum += dy;
                            float notches = -scrollAccum / Ui.dp(MainActivity.this, 42);
                            if (Math.abs(notches) >= 1 && now - lastSendAt >= 12) {
                                int n = (int) notches;
                                scrollAccum += n * Ui.dp(MainActivity.this, 42);
                                lastSendAt = now;
                                s.sendRemoteInput("scroll", 0, n, null, null, null);
                            }
                        } else {
 // Smooth + scale: accumulate fractional deltas.
                            accumX = accumX * 0.35f + dx * 1.7f;
                            accumY = accumY * 0.35f + dy * 1.7f;
                            int ix = Math.round(accumX);
                            int iy = Math.round(accumY);
                            if ((ix != 0 || iy != 0) && now - lastSendAt >= 12) {
                                accumX -= ix;
                                accumY -= iy;
                                lastSendAt = now;
                                s.sendRemoteInput("move", ix, iy, null, null, null);
                            }
                        }
                        return true;
                    }
                    case MotionEvent.ACTION_UP: {
                        long held = System.currentTimeMillis() - downAt;
                        if (!moved && held < 300) {
                            remoteClick(maxPointers >= 2 ? "right" : "left");
                        }
                        return true;
                    }
                    case MotionEvent.ACTION_CANCEL:
                        return true;
                    default:
                        return true;
                }
            }

            private float avgX(MotionEvent e) {
                float sum = 0;
                for (int i = 0; i < e.getPointerCount(); i++) sum += e.getX(i);
                return sum / e.getPointerCount();
            }

            private float avgY(MotionEvent e) {
                float sum = 0;
                for (int i = 0; i < e.getPointerCount(); i++) sum += e.getY(i);
                return sum / e.getPointerCount();
            }
        });
    }

    /** Label + Switch row used by every permission card. */
    private LinearLayout switchRow(String label, boolean checked,
                                   android.widget.CompoundButton.OnCheckedChangeListener listener) {
        LinearLayout row = Ui.row(this);
        row.setPadding(0, Ui.dp(this, 6), 0, Ui.dp(this, 6));
        TextView text = Ui.body(this, label);
        text.setLayoutParams(new LinearLayout.LayoutParams(
                0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        row.addView(text);
        Switch sw = new Switch(this);
        sw.setChecked(checked);
        sw.setMinHeight(Ui.dp(this, 48));
        sw.setOnCheckedChangeListener(listener);
        row.addView(sw);
        return row;
    }

    /**
     * «مشاكل الأذونات؟» — the restricted-settings greyed-toggle trap
     * explained with what each screen looks like, plus every manual path.
     * Ziad hit this twice; a toast was not enough.
     */
    private LinearLayout permissionHelpCard() {
        LinearLayout card = Ui.card(this, "مشاكل الأذونات؟ الزرار رمادي؟");
        card.addView(Ui.caption(this,
                "لو أي زرار في إعدادات النظام رمادي ومش بيتحرك، أو ظهرت رسالة "
                + "إنجليزية «Restricted setting — For your security, this setting "
                + "is currently unavailable»، فده قفل أندرويد للتطبيقات المثبتة "
                + "من بره متجر جوجل. مش عطل في دجن لينك، وفتحه كده بالترتيب:"));
        String[] steps = {
                "افتح إعدادات الموبايل ← التطبيقات ← Djn Link. هتشوف شاشة "
                        + "«معلومات التطبيق» فيها اسم التطبيق وأزرار زي الأذونات "
                        + "والتخزين والبطارية.",
                "دوس ⋮ (التلات نقط) أعلى الشاشة — على شاومي/ريدمي مكانها "
                        + "أعلى الشاشة على الطرف. هتظهر قائمة صغيرة.",
                "اختار «السماح بالإعدادات المقيدة» (Allow restricted settings) "
                        + "وأكّد ببصمتك أو رمز القفل لو طلبه.",
                "ارجع لدجن لينك ودوس «فعّلها» في نفس الصف تاني — الزرار اللي "
                        + "كان رمادي (زي «الوصول إلى الإشعارات») هيبقى شغال دلوقتي، "
                        + "فعّله وأكّد رسالة التحذير.",
                "لو إذن عادي (كاميرا/صور/مكالمات) ما ظهرش طلبه أصلاً: "
                        + "الإعدادات ← التطبيقات ← Djn Link ← الأذونات، وفعّله من هناك.",
                "البطارية يدوياً: الإعدادات ← البطارية ← توفير البطارية "
                        + "للتطبيقات ← Djn Link ← بدون قيود.",
                "التشغيل التلقائي يدوياً: الإعدادات ← التطبيقات ← Djn Link "
                        + "← التشغيل التلقائي، واقفل التطبيق بالقفل في التطبيقات الحديثة.",
        };
        for (int i = 0; i < steps.length; i++) {
            LinearLayout step = Ui.row(this);
            step.setGravity(Gravity.TOP);
            step.setPadding(0, Ui.dp(this, 4), 0, Ui.dp(this, 4));
            TextView num = Ui.bold(this, String.valueOf(i + 1), Ui.GOLD, 14);
            num.setBackground(Ui.rounded(Ui.GOLD_SOFT, Ui.BORDER, 999, this));
            num.setGravity(Gravity.CENTER);
            LinearLayout.LayoutParams nlp = new LinearLayout.LayoutParams(
                    Ui.dp(this, 26), Ui.dp(this, 26));
            nlp.setMarginEnd(Ui.dp(this, 10));
            num.setLayoutParams(nlp);
            TextView text = Ui.text(this, steps[i], Ui.TEXT, 14);
            text.setLayoutParams(new LinearLayout.LayoutParams(
                    0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
            step.addView(num);
            step.addView(text);
            card.addView(step);
        }
        Button appInfo = Ui.wideButton(this, "1) افتح معلومات التطبيق (⋮ من هنا)", true);
        appInfo.setOnClickListener(v -> openAppInfoSettings());
        card.addView(appInfo);
        Button notifAccess = Ui.wideButton(this, "2) افتح الوصول إلى الإشعارات", false);
        notifAccess.setOnClickListener(v -> openNotificationAccessSettings());
        card.addView(notifAccess);
        LinearLayout row = Ui.row(this);
        Button battery = Ui.flexButton(this, "إعدادات البطارية", false);
        battery.setOnClickListener(v -> openSettingsIntent(
                new Intent(Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS),
                "المسار اليدوي: الإعدادات ← البطارية ← توفير البطارية "
                        + "للتطبيقات ← Djn Link ← بدون قيود."));
        row.addView(battery);
        card.addView(row);
        card.addView(Ui.caption(this,
                "بعد أي تغيير في إعدادات النظام ارجع هنا — كل صف في «تفعيل كل "
                + "المميزات» بيقرأ الحالة الحقيقية من النظام، ومفيش ✓ بتتحط "
                + "من غير ما الإذن يبقى ممنوح فعلاً (ما عدا التشغيل التلقائي "
                + "اللي أندرويد ما بيقدرش يقراه، وده بيتم بتأكيدك انت)."));
        return card;
    }

 // ---- in-app update (GitHub Releases) --------------------------------------
    private LinearLayout buildUpdateCard() {
        LinearLayout card = Ui.card(this, "تحديث التطبيق");
        card.addView(Ui.caption(this,
                "النسخة اللي عندك: " + UpdateManager.currentVersion(this)
                        + ". التحديثات بتنزل من إصدارات GitHub الرسمية "
                        + "(Ziad-Dev187/djn-link) جوه التطبيق نفسه — مش لازم "
                        + "تفتح المتصفح. بنتحقق لوحدنا مرة في اليوم، وتقدر "
                        + "تتحقق يدوياً أي وقت. التثبيت بيتم من مثبّت أندرويد "
                        + "بتأكيدك، مفيش تثبيت صامت."));
        updateStatusText = Ui.body(this, "");
        updateStatusText.setPadding(0, Ui.dp(this, 8), 0, 0);
        card.addView(updateStatusText);
        updateProgressBar = progressBar();
        card.addView(updateProgressBar);
        updateCheckBtn = Ui.wideButton(this, "اتحقق من وجود تحديث", true);
        updateCheckBtn.setOnClickListener(v -> checkForUpdate(true));
        card.addView(updateCheckBtn);
        updateDownloadBtn = Ui.wideButton(this, "نزّل التحديث دلوقتي", true);
        updateDownloadBtn.setVisibility(View.GONE);
        updateDownloadBtn.setOnClickListener(v -> startUpdateDownload());
        card.addView(updateDownloadBtn);
        updateCancelBtn = Ui.wideButton(this, "إلغاء تنزيل التحديث", false);
        updateCancelBtn.setVisibility(View.GONE);
        updateCancelBtn.setOnClickListener(v -> {
            updateManager.cancelDownload();
            setUpdateStatus("بنلغي تنزيل التحديث…");
            v.setEnabled(false);
        });
        card.addView(updateCancelBtn);
        updateInstallBtn = Ui.wideButton(this, "ثبّت التحديث اللي نزل", true);
        updateInstallBtn.setVisibility(View.GONE);
        updateInstallBtn.setOnClickListener(v -> confirmInstallUpdate());
        card.addView(updateInstallBtn);
        return card;
    }

    /** No cached release snapshot: it was a stale-substitution surface.
     *  Silent GitHub check at most once a day; manual check anytime. */
    private void initUpdateState() {
        setUpdateStatus("انت على النسخة "
                + UpdateManager.currentVersion(this) + ".");
        renderUpdateBanner();
        long last = store.lastUpdateCheckAt();
        if (System.currentTimeMillis() - last > 24L * 60 * 60 * 1000) {
            checkForUpdate(false);
        }
    }

    private void setUpdateStatus(String s) {
        if (updateStatusText != null) updateStatusText.setText(trunc(s, 600));
    }

    private void checkForUpdate(boolean manual) {
        if (updateChecking || updateDownloading) return;
        updateChecking = true;
        if (manual) {
            setUpdateStatus("بنتحقق من GitHub…");
            if (updateCheckBtn != null) updateCheckBtn.setEnabled(false);
        }
        updateManager.check(this, (release, newer, error) ->
                runOnUiThread(() -> {
                    updateChecking = false;
                    if (isDestroyed()) return;
                    if (updateCheckBtn != null) updateCheckBtn.setEnabled(true);
                    if (error != null) {
 // Silent daily check failing (offline etc.) must
 // not nag; manual check always reports honestly.
                        if (manual) setUpdateStatus(error);
                        return;
                    }
                    store.setLastUpdateCheckAt(System.currentTimeMillis());
                    if (newer) {
                        latestRelease = release;
                        downloadedApk = null;
                        setUpdateStatus("فيه تحديث جديد: " + release.version
                                + " — " + release.name + " ("
                                + Protocol.humanBytes(release.apkSize)
                                + "). دوس «نزّل التحديث دلوقتي».");
                    } else {
                        latestRelease = null;
                        setUpdateStatus("انت على أحدث نسخة ("
                                + UpdateManager.currentVersion(this) + ") ✓");
                    }
                    renderUpdateBanner();
                    refreshUpdateButtons();
                }));
    }

    private void refreshUpdateButtons() {
        boolean hasUpdate = latestRelease != null && UpdateManager
                .compareVersions(latestRelease.version,
                        UpdateManager.currentVersion(this)) > 0;
        if (updateDownloadBtn != null) {
            updateDownloadBtn.setVisibility(hasUpdate && !updateDownloading
                    && downloadedApk == null ? View.VISIBLE : View.GONE);
            if (hasUpdate) {
                updateDownloadBtn.setText("نزّل تحديث " + latestRelease.version
                        + " (" + Protocol.humanBytes(latestRelease.apkSize) + ")");
            }
        }
        if (updateCancelBtn != null) {
            updateCancelBtn.setVisibility(
                    updateDownloading ? View.VISIBLE : View.GONE);
            if (updateDownloading) updateCancelBtn.setEnabled(true);
        }
        if (updateInstallBtn != null) {
 // Only offer install for a release still newer than us:
 // after installing/updating elsewhere the stale APK must
 // not be offered as a downgrade/reinstall.
            updateInstallBtn.setVisibility(
                    downloadedApk != null && hasUpdate
                            ? View.VISIBLE : View.GONE);
        }
        if (updateProgressBar != null && !updateDownloading) {
            updateProgressBar.setVisibility(View.GONE);
        }
    }

    private void renderUpdateBanner() {
        if (updateBannerBox == null) return;
        boolean hasUpdate = latestRelease != null && UpdateManager
                .compareVersions(latestRelease.version,
                        UpdateManager.currentVersion(this)) > 0;
        String sig = hasUpdate ? latestRelease.version : "";
        if (sig.equals(sigUpdateBanner)) return;
        sigUpdateBanner = sig;
        updateBannerBox.removeAllViews();
        if (!hasUpdate) return;
        LinearLayout banner = Ui.card(this, "تحديث متاح: " + latestRelease.version);
        banner.setBackground(Ui.rounded(Ui.GOLD_SOFT, Ui.GOLD, 20, this));
        banner.addView(Ui.caption(this,
                "نزلت نسخة أحدث من دجن لينك على GitHub. تقدر تنزّلها "
                        + "وتثبتها من جوه التطبيق من غير ما تفتح المتصفح."));
        Button go = Ui.wideButton(this, "حدّث دلوقتي", true);
        go.setOnClickListener(v -> {
            selectTab(TAB_SETTINGS);
            tabScreens[TAB_SETTINGS].post(() ->
                    tabScreens[TAB_SETTINGS].smoothScrollTo(0, 0));
        });
        banner.addView(go);
        updateBannerBox.addView(banner);
    }

    private void startUpdateDownload() {
        if (latestRelease == null || updateDownloading) return;
        updateDownloading = true;
        downloadedApk = null;
        setUpdateStatus("بننزّل تحديث " + latestRelease.version + "…");
        if (updateProgressBar != null) {
            updateProgressBar.setVisibility(View.VISIBLE);
            updateProgressBar.setProgress(0);
        }
        refreshUpdateButtons();
        updateManager.download(this, latestRelease,
                new UpdateManager.DownloadCallback() {
                    @Override public void onProgress(long done, long total) {
                        runOnUiThread(() -> {
                            if (isDestroyed()) return;
                            int pct = total > 0
                                    ? (int) Math.max(0, Math.min(100,
                                            done * 100 / total)) : 0;
                            if (updateProgressBar != null) {
                                updateProgressBar.setProgress(pct);
                            }
                            setUpdateStatus("بننزّل التحديث — " + pct + "% ("
                                    + Protocol.humanBytes(done) + " / "
                                    + Protocol.humanBytes(total) + ")");
                        });
                    }

                    @Override public void onDone(java.io.File apk, String error) {
                        runOnUiThread(() -> {
                            updateDownloading = false;
                            if (isDestroyed()) return;
                            if (error != null) {
                                setUpdateStatus(error);
                            } else {
                                downloadedApk = apk;
                                setUpdateStatus("نزل التحديث واتحققنا من "
                                        + "حجمه وبصمته ✓ — دوس «ثبّت التحديث "
                                        + "اللي نزل» وأكّد في مثبّت أندرويد.");
                            }
                            refreshUpdateButtons();
                        });
                    }
                });
    }

    /** Explain the unknown-apps grant first if needed, then hand the
     *  verified APK to the system installer (user confirms there). */
    private void confirmInstallUpdate() {
        if (downloadedApk == null || !downloadedApk.exists()) {
            setUpdateStatus("ملف التحديث مش موجود — نزّله تاني.");
            downloadedApk = null;
            refreshUpdateButtons();
            return;
        }
        if (!UpdateManager.canInstall(this)) {
            explainThen("إذن تثبيت التحديثات",
                    "أندرويد بيطلب تسمح لدجن لينك يثبّت تحديثاته بنفسه "
                            + "(لأنه مش من متجر جوجل). هنفتح صفحة النظام: "
                            + "فعّل «السماح بتثبيت تطبيقات غير معروفة» أو "
                            + "«Allow from this source» لدجن لينك، وبعدين "
                            + "ارجع هنا وهنكمل التثبيت. كل تحديث بعد كده "
                            + "هيطلب تأكيدك في المثبّت برضه — مفيش تثبيت صامت.",
                    "افتح صفحة الإذن",
                    () -> {
                        pendingInstallAfterGrant = true;
                        openSettingsIntent(
                                UpdateManager.unknownSourcesIntent(this),
                                "المسار اليدوي: الإعدادات ← التطبيقات ← "
                                        + "Djn Link ← تثبيت تطبيقات غير معروفة "
                                        + "← فعّل «السماح من هذا المصدر».");
                    });
            return;
        }
        try {
            UpdateManager.launchInstaller(this, downloadedApk);
            setUpdateStatus("فتحنا مثبّت أندرويد — أكّد التثبيت هناك. "
                    + "بياناتك وإقرانك هيفضلوا زي ما هما.");
        } catch (Exception e) {
            setUpdateStatus("ما قدرناش نفتح المثبّت: " + e.getMessage()
                    + " — جرّب تاني أو نزّل النسخة من صفحة GitHub.");
        }
    }

 // ---- active sends list (progress + cancel beside each) -------------------
    private void renderSends(LinkService s) {
        if (sendsBox == null || homeSendsBox == null) return;
        java.util.List<LinkService.TransferInfo> sends = s.outgoingTransfers();
        boolean sync = s.syncRunning();
 // Rebuild only when the SET or a state changes. Progress/bytes
 // update in place below: rebuilding on every % recreated the
 // «إلغاء الإرسال» button under the user's finger mid-tap.
        StringBuilder sig = new StringBuilder();
        for (LinkService.TransferInfo t : sends) {
            sig.append(t.transferId).append(':').append(t.state).append(';');
        }
        sig.append("sync=").append(sync);
        if (!sig.toString().equals(sigSends)) {
            sigSends = sig.toString();
            fillSendsBox(sendsBox, sends, sync,
                    sendsBarsTransfer, sendsTextsTransfer);
            fillSendsBox(homeSendsBox, sends, sync,
                    sendsBarsHome, sendsTextsHome);
        }
        for (LinkService.TransferInfo t : sends) {
            int pct = t.progress < 0 ? 0 : Math.min(100, t.progress);
            ProgressBar b1 = sendsBarsTransfer.get(t.transferId);
            if (b1 != null) b1.setProgress(pct);
            ProgressBar b2 = sendsBarsHome.get(t.transferId);
            if (b2 != null) b2.setProgress(pct);
            String label = sendStateLabel(t);
            TextView x1 = sendsTextsTransfer.get(t.transferId);
            if (x1 != null && !label.equals(x1.getText().toString())) x1.setText(label);
            TextView x2 = sendsTextsHome.get(t.transferId);
            if (x2 != null && !label.equals(x2.getText().toString())) x2.setText(label);
        }
    }

    private String sendStateLabel(LinkService.TransferInfo t) {
        String stateLabel = "preparing".equals(t.state)
                ? "بنجهزه (حساب البصمة)…"
                : "waiting".equals(t.state)
                        ? "مستني قبول الكمبيوتر…"
                        : "بيتبعت دلوقتي";
        return stateLabel
                + (t.size > 0 ? " • " + Protocol.humanBytes(t.sentBytes)
                        + " / " + Protocol.humanBytes(t.size)
                        + (t.progress >= 0
                                ? " • " + Math.min(100, t.progress) + "%" : "")
                        : "")
                + ("sync".equals(t.kind) ? " • نسخ احتياطي" : "");
    }

    private void fillSendsBox(LinearLayout box,
                              java.util.List<LinkService.TransferInfo> sends,
                              boolean sync,
                              java.util.Map<String, ProgressBar> bars,
                              java.util.Map<String, TextView> texts) {
        box.removeAllViews();
        bars.clear();
        texts.clear();
        if (sends.isEmpty() && !sync) return;
        for (LinkService.TransferInfo t : sends) {
            LinearLayout item = Ui.itemCard(this);
            item.addView(Ui.bold(this, t.name, Ui.TEXT, 15));
            TextView stateText = Ui.caption(this, sendStateLabel(t));
            texts.put(t.transferId, stateText);
            item.addView(stateText);
            ProgressBar bar = progressBar();
            bar.setVisibility(t.progress >= 0 ? View.VISIBLE : View.GONE);
            bar.setProgress(t.progress < 0 ? 0 : Math.min(100, t.progress));
            bars.put(t.transferId, bar);
            item.addView(bar);
            Button cancel = Ui.wideButton(this, "إلغاء الإرسال", false);
            cancel.setTextColor(Ui.RED);
            final String id = t.transferId;
            final String name = t.name;
            cancel.setOnClickListener(v -> {
                v.setEnabled(false);
                boolean ok = svc() != null && svc().cancelTransfer(id);
                toast(ok ? "اتلغى إرسال " + trunc(name, 80)
                        : "الإرسال ده خلص أو اتلغى أصلاً");
                sigSends = "";
                refresh();
            });
            item.addView(cancel);
            box.addView(item);
        }
        if (sync) {
            LinearLayout item = Ui.itemCard(this);
            item.addView(Ui.bold(this, "النسخ الاحتياطي شغال", Ui.TEXT, 15));
            item.addView(Ui.caption(this,
                    "دفعة صور/ملفات بتتبعت للكمبيوتر. تقدر تلغيها كلها دلوقتي."));
            Button cancelSync = Ui.wideButton(this, "إلغاء النسخ الاحتياطي", false);
            cancelSync.setTextColor(Ui.RED);
            cancelSync.setOnClickListener(v -> {
                if (svc() != null) svc().cancelSyncBackup();
                toast("اتلغى النسخ الاحتياطي");
                sigSends = "";
                refresh();
            });
            item.addView(cancelSync);
            box.addView(item);
        }
        if (sends.size() + (sync ? 1 : 0) > 1) {
            Button cancelAll = Ui.wideButton(this, "إلغاء الكل", true);
            cancelAll.setOnClickListener(v -> {
                if (svc() != null) svc().cancelAllTransfers();
                toast("اتلغى الإرسال كله");
                sigSends = "";
                refresh();
            });
            box.addView(cancelAll);
        }
    }

 // ---- الإعدادات ----------------------------------------------------------------
    private LinearLayout buildSettingsTab() {
        LinearLayout body = Ui.column(this);

        wizardSettingsBox = Ui.column(this);
        body.addView(wizardSettingsBox);

        body.addView(buildUpdateCard());

        body.addView(permissionHelpCard());

        LinearLayout deviceCard = Ui.card(this, "الجهاز");
        deviceCard.addView(Ui.caption(this, "اسم الموبايل اللي بيظهر على الكمبيوتر:"));
        nameInput = Ui.input(this, "اسم الجهاز");
        nameInput.setText(store.deviceName());
        deviceCard.addView(nameInput);
        Button saveName = Ui.wideButton(this, "احفظ الاسم", true);
        saveName.setOnClickListener(v -> {
 // Cap + strip controls: the name rides discovery broadcasts
 // and the hello frame, and renders on the PC.
            String n = Ui.cleanDisplay(nameInput.getText().toString())
                    .replace('\n', ' ').trim();
            if (n.length() > 64) n = trunc(n, 64).replace("…", "").trim();
            if (n.isEmpty()) {
                toast("اكتب اسم للجهاز الأول");
            } else {
                nameInput.setText(n);
                store.setDeviceName(n);
                toast("اتحفظ الاسم — هيظهر في الاكتشاف خلال ثواني");
                if (svc() != null) svc().refreshStatus();
                refresh();
            }
        });
        deviceCard.addView(saveName);
        body.addView(deviceCard);

        LinearLayout policyCard = Ui.card(this, "استقبال الملفات");
        policyText = Ui.body(this, "");
        policyCard.addView(policyText);
        Button cyclePolicy = Ui.wideButton(this, "غيّر سياسة استقبال الملفات", false);
        cyclePolicy.setOnClickListener(v -> cycleAcceptPolicy());
        policyCard.addView(cyclePolicy);
        policyCard.addView(Ui.caption(this,
                "حد حجم الملف الواحد: " + Protocol.humanBytes(store.maxFileBytes())
                        + " — اللي أكبر من كده بيترفض قبل ما يتحرك أي بايت. الملفات المستلمة بتروح التنزيلات/DjnLink، والجزء الناقص بيتحفظ عشان الاستكمال."));
        body.addView(policyCard);

        LinearLayout trustedCard = Ui.card(this, "أجهزة موثوقة");
        trustedSettingsBox = Ui.column(this);
        trustedCard.addView(trustedSettingsBox);
        identityText = Ui.faint(this, "");
        identityText.setPadding(0, Ui.dp(this, 10), 0, 0);
        trustedCard.addView(identityText);
        body.addView(trustedCard);

 // ---- notifications mirror -------------------------------------
        LinearLayout notifCard = Ui.card(this, "إشعارات الموبايل على الكمبيوتر");
        notifCard.addView(Ui.caption(this,
                "عشان إشعارات موبايلك تظهر على الكمبيوتر وتقدر ترد عليها من هناك، أندرويد بيطلب تفعيل «الوصول إلى الإشعارات» لدجن لينك من إعدادات النظام. الإشعارات بتروح للكمبيوتر المقترن بس، على شبكتك المحلية، ومفيش سيرفر في النص. ملحوظة بصراحة: أندرويد 15+ ممكن يخفي محتوى الإشعارات الحساسة (زي أكواد التحقق) عن التطبيقات، فممكن ما تظهرش كاملة على الكمبيوتر."));
        notifAccessText = Ui.body(this, "");
        notifAccessText.setPadding(0, Ui.dp(this, 8), 0, 0);
        notifCard.addView(notifAccessText);
        notifCard.addView(Ui.caption(this,
                "لو زرار «الوصول إلى الإشعارات» في إعدادات النظام رمادي أو ظهرت رسالة «Restricted setting»، فده قفل أندرويد للتطبيقات المثبتة من بره المتجر: افتح الإعدادات ← التطبيقات ← Djn Link ← ⋮ أعلى الشاشة ← «السماح بالإعدادات المقيدة» (Allow restricted settings)، وبعدين ارجع فعّل الوصول إلى الإشعارات."));
        Button notifAccessBtn = Ui.wideButton(this, "فعّل الوصول إلى الإشعارات (مع شرح القفل الرمادي)", true);
        notifAccessBtn.setOnClickListener(v ->
                showRestrictedSettingsGuide("مرآة الإشعارات"));
        notifCard.addView(notifAccessBtn);
        LinearLayout notifSwitchRow = switchRow("مرآة الإشعارات", store.notifMirrorEnabled(),
                (button, checked) -> {
                    if (syncingSwitches) return;
                    store.setNotifMirrorEnabled(checked);
                    toast(checked ? "مرآة الإشعارات اتفعّلت" : "مرآة الإشعارات اتقفلت");
                });
        notifMirrorSwitch = (Switch) notifSwitchRow.getChildAt(1);
        notifCard.addView(notifSwitchRow);
        notifCard.addView(Ui.caption(this,
                "تحكم لكل تطبيق لوحده (التطبيقات بتظهر هنا أول ما تبعت إشعار):"));
        notifAppsBox = Ui.column(this);
        notifAppsBox.setPadding(0, Ui.dp(this, 6), 0, 0);
        notifCard.addView(notifAppsBox);
        body.addView(notifCard);

 // ---- media sync --------------------------------------------------
        LinearLayout mediaCard = Ui.card(this, "مزامنة الميديا");
        mediaCard.addView(Ui.caption(this,
                "اللي شغال على الموبايل يظهر على الكمبيوتر وتتحكم فيه من هناك، والعكس من تبويب التحكم. قراءة جلسات الميديا مربوطة في أندرويد بنفس صلاحية الوصول إلى الإشعارات اللي فوق."));
        mediaPermText = Ui.body(this, "");
        mediaPermText.setPadding(0, Ui.dp(this, 8), 0, 0);
        mediaCard.addView(mediaPermText);
        Button mediaAccessBtn = Ui.wideButton(this,
                "فعّل الوصول إلى الإشعارات (مع شرح القفل الرمادي)", false);
        mediaAccessBtn.setOnClickListener(v ->
                showRestrictedSettingsGuide("مزامنة الميديا"));
        mediaCard.addView(mediaAccessBtn);
        LinearLayout mediaSwitchRow = switchRow("مزامنة الميديا", store.mediaSyncEnabled(),
                (button, checked) -> {
                    if (syncingSwitches) return;
                    store.setMediaSyncEnabled(checked);
                    if (svc() != null) {
                        svc().refreshV02();
                        if (checked && svc().mediaHub != null) svc().mediaHub.publishForce();
                    }
                    refresh();
                });
        mediaSwitch = (Switch) mediaSwitchRow.getChildAt(1);
        mediaCard.addView(mediaSwitchRow);
        body.addView(mediaCard);

 // ---- security center -------------------------------------------
        LinearLayout securityCard = Ui.card(this, "مركز الأمان");
        securityCard.addView(Ui.caption(this,
                "الأجهزة المقترنة وبصماتها فوق في «أجهزة موثوقة». كل ميزة ليها مفتاحها: الإشعارات والميديا في كروتهم، والحافظة وكاميرا الموبايل هنا. السجل في الذاكرة بس وبيتمسح مع إغلاق الخدمة."));
        LinearLayout clipSwitchRow = switchRow("مزامنة الحافظة",
                store.clipboardSyncEnabled(), (button, checked) -> {
                    if (syncingSwitches) return;
                    store.setClipboardSyncEnabled(checked);
                    toast(checked ? "مزامنة الحافظة اتفعّلت" : "مزامنة الحافظة اتقفلت");
                    refresh();
                });
        clipboardSwitch = (Switch) clipSwitchRow.getChildAt(1);
        securityCard.addView(clipSwitchRow);
        LinearLayout pcCamSwitchRow = switchRow(
                "السماح للكمبيوتر بتشغيل كاميرا الموبايل",
                store.pcStartPhoneCameraEnabled(), (button, checked) -> {
                    if (syncingSwitches) return;
                    store.setPcStartPhoneCameraEnabled(checked);
                    toast(checked
                            ? "الكمبيوتر يقدر يشغّل كاميرا الموبايل دلوقتي"
                            : "تشغيل كاميرا الموبايل من الكمبيوتر اتقفل");
                    refresh();
                });
        securityCard.addView(pcCamSwitchRow);
        LinearLayout linkOpenRow = switchRow(
                "فتح الروابط مباشرة من اللاب",
                store.linkOpenEnabled(), (button, checked) -> {
                    if (syncingSwitches) return;
                    store.setLinkOpenEnabled(checked);
                    toast(checked
                            ? "روابط اللاب هتفتح على الموبايل مباشرة"
                            : "روابط اللاب هتتحفظ في الحافظة بدل ما تفتح");
                    refresh();
                });
        linkOpenSwitch = (Switch) linkOpenRow.getChildAt(1);
        securityCard.addView(linkOpenRow);
        securityCard.addView(Ui.caption(this,
                "لما تدوس «افتح كرابط هناك» على اللاب، الرابط يفتح هنا على طول (أو يظهر إشعار «افتح الرابط» لو النظام منع الفتح من الخلفية). للجهاز المقترن الموثوق بس، وروابط http/https بس."));
        securitySummaryText = Ui.caption(this, "");
        securityCard.addView(securitySummaryText);
        securityCard.addView(Ui.spacer(this, 6));
        Button panic = Ui.wideButton(this, "قطع فوري وإلغاء إقران (زر الذعر)", true);
        panic.setOnClickListener(v -> new AlertDialog.Builder(this)
                .setTitle("قطع فوري؟")
                .setMessage("هنقطع الاتصال الحالي فوراً، نوقف الويب كام، ونلغي إقران الجهاز المتصل. الاتصال الجاي هيحتاج رمز تأكيد من الأول.")
                .setPositiveButton("اقطع فوراً", (d, w) -> {
                    if (svc() != null) svc().panicDisconnect();
                    sigTrusted = "";
                    sigDevices = "";
                    refresh();
                })
                .setNegativeButton("رجوع", null)
                .show());
        securityCard.addView(panic);
        body.addView(securityCard);

        LinearLayout helpCard = Ui.card(this, "عشان الاتصال ما يقطعش");
        helpCard.addView(Ui.caption(this, "مهم خصوصاً لشاومي وريدمي (MIUI/HyperOS)"));
        helpCard.addView(Ui.spacer(this, 6));
        String[] steps = {
                "الإعدادات ← التطبيقات ← دجن لينك ← البطارية ← اختار «بدون قيود».",
                "من شاشة التطبيقات الحديثة، اسحب دجن لينك لتحت وفعّل القفل عشان ما يتمسحش.",
                "فعّل «التشغيل التلقائي» لدجن لينك من إعدادات التطبيق.",
                "خلي الموبايل والكمبيوتر على نفس شبكة الواي فاي. لو الشبكة «ضيف» أو فيها عزل أجهزة، الاكتشاف مش هيشتغل — استخدم إدخال IP يدوياً أو هوت سبوت الموبايل.",
                "على شبكات عامة (كافيه مثلاً) اقبل الإقران والملفات بحذر؛ الاتصال نفسه مشفر دايماً."};
        for (int i = 0; i < steps.length; i++) {
            LinearLayout step = Ui.row(this);
            step.setGravity(Gravity.TOP);
            step.setPadding(0, Ui.dp(this, 4), 0, Ui.dp(this, 4));
            TextView num = Ui.bold(this, String.valueOf(i + 1), Ui.GOLD, 14);
            num.setBackground(Ui.rounded(Ui.GOLD_SOFT, Ui.BORDER, 999, this));
            num.setGravity(Gravity.CENTER);
            LinearLayout.LayoutParams nlp = new LinearLayout.LayoutParams(
                    Ui.dp(this, 26), Ui.dp(this, 26));
            nlp.setMarginEnd(Ui.dp(this, 10));
            num.setLayoutParams(nlp);
            step.addView(num);
            TextView text = Ui.text(this, steps[i], Ui.TEXT, 14);
            text.setLayoutParams(new LinearLayout.LayoutParams(
                    0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
            step.addView(text);
            helpCard.addView(step);
        }
        Button batteryBtn = Ui.wideButton(this, "افتح إعدادات توفير البطارية", false);
        batteryBtn.setOnClickListener(v -> openSettingsIntent(
                new Intent(Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS),
                "المسار اليدوي: الإعدادات ← البطارية ← توفير البطارية للتطبيقات "
                        + "← Djn Link ← بدون قيود. أو: الإعدادات ← التطبيقات ← "
                        + "Djn Link ← البطارية ← بدون قيود."));
        helpCard.addView(batteryBtn);
        Button appSettings = Ui.wideButton(this, "افتح إعدادات التطبيق", false);
        appSettings.setOnClickListener(v -> openAppInfoSettings());
        helpCard.addView(appSettings);
        if (!store.onboarded()) {
            Button understood = Ui.wideButton(this, "فهمت", true);
            understood.setOnClickListener(v -> {
                store.setOnboarded();
                toast("تمام — اقترن بكمبيوترك من تبويب الأجهزة");
                v.setVisibility(View.GONE);
                selectTab(TAB_DEVICES);
            });
            helpCard.addView(understood);
        }
        body.addView(helpCard);

        LinearLayout aboutCard = Ui.card(this, "عن دجن لينك");
        aboutCard.addView(Ui.body(this, "دجن لينك — اربط موبايلك بكمبيوترك على نفس الشبكة."));
        aboutCard.addView(Ui.caption(this,
                "من غير حساب، من غير سحابة، من غير كابل. الاتصال مشفر بين الجهازين ومفيش سيرفر في النص."));
        aboutCard.addView(Ui.spacer(this, 6));
        aboutCard.addView(Ui.faint(this, "الإصدار 1.0.4"));
        body.addView(aboutCard);

        LinearLayout logCard = Ui.card(this, "السجل");
        logText = Ui.caption(this, "");
        logCard.addView(logText);
        body.addView(logCard);

        return body;
    }

 // ---- refresh (all tabs, whichever is visible) --------------------------------
    private void refresh() {
        if (isFinishing() || isDestroyed() || store == null) return;
        LinkService s = svc();
        if (heroTitle == null) return;
        if (s == null) {
            setPill(headerPillBox, Ui.FAINT, "بيبدأ");
            setPill(heroPillBox, Ui.FAINT, "الخدمة بتبدأ");
            heroTitle.setText("لحظة واحدة…");
            heroSubtitle.setText("بنجهز الاتصال على شبكتك.");
            return;
        }
        LinkService.Session session = s.session;

 // Header + hero status
        if (s.ringing) {
            setPill(headerPillBox, Ui.GOLD, "بيرن دلوقتي");
            setPill(heroPillBox, Ui.GOLD, "بيرن بصوت المنبه");
        } else if (session != null && session.established) {
            setPill(headerPillBox, Ui.GREEN, "متصل");
            setPill(heroPillBox, Ui.GREEN,
                    session.trusted ? "متصل • موثوق" : "متصل");
        } else if (session != null) {
            setPill(headerPillBox, Ui.GOLD, "إقران");
            setPill(heroPillBox, Ui.GOLD, "مستني تأكيد الإقران");
        } else {
            setPill(headerPillBox, Ui.FAINT, "مش متصل");
            setPill(heroPillBox, Ui.FAINT, "مش متصل");
        }

        if (session == null) {
            heroTitle.setText("مش متصل بكمبيوتر");
            heroSubtitle.setText(s.reconnectStatus == null || s.reconnectStatus.isEmpty()
                    ? "افتح دجن لينك على الكمبيوتر واختاره من تبويب الأجهزة، أو اكتب الـ IP يدوياً."
                    : trunc(s.reconnectStatus, 300));
        } else if (session.established) {
            heroTitle.setText(trunc(session.peerName, 80));
            heroSubtitle.setText(trunc(session.peerIp, 64) + " • الاتصال مشفر AES-256-GCM");
        } else {
            heroTitle.setText("إقران مع " + trunc(session.peerName, 80));
            heroSubtitle.setText("أكد إن رمز التأكيد ده هو نفسه اللي ظاهر على الكمبيوتر:");
        }
        int battery = s.batteryLevel();
        heroMeta.setText(trunc(store.deviceName(), 64)
                + (battery >= 0 ? " • بطارية " + Math.min(100, battery) + "%" : "")
                + (s.isCharging() ? " • بيشحن" : "")
                + (s.ringing ? " • بيرن دلوقتي" : ""));

        refreshPairing(s, session);
        refreshHeroActions(s, session);

 // Pending file offers dialog (once each, one at a time) +
 // inline cards on transfer tab. Prune shown keys for offers
 // that are gone instead of clear-all (which re-showed every
 // pending offer dialog at once past 200).
        shownDialogs.removeIf(k -> k.startsWith("offer:")
                && !s.pendingOffers.containsKey(k.substring(6)));
        for (LinkService.Offer o : s.pendingOffers.values()) {
            String key = "offer:" + o.transferId;
            if (canShowDialog() && !dialogBusy()
                    && !shownDialogs.contains(key)) {
                shownDialogs.add(key);
                peerDialogShowing = true;
                try {
                activePeerDialog = harden(new AlertDialog.Builder(this)
                        .setTitle(trunc(o.from, 80) + " عاوز يبعت ملف")
                        .setMessage(trunc(o.name, 300) + "\nالحجم: " + Protocol.humanBytes(o.size)
                                + "\nهيروح التنزيلات/DjnLink بعد التحقق من بصمته.")
                        .setPositiveButton("قبول", (d, w) -> {
                            if (s.pendingOffers.get(o.transferId) == o) {
                                s.respondOffer(o.transferId, true);
                            } else toast("العرض اتغير — راجعه من تبويب النقل");
                        })
                        .setNegativeButton("رفض", (d, w) -> {
                            if (s.pendingOffers.get(o.transferId) == o) {
                                s.respondOffer(o.transferId, false);
                            }
                        })
                        .setOnDismissListener(d -> {
                            peerDialogShowing = false;
                            activePeerDialog = null;
                            // Dismissed without a choice: allow the
                            // dialog to surface again on a later
                            // refresh instead of the offer silently
                            // expiring into an auto-reject.
                            if (s.pendingOffers.containsKey(o.transferId)) {
                                handler.postDelayed(() -> {
                                    shownDialogs.remove(key);
                                    refresh();
                                }, 10_000);
                            }
                        })
                        .show());
                } catch (Exception e) {
                    // A failed show must not wedge peerDialogShowing
                    // forever and block every future offer dialog.
                    peerDialogShowing = false;
                    activePeerDialog = null;
                    shownDialogs.remove(key);
                }
                break; // next offer on a later refresh
            }
        }
        refreshOffers(s);

        String transfer = s.transferStatus == null || s.transferStatus.isEmpty()
                ? "مفيش نقل شغال دلوقتي." : trunc(s.transferStatus, 500);
        homeTransferText.setText(transfer);
        transferText.setText(transfer);
        int progress = Math.min(100, s.transferProgress);
        homeTransferBar.setVisibility(progress >= 0 ? View.VISIBLE : View.GONE);
        transferBar.setVisibility(progress >= 0 ? View.VISIBLE : View.GONE);
        if (progress >= 0) {
            homeTransferBar.setProgress(progress);
            transferBar.setProgress(progress);
        }
        renderSends(s);

        policyText.setText(policyLabel());
        policyShortcutText.setText(policyLabel());
        if (s.identity != null && s.identity.fingerprint != null) {
            identityText.setText("بصمة هوية الموبايل: "
                    + s.identity.fingerprint.substring(0,
                            Math.min(16, s.identity.fingerprint.length()))
                    + "… • المفتاح الخاص "
                    + (s.identity.keystoreWrapped
                            ? "ملفوف بمفتاح داخل Android Keystore"
                            : "في تخزين التطبيق الخاص (Keystore غير متاح)")
                    + (s.identity.recovered
                            ? "\nالهوية القديمة كانت تالفة واتعملت هوية جديدة — اقترن من الأول"
                            : "")
                    + (store.commitFailed()
                            ? "\nتحذير: آخر حفظ للإعدادات/الثقة فشل (المساحة مليانة؟) — حرّر مساحة وجرّب تاني"
                            : ""));
        }

        synchronized (s.logLines) {
 // Join only what will be shown: joining an unbounded log
 // list every refresh is peer-amplifiable main-thread work.
            StringBuilder log = new StringBuilder();
            for (String line : s.logLines) {
                log.append(line).append("\n");
                if (log.length() > 8000) break;
            }
            logText.setText(trunc(log.toString().trim(), 8000));
            StringBuilder recent = new StringBuilder();
            int count = Math.min(6, s.logLines.size());
            for (int i = 0; i < count; i++) recent.append(s.logLines.get(i)).append("\n");
            activityText.setText(count == 0
                    ? "لسه مفيش نشاط — اقترن بكمبيوترك وابدأ."
                    : trunc(recent.toString().trim(), 2000));
        }

        refreshV02Ui(s);
        refreshV03Ui(s);
        syncSwitches();
        refreshWizard(s);
        refreshDevices(s);
        refreshLists();

 // Flush pending share once connected. A share left pending
 // for >10 minutes (e.g. pairing with a different PC later)
 // expires instead of surprising the user on that connection.
        if (pendingShareAt > 0
                && System.currentTimeMillis() - pendingShareAt > 10 * 60 * 1000) {
            pendingShareText = null;
            pendingShareUris.clear();
            pendingShareAt = 0;
        }
        if (s.isPairedSession() && !shareConfirmShown && !dialogBusy()
                && (pendingShareText != null || !pendingShareUris.isEmpty())
                && canShowDialog()) {
 // Any app can fire ACTION_SEND at us; never auto-send a
 // queued share without the user seeing WHAT and TO WHOM.
 // Snapshot + clear pending first: a second SEND arriving
 // while the dialog is up must not ride along unseen, and
 // cancel/back must not re-show this every refresh tick.
 // Paired only: a share must land on a trusted paired host.
            shareConfirmShown = true;
            peerDialogShowing = true;
            final String snapText = pendingShareText;
            final List<Uri> snapUris = new ArrayList<>(pendingShareUris);
            final long snapAt = pendingShareAt;
            pendingShareText = null;
            pendingShareUris.clear();
            pendingShareAt = 0;
            LinkService.Session sess = s.session;
            String peer = sess == null ? "الكمبيوتر المقترن"
                    : trunc(sess.peerName, 80);
            final long snapSessionSeq = sess == null ? -1 : sess.seq;
            final String snapBoundPeer = sess == null ? "" : sess.boundPeer();
            StringBuilder what = new StringBuilder();
            if (snapText != null) {
                what.append("النص:\n").append(trunc(snapText, 300));
                if (snapText.length() > 300) {
                    what.append("\n… (+").append(snapText.length() - 300)
                            .append(" حرف إضافي هيتبعت كمان)");
                }
            }
            if (!snapUris.isEmpty()) {
                if (what.length() > 0) what.append("\n\n");
                what.append(snapUris.size()).append(" ملف");
                for (Uri u : snapUris) {
                    what.append("\n• ").append(trunc(sharePreview(u), 160));
                }
            }
            activePeerDialog = harden(new android.app.AlertDialog.Builder(this)
                    .setTitle("إرسال لـ " + peer + "؟")
                    .setMessage(what.toString())
                    .setPositiveButton("ابعت", (d, w) -> {
                        LinkService svc = LinkService.instance;
                        if (svc == null || !svc.isPairedSession()
                                || svc.session == null
                                || svc.session.seq != snapSessionSeq
                                || !snapBoundPeer.equals(svc.session.boundPeer())) {
                            toast("الاتصال اتغير — ما اتبعتش حاجة، شارك تاني");
                            return;
                        }
                        if (System.currentTimeMillis() - snapAt > 10 * 60 * 1000) {
                            toast("المشاركة دي قديمة — شاركها تاني لو لسه عاوز تبعتها");
                            return;
                        }
                        if (snapText != null) {
                            if (snapText.startsWith("http://")
                                    || snapText.startsWith("https://")) {
                                svc.sendLink(snapText);
                            } else svc.sendText(snapText);
                        }
                        for (Uri uri : snapUris) svc.sendFile(uri, "file");
                    })
                    .setNegativeButton("إلغاء", null)
                    .setOnDismissListener(d -> {
                        shareConfirmShown = false;
                        peerDialogShowing = false;
                        activePeerDialog = null;
                    })
                    .show());
        }
    }

 // ---- UI logic ----------------------------------------------------------
    private void cycleSyncSource() {
        String cur = store.syncSource();
        String next;
        switch (cur) {
            case "DCIM": next = "Pictures"; break;
            case "Pictures": next = "Download"; break;
            case "Download": next = "Documents"; break;
            case "Documents": next = store.syncSafUri().isEmpty() ? "DCIM" : "SAF"; break;
            default: next = "DCIM"; break;
        }
        store.setSyncSource(next);
        refresh();
    }

    /** Explain the camera permission before asking, then open the screen. */
    /** Save the latest laptop-camera frame to Pictures/DjnLink; optionally share. */
    private boolean snapshotSaving = false;

    private void savePcCamSnapshot(boolean share) {
        if (snapshotSaving) return;
        LinkService s = svc();
        byte[] jpeg = s == null ? null : s.pcCamJpeg;
        if (jpeg == null) {
            toast("مفيش لقطة لسه — شغّل كاميرا اللاب واستنى الصورة تظهر");
            return;
        }
        snapshotSaving = true;
        new Thread(() -> {
            try {
                String name = "laptop-cam-" + new java.text.SimpleDateFormat(
                        "yyyyMMdd-HHmmss", java.util.Locale.US)
                        .format(new java.util.Date()) + ".jpg";
                android.content.ContentValues cv = new android.content.ContentValues();
                cv.put(android.provider.MediaStore.Images.Media.DISPLAY_NAME, name);
                cv.put(android.provider.MediaStore.Images.Media.MIME_TYPE, "image/jpeg");
                if (Build.VERSION.SDK_INT >= 29) {
                    cv.put(android.provider.MediaStore.Images.Media.RELATIVE_PATH,
                            android.os.Environment.DIRECTORY_PICTURES + "/DjnLink");
                }
                Uri uri = getContentResolver().insert(
                        android.provider.MediaStore.Images.Media.EXTERNAL_CONTENT_URI, cv);
                if (uri == null) throw new IllegalStateException("المعرض رفض الحفظ");
                try (java.io.OutputStream os = getContentResolver().openOutputStream(uri)) {
                    if (os == null) throw new IllegalStateException("المعرض رفض الحفظ");
                    os.write(jpeg);
                } catch (Exception e) {
                    try { getContentResolver().delete(uri, null, null); }
                    catch (Exception ignored) {}
                    throw e;
                }
                runOnUiThread(() -> {
                    snapshotSaving = false;
                    if (!canShowDialog()) return;
                    toast("اتحفظت اللقطة في المعرض (Pictures/DjnLink)");
                    if (share) {
                        Intent send = new Intent(Intent.ACTION_SEND)
                                .setType("image/jpeg")
                                .putExtra(Intent.EXTRA_STREAM, uri)
                                .addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION);
                        startActivity(Intent.createChooser(send, "شارك لقطة كاميرا اللاب"));
                    }
                });
            } catch (Exception e) {
                runOnUiThread(() -> {
                    snapshotSaving = false;
                    if (canShowDialog()) {
                        toast("حفظ اللقطة فشل: " + e.getMessage());
                    }
                });
            }
        }).start();
    }

    private void ensureCameraPermission(String mode) {
        if (!canShowDialog()) return;
        if (checkSelfPermission(Manifest.permission.CAMERA)
                == PackageManager.PERMISSION_GRANTED) {
            launchCameraMode(mode);
            return;
        }
        pendingCameraMode = mode;
        String what = "webcam".equals(mode) ? "الويب كام"
                : CameraActivity.MODE_SCAN.equals(mode) ? "ماسح المستندات"
                : CameraActivity.MODE_PHOTO.equals(mode) ? "التصوير والإرسال للاب"
                : "قارئ الأكواد";
        new AlertDialog.Builder(this)
                .setTitle("إذن الكاميرا لـ" + what)
                .setMessage("دجن لينك محتاج الكاميرا عشان " + what
                        + ". الصورة بتروح للكمبيوتر المقترن بس على شبكتك المحلية ومشفرة، ومفيش سيرفر. الكاميرا مش بتشتغل لوحدها أبداً — بس لما تضغط تشغيل أو الكمبيوتر المقترن يطلب الويب كام وانت شايف مؤشر وإشعار إيقاف.")
                .setPositiveButton("تمام، اطلب الإذن", (d, w) ->
                        requestRuntimePerms(
                                new String[]{Manifest.permission.CAMERA}, REQ_CAMERA,
                                "الكاميرا"))
                .setNegativeButton("مش دلوقتي", (d, w) -> pendingCameraMode = null)
                .show();
    }

    private void launchCameraMode(String mode) {
        if ("webcam".equals(mode)) {
            if (svc() == null) {
                toast("الخدمة لسه بتبدأ — استنى لحظة وجرّب تاني");
                return;
            }
            if (!svc().isPairedSession()) {
                toast("الويب كام محتاج كمبيوتر مقترن ومتصل — شوف تبويب الأجهزة");
            }
            svc().startWebcamManual();
            refresh();
            return;
        }
        try {
            Intent i = new Intent(this, CameraActivity.class)
                    .putExtra(CameraActivity.EXTRA_MODE, mode);
            startActivity(i);
        } catch (Exception e) {
            toast("مش قادرين نفتح شاشة الكاميرا");
        }
    }

    private void refreshV03Ui(LinkService s) {
        if (syncStatusText == null) return;
 // Sync card
        String srcLabel = s.syncManager != null ? s.syncManager.sourceLabel()
                : store.syncSource();
        syncSourceText.setText("مجلد النسخ: " + srcLabel);
        String last = store.lastBackupAt() > 0
                ? "\nآخر نسخ: " + new java.text.SimpleDateFormat("dd/MM HH:mm",
                        java.util.Locale.US).format(new java.util.Date(store.lastBackupAt()))
                        + " — " + store.lastBackupStatus()
                : "\nلسه ما عملناش نسخ احتياطي.";
        syncStatusText.setText(trunc((s.syncStatus == null || s.syncStatus.isEmpty()
                ? "جاهز للنسخ لما تتصل بالكمبيوتر المقترن." : s.syncStatus) + last, 800));
 // laptop-camera preview
        if (pcCamStatusText != null) {
            pcCamStatusText.setText(trunc(s.pcCamStatus, 600));
            pcCamDiagText.setText(trunc(s.pcCamDiagnostics(), 600));
            if (s.pcCamBitmap != null && s.pcCamBitmap != pcCamShownBitmap) {
                pcCamShownBitmap = s.pcCamBitmap;
                pcCamPreview.setImageBitmap(pcCamShownBitmap);
            } else if (s.pcCamBitmap == null && pcCamShownBitmap != null
                    && !s.pcCamActive) {
                pcCamShownBitmap = null;
                pcCamPreview.setImageBitmap(null);
            }
            boolean streaming = s.pcCamRequested || s.pcCamActive;
            pcCamStartBtn.setEnabled(!streaming);
            pcCamStopBtn.setEnabled(streaming);
            boolean hasFrame = s.pcCamJpeg != null;
            pcCamSnapBtn.setEnabled(hasFrame);
            pcCamShareBtn.setEnabled(hasFrame);
        }
 // Webcam (phone -> PC, secondary)
        webcamStatusText.setText(trunc(s.webcamStatus, 800)
                + (checkSelfPermission(Manifest.permission.CAMERA)
                        == PackageManager.PERMISSION_GRANTED
                        ? "" : "\nإذن الكاميرا مش ممنوح لسه."));
        securitySummaryText.setText("حالة الميزات: الإشعارات "
                + onOff(store.notifMirrorEnabled()) + " • الميديا "
                + onOff(store.mediaSyncEnabled()) + " • الحافظة "
                + onOff(store.clipboardSyncEnabled())
                + " • كاميرا الموبايل من الكمبيوتر "
                + onOff(store.pcStartPhoneCameraEnabled())
                + " • فتح الروابط مباشرة "
                + onOff(store.linkOpenEnabled()));
    }

    private String onOff(boolean v) { return v ? "مفعّلة" : "مقفولة"; }

 // ---- «تفعيل كل المميزات» activation wizard -------------------------
 // One guided place where every feature can be turned on: each row shows
 // live status and a one-tap action (internal toggle, runtime permission
 // after an Arabic explanation, or a deep link to the exact system page).
 // Statuses are recomputed on every refresh/resume, so rows flip to ✓
 // as soon as the user grants something in system settings.
    private static final class WizardRow {
        final String id, title, desc, status, actionLabel;
        final boolean done;
        final Runnable action;
        WizardRow(String id, String title, String desc, boolean done,
                  String status, String actionLabel, Runnable action) {
            this.id = id; this.title = title; this.desc = desc;
            this.done = done; this.status = status;
            this.actionLabel = actionLabel; this.action = action;
        }
    }

    private boolean permGranted(String perm) {
        return checkSelfPermission(perm) == PackageManager.PERMISSION_GRANTED;
    }

    private boolean batteryExempt() {
        PowerManager pm = (PowerManager) getSystemService(Context.POWER_SERVICE);
        return pm != null && pm.isIgnoringBatteryOptimizations(getPackageName());
    }

    private void explainThen(String title, String message, String positive,
                             Runnable action) {
        if (!canShowDialog()) return;
        if (dialogBusy()) { toast("فيه نافذة مفتوحة — خلّصها الأول"); return; }
 // Double-taps stacked identical dialogs (and double permission
 // requests behind them).
        long now = System.currentTimeMillis();
        if (now - lastExplainAt < 700) return;
        lastExplainAt = now;
        localDialogShowing = true;
        harden(new AlertDialog.Builder(this)
                .setTitle(title)
                .setMessage(message)
                .setPositiveButton(positive, (d, w) -> action.run())
                .setNegativeButton("مش دلوقتي", null)
                .setOnDismissListener(d -> localDialogShowing = false)
                .show());
    }

    /** Feature used while off: explain + jump to the wizard, never silent. */
    private void showFeatureOffDialog(String feature, String why) {
        if (!canShowDialog() || dialogBusy()) return;
        localDialogShowing = true;
        harden(new AlertDialog.Builder(this)
                .setTitle(feature + " مش مفعّلة")
                .setMessage(why + "\n\nتقدر تفعّلها من «تفعيل كل المميزات» في الإعدادات، وكل خطوة مشروحة قبل ما تتنفذ.")
                .setPositiveButton("افتح تفعيل كل المميزات", (d, w) -> {
                    selectTab(TAB_SETTINGS);
                    tabScreens[TAB_SETTINGS].post(() ->
                            tabScreens[TAB_SETTINGS].smoothScrollTo(0, 0));
                })
                .setNegativeButton("رجوع", null)
                .setOnDismissListener(d -> localDialogShowing = false)
                .show());
    }

    /**
     * Open a system settings page; if MIUI/Android refuses, NEVER dead-end
     * with a toast — show the exact manual path in a dialog that stays.
     */
    private boolean isSystemPackage(String pkg) {
        try {
            android.content.pm.ApplicationInfo ai =
                    getPackageManager().getApplicationInfo(pkg, 0);
            return (ai.flags & android.content.pm.ApplicationInfo.FLAG_SYSTEM) != 0
                    || (ai.flags & android.content.pm.ApplicationInfo.FLAG_UPDATED_SYSTEM_APP) != 0;
        } catch (Exception e) {
            return false;
        }
    }

    private void openSettingsIntent(Intent intent, String manualPath) {
        try {
            startActivity(intent);
        } catch (Exception e) {
            showManualPathDialog("الصفحة ما فتحتش — امشِ يدوياً", manualPath);
        }
    }

    private void showManualPathDialog(String title, String manualPath) {
        if (!canShowDialog() || peerDialogShowing || localDialogShowing) return;
 // Never strand the guided flow behind this dialog: closing it
 // by button OR back/cancel returns to the current step (the
 // permanent-denial path reaches here without leaving the app,
 // so no onResume would ever rescue a stranded flow, and the
 // «فعّل الكل» button stayed dead because guidedActive was true).
        Runnable resumeGuided = () -> {
            guidedDialog = null;
            if (guidedActive) {
                guidedAwaitingReturn = false;
                showGuidedStep("لسه الخطوة دي محتاجة تفعيل — جرّب تاني أو تخطاها.");
            }
        };
        localDialogShowing = true;
        harden(new AlertDialog.Builder(this)
                .setTitle(title)
                .setMessage(manualPath
                        + "\n\nبعد ما تخلص ارجع لدجن لينك — الحالة هتتحدث لوحدها.")
                .setPositiveButton("افتح معلومات التطبيق", (d, w) -> openAppInfoSettings())
                .setNegativeButton("إغلاق", (d, w) -> resumeGuided.run())
                .setOnCancelListener(d -> resumeGuided.run())
                .setOnDismissListener(d -> localDialogShowing = false)
                .show());
    }

    /**
     * Runtime permission request with a permanent-denial escape: if the
     * user already denied with "don't ask again", Android silently refuses
     * to show the dialog — detect that and show the manual app-info path
     * instead of a button that appears to do nothing.
     */
    private void requestRuntimePerms(String[] perms, int reqCode, String feature) {
        android.content.SharedPreferences prefs =
                getSharedPreferences("perm_asked", MODE_PRIVATE);
        boolean allAskedBefore = true;
        for (String perm : perms) {
            if (!prefs.getBoolean(perm, false)) allAskedBefore = false;
        }
        boolean anyPermanentlyDenied = false;
        if (allAskedBefore) {
            for (String perm : perms) {
                if (!permGranted(perm)
                        && !shouldShowRequestPermissionRationale(perm)) {
                    anyPermanentlyDenied = true;
                }
            }
        }
        if (anyPermanentlyDenied) {
            showManualPathDialog(feature + " — الإذن مرفوض نهائياً",
                    "أندرويد مش هيعرض طلب الإذن تاني لأنك رفضته قبل كده "
                            + "باختيار عدم السؤال. فعّله يدوياً:\n\n"
                            + "1) الإعدادات ← التطبيقات ← Djn Link ← الأذونات\n"
                            + "2) فعّل إذن " + feature + " من القائمة\n"
                            + "3) لو لقيت خيار رمادي: ⋮ أعلى الشاشة ← "
                            + "«السماح بالإعدادات المقيدة» الأول، وبعدين فعّل الإذن");
            return;
        }
        android.content.SharedPreferences.Editor ed = prefs.edit();
        for (String perm : perms) ed.putBoolean(perm, true);
        ed.apply();
        requestPermissions(perms, reqCode);
    }

    private void openAppInfoSettings() {
        openSettingsIntent(
                new Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS,
                        Uri.parse("package:" + getPackageName())),
                "افتح الإعدادات ← التطبيقات ← Djn Link");
    }

    private void openNotificationAccessSettings() {
        openSettingsIntent(
                new Intent(Settings.ACTION_NOTIFICATION_LISTENER_SETTINGS),
                "افتح الإعدادات ← التطبيقات ← وصول خاص ← الوصول إلى الإشعارات");
    }

    /**
     * Android 13+ blocks notification-listener access for sideloaded apps:
     * the system toggle is greyed out and tapping it only shows
     * "Restricted setting". Never send the user into that dead end without
     * the unlock steps first. The row stays not-done (with this guidance in
     * its description) until access is actually granted, so returning from
     * settings without granting it lands back on the same explanation.
     */
    private void showRestrictedSettingsGuide(String feature) {
        if (!canShowDialog()) return;
        new AlertDialog.Builder(this)
                .setTitle(feature + " — لو زرار النظام رمادي")
                .setMessage("أندرويد بيقفل صلاحية «الوصول إلى الإشعارات» للتطبيقات"
                        + " المثبتة من بره المتجر، فممكن تلاقي الزرار رمادي وتظهر"
                        + " رسالة «Restricted setting». ده مش عطل في التطبيق،"
                        + " ودي طريقة فتحه:\n\n"
                        + "1) الإعدادات ← التطبيقات ← Djn Link\n"
                        + "2) دوس ⋮ أعلى الشاشة\n"
                        + "3) اختار «السماح بالإعدادات المقيدة»"
                        + " (Allow restricted settings) وأكّد\n"
                        + "4) ارجع هنا ودوس «فعّلها» تاني، وبعدين فعّل"
                        + " «الوصول إلى الإشعارات» لدجن لينك\n\n"
                        + "الإشعارات بتروح للكمبيوتر المقترن بس على شبكتك"
                        + " المحلية، ومفيش سيرفر في النص. أندرويد 15+ ممكن"
                        + " يخفي محتوى الإشعارات الحساسة زي أكواد التحقق.")
                .setPositiveButton("افتح معلومات التطبيق", (d, w) -> openAppInfoSettings())
                .setNeutralButton("افتح الوصول إلى الإشعارات",
                        (d, w) -> openNotificationAccessSettings())
                .setNegativeButton("إغلاق", null)
                .show();
    }

    private List<WizardRow> wizardRows(LinkService s) {
        List<WizardRow> rows = new ArrayList<>();
        boolean paired = s != null && s.isPairedSession();
        boolean hasTrusted = store.hasTrustedDevices();

        rows.add(new WizardRow("pairing", "الإقران بالكمبيوتر",
                "أساس كل حاجة: اقترن مرة واحدة برمز التأكيد، وبعدها الاتصال بيرجع لوحده حتى لو انقطع.",
                paired || hasTrusted,
                paired ? "مفعّلة ✓ — متصل دلوقتي"
                        : hasTrusted ? "مفعّلة ✓ — مقترن قبل كده، الاتصال بيرجع تلقائياً"
                        : "محتاجة إقران",
                "روح للأجهزة", () -> selectTab(TAB_DEVICES)));

        boolean notifPerm = Build.VERSION.SDK_INT < 33
                || permGranted(Manifest.permission.POST_NOTIFICATIONS);
        rows.add(new WizardRow("post_notif", "إشعارات التطبيق",
                "إشعار الاتصال الثابت وتنبيهات الرنين والملفات. من غيره الخدمة ممكن تتقتل في الخلفية.",
                notifPerm,
                notifPerm ? "مفعّلة ✓" : "محتاجة إذن",
                "فعّلها", () -> explainThen("إذن الإشعارات",
                        "دجن لينك بيستخدم الإشعارات لإشعار الاتصال الثابت وتنبيهات الرنين واستقبال الملفات. مفيش إعلانات ولا تتبع.",
                        "تمام، اطلب الإذن",
                        () -> requestRuntimePerms(
                                new String[]{Manifest.permission.POST_NOTIFICATIONS},
                                REQ_NOTIF, "الإشعارات"))));

        boolean listener = NotificationMirrorService.accessGranted(this);
        boolean mirrorOn = store.notifMirrorEnabled();
        rows.add(new WizardRow("notif_mirror", "مرآة الإشعارات والرد من الكمبيوتر",
                "إشعارات موبايلك تظهر على الكمبيوتر وترد عليها من هناك. محتاجة صلاحية «الوصول إلى الإشعارات» من النظام. لو الزرار هناك رمادي أو ظهرت «Restricted setting»: الإعدادات ← التطبيقات ← Djn Link ← ⋮ أعلى الشاشة ← «السماح بالإعدادات المقيدة»، وبعدين ارجع فعّل الوصول إلى الإشعارات.",
                listener && mirrorOn,
                listener && mirrorOn ? "مفعّلة ✓"
                        : !mirrorOn ? "مقفولة من المفتاح"
                        : "محتاجة صلاحية نظام — افتح الدليل لو الزرار رمادي",
                "فعّلها", () -> {
                    if (!store.notifMirrorEnabled()) {
                        store.setNotifMirrorEnabled(true);
                        toast("مرآة الإشعارات اتفعّلت من التطبيق");
                    }
                    if (!NotificationMirrorService.accessGranted(this)) {
                        showRestrictedSettingsGuide("مرآة الإشعارات");
                    }
                    refresh();
                }));

        boolean mediaOn = store.mediaSyncEnabled();
        rows.add(new WizardRow("media", "مزامنة الميديا والتحكم",
                "اللي شغال على الموبايل يظهر على الكمبيوتر وتتحكم فيه من هناك والعكس. قراءة الجلسات مربوطة بصلاحية «الوصول إلى الإشعارات». لو الزرار هناك رمادي أو ظهرت «Restricted setting»: الإعدادات ← التطبيقات ← Djn Link ← ⋮ أعلى الشاشة ← «السماح بالإعدادات المقيدة»، وبعدين ارجع فعّل الوصول إلى الإشعارات.",
                mediaOn && listener,
                mediaOn && listener ? "مفعّلة ✓"
                        : !mediaOn ? "مقفولة من المفتاح"
                        : "محتاجة صلاحية الإشعارات — افتح الدليل لو الزرار رمادي",
                "فعّلها", () -> {
                    store.setMediaSyncEnabled(true);
                    if (svc() != null) {
                        svc().refreshV02();
                        if (svc().mediaHub != null) svc().mediaHub.publishForce();
                    }
                    if (!NotificationMirrorService.accessGranted(this)) {
                        showRestrictedSettingsGuide("مزامنة الميديا");
                    }
                    refresh();
                }));

        boolean clipOn = store.clipboardSyncEnabled();
        rows.add(new WizardRow("clipboard", "مزامنة الحافظة",
                "انسخ على جهاز والصق على التاني. النصوص والروابط اللي بتيجي من الكمبيوتر بتظهر في سجل الحافظة ومش بتتفتح لوحدها. من الموبايل الإرسال بضغطة لأن أندرويد بيمنع قراءة الخلفية.",
                clipOn,
                clipOn ? "مفعّلة ✓" : "مقفولة من المفتاح",
                "فعّلها", () -> {
                    store.setClipboardSyncEnabled(true);
                    toast("مزامنة الحافظة اتفعّلت");
                    refresh();
                }));

        boolean photos = hasPhotoPermission();
        rows.add(new WizardRow("photos", "أحدث الصور والنسخ الاحتياطي",
                "عرض أحدث صورك وبعتها للكمبيوتر، والنسخ الاحتياطي اليدوي لمجلد الصور لما تدوس بنفسك.",
                photos,
                photos ? "مفعّلة ✓" : "محتاجة إذن الصور",
                "فعّلها", () -> explainThen("إذن الصور",
                        "بنقرأ أحدث الصور عشان نعرضها ونبعتها للكمبيوتر المقترن، ونعمل نسخ احتياطي يدوي لمجلد الصور لما تطلبه. الصور مش بتروح لأي سيرفر ومفيش نسخ تلقائي.",
                        "تمام، اطلب الإذن",
                        () -> requestRuntimePerms(new String[]{
                                Build.VERSION.SDK_INT >= 33
                                        ? Manifest.permission.READ_MEDIA_IMAGES
                                        : Manifest.permission.READ_EXTERNAL_STORAGE},
                                REQ_PHOTOS, "الصور"))));

        boolean camera = permGranted(Manifest.permission.CAMERA);
        rows.add(new WizardRow("camera", "الكاميرا: تصوير وماسح وقارئ أكواد وويب كام",
                "«صوّر وابعت للاب» وامسح مستند وقارئ QR من الرئيسية، وكاميرا الموبايل كويب كام اختيارياً. كاميرا اللاب (في التحكم) مش محتاجة إذن كاميرا الموبايل. الكاميرا مش بتشتغل لوحدها أبداً.",
                camera,
                camera ? "مفعّلة ✓" : "محتاجة إذن الكاميرا",
                "فعّلها", () -> explainThen("إذن الكاميرا",
                        "الكاميرا بتشتغل بس لما تضغط تشغيل الويب كام أو الماسح أو قارئ الأكواد، أو الكمبيوتر المقترن يطلب الويب كام وانت شايف مؤشر وإشعار إيقاف. الصورة بتروح للكمبيوتر المقترن مشفرة على شبكتك.",
                        "تمام، اطلب الإذن",
                        () -> requestRuntimePerms(
                                new String[]{Manifest.permission.CAMERA}, REQ_CAMERA,
                                "الكاميرا"))));

        boolean policyOk = !"never".equals(store.acceptPolicy());
        rows.add(new WizardRow("accept", "استقبال الملفات",
                "الملفات المستلمة بتروح التنزيلات/DjnLink بعد التحقق من بصمتها، والاستكمال شغال لو الاتصال قطع.",
                policyOk,
                policyOk ? "مفعّلة ✓ — " + policyLabel().replace("سياسة استقبال الملفات: ", "")
                        : "مقفولة — السياسة رفض الكل",
                "اسألني كل مرة", () -> explainThen(
                        "قبول تلقائي من الموثوقين؟",
                        "لو فعّلتها، أي ملف ييجي من كمبيوتر مقترن وموثوق هيتقبل ويتحفظ في التنزيلات/DjnLink من غير ما يسألك كل مرة (بعد التحقق من بصمته وحد الحجم). الضيوف والأجهزة غير الموثوقة مش هيتقبل منهم حاجة تلقائياً. تقدر ترجع لـ«اسألني كل مرة» من «استقبال الملفات».",
                        "فعّل القبول التلقائي",
                        () -> {
                            store.setAcceptPolicy("ask");
                            toast("الملفات من الأجهزة الموثوقة هتتقبل تلقائياً");
                            refresh();
                        })));

        boolean battery = batteryExempt();
        rows.add(new WizardRow("battery", "البقاء شغال في الخلفية (البطارية)",
                "استثناء دجن لينك من توفير البطارية عشان الاتصال والاكتشاف ما يموتوش وانت قافل الشاشة. يدوياً على شاومي/ريدمي: الإعدادات ← البطارية ← توفير البطارية للتطبيقات ← Djn Link ← بدون قيود.",
                battery,
                battery ? "مفعّلة ✓" : "محتاجة استثناء بطارية",
                "فعّلها", () -> explainThen("استثناء توفير البطارية",
                        "هنطلب من النظام يستثني دجن لينك من توفير البطارية. ده بيخلي الاتصال بالكمبيوتر ثابت، واستهلاكه في الخلفية قليل لأنه بيشتغل على الشبكة المحلية بس.",
                        "اطلب الاستثناء",
                        () -> {
                            try {
                                startActivity(new Intent(
                                        Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS,
                                        Uri.parse("package:" + getPackageName())));
                            } catch (Exception e) {
                                openSettingsIntent(
                                        new Intent(Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS),
                                        "المسار اليدوي: الإعدادات ← البطارية ← "
                                                + "توفير البطارية للتطبيقات ← Djn Link "
                                                + "← بدون قيود. أو: الإعدادات ← التطبيقات "
                                                + "← Djn Link ← البطارية ← بدون قيود.");
                            }
                        })));

        boolean autostart = store.autostartReviewed();
        rows.add(new WizardRow("autostart", "التشغيل التلقائي (شاومي وريدمي)",
                "أندرويد مش بيقدر يقرأ حالة التشغيل التلقائي في MIUI، فدي مراجعة يدوية: فعّل «التشغيل التلقائي» واقفل التطبيق في التطبيقات الحديثة. هنعلّمها «اتراجعت» مش «مفعّلة» بصراحة.",
                autostart,
                autostart ? "اتراجعت ✓" : "محتاجة مراجعة يدوية",
                "افتح إعدادات التشغيل التلقائي", () -> {
 // Honest manual review: we cannot read MIUI autostart
 // state, so never mark it done just for tapping. The
 // user confirms after actually flipping the toggle.
                    new AlertDialog.Builder(this)
                            .setTitle("التشغيل التلقائي (MIUI)")
                            .setMessage("شاومي/ريدمي بيقتل التطبيقات في الخلفية "
                                    + "لو «التشغيل التلقائي» مقفول. اعمل الآتي:\n\n"
                                    + "1) دوس «افتح الإعدادات» تحت وفعّل "
                                    + "«التشغيل التلقائي» لـ Djn Link\n"
                                    + "2) لو الصفحة ما فتحتش: الإعدادات ← التطبيقات "
                                    + "← Djn Link ← التشغيل التلقائي ← فعّله. "
                                    + "أو تطبيق «الأمان» ← الأذونات ← التشغيل التلقائي\n"
                                    + "3) افتح التطبيقات الحديثة واقفل دجن لينك "
                                    + "بالقفل عشان ما يتمسحش من الذاكرة\n\n"
                                    + "بعد ما تفعّله فعلاً، ارجع هنا ودوس "
                                    + "«أنا فعّلته خلاص» — مش هنعلّمها من نفسنا.")
                            .setPositiveButton("افتح الإعدادات", (d, w) -> {
                                try {
                                    if (!isSystemPackage("com.miui.securitycenter")) {
                                        throw new Exception("not system");
                                    }
                                    Intent i = new Intent();
                                    i.setComponent(new android.content.ComponentName(
                                            "com.miui.securitycenter",
                                            "com.miui.permcenter.autostart.AutoStartManagementActivity"));
                                    startActivity(i);
                                } catch (Exception e) {
                                    openSettingsIntent(
                                            new Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS,
                                                    Uri.parse("package:" + getPackageName())),
                                            "المسار اليدوي: الإعدادات ← التطبيقات ← "
                                                    + "Djn Link ← التشغيل التلقائي ← فعّله. "
                                                    + "أو تطبيق «الأمان» ← الأذونات ← "
                                                    + "التشغيل التلقائي ← Djn Link.");
                                }
                            })
                            .setNeutralButton("أنا فعّلته خلاص", (d, w) -> {
                                store.setAutostartReviewed();
                                toast("اتعلّمت «اتراجعت» بناءً على تأكيدك");
                                refresh();
                            })
                            .setNegativeButton("إغلاق", null)
                            .show();
                }));

        return rows;
    }

    private void refreshWizard(LinkService s) {
        if (wizardHomeBox == null || wizardSettingsBox == null) return;
        List<WizardRow> rows = wizardRows(s);
        int done = 0;
        StringBuilder sig = new StringBuilder();
        for (WizardRow r : rows) {
            if (r.done) done++;
            sig.append(r.id).append(r.done ? 1 : 0).append(r.status).append(';');
        }
        if (sig.toString().equals(sigWizard)) return;
        sigWizard = sig.toString();
        renderWizard(wizardHomeBox, rows, done, true);
        renderWizard(wizardSettingsBox, rows, done, false);
    }

 // ---- «فعّل الكل» guided sequential flow ------------------------------
    /**
     * One button queues everything: internal toggles flip silently, then
     * runtime permissions and system-settings pages open ONE at a time.
     * Returning to the app auto-advances; every step can be skipped;
     * already-enabled items never enter the queue.
     */
    private void startGuidedActivation() {
        if (guidedActive || !canShowDialog()) return;
 // Bulk activation flips internal toggles the user may have
 // deliberately turned off. Name exactly what will flip first.
 // It never enables auto-backup, automation, storage browsing,
 // or file auto-accept: those features are removed / ask-only.
        StringBuilder flips = new StringBuilder();
        if (!store.notifMirrorEnabled()) flips.append("\n• مرآة الإشعارات");
        if (!store.mediaSyncEnabled()) flips.append("\n• مزامنة الميديا");
        if (!store.clipboardSyncEnabled()) flips.append("\n• مزامنة الحافظة");
        if ("never".equals(store.acceptPolicy())) {
            flips.append("\n• استقبال الملفات بسؤالك كل مرة (بدل رفض الكل)");
        }
        if (flips.length() == 0) { doStartGuidedActivation(); return; }
        new AlertDialog.Builder(this)
                .setTitle("تفعيل كل المميزات؟")
                .setMessage("المفاتيح الداخلية دي هتتفعّل دلوقتي:" + flips
                        + "\n\nمفيش نسخ تلقائي ولا أتمتة ولا قبول ملفات من غير سؤالك. "
                        + "بعدها هنمشي على أذونات النظام خطوة خطوة، "
                        + "وتقدر تتخطى أي خطوة أو تقفل أي مفتاح بعدين.")
                .setPositiveButton("فعّل الكل", (d, w) -> doStartGuidedActivation())
                .setNegativeButton("إلغاء", null)
                .show();
    }

    private void doStartGuidedActivation() {
        if (guidedActive) return;
 // 1) Internal toggles (confirmed above), count what was off.
        int internal = 0;
        if (!store.notifMirrorEnabled()) { store.setNotifMirrorEnabled(true); internal++; }
        if (!store.mediaSyncEnabled()) { store.setMediaSyncEnabled(true); internal++; }
        if (!store.clipboardSyncEnabled()) { store.setClipboardSyncEnabled(true); internal++; }
        if ("never".equals(store.acceptPolicy())) { store.setAcceptPolicy("ask"); internal++; }
        if (svc() != null) svc().refreshV02();
 // 2) External steps still pending, in a fixed sensible order.
        guidedQueue.clear();
        LinkService s = svc();
        if (!(s != null && s.isPairedSession()) && !store.hasTrustedDevices()) {
            guidedQueue.add("pairing");
        }
        if (Build.VERSION.SDK_INT >= 33
                && !permGranted(Manifest.permission.POST_NOTIFICATIONS)) {
            guidedQueue.add("post_notif");
        }
        if (!NotificationMirrorService.accessGranted(this)) {
            guidedQueue.add("restricted");
            guidedQueue.add("notif_access");
        }
        if (!hasPhotoPermission()) guidedQueue.add("photos");
        if (!permGranted(Manifest.permission.CAMERA)) guidedQueue.add("camera");
        if (!batteryExempt()) guidedQueue.add("battery");
        if (!store.autostartReviewed()) guidedQueue.add("autostart");

        guidedRestrictedVisited = false;
        guidedTotal = internal + guidedQueue.size();
        guidedProcessed = internal;
        guidedSucceeded = internal;
        guidedSkipped.clear();
        sigWizard = "";
        refresh();
        if (guidedQueue.isEmpty()) {
            toast(internal > 0
                    ? "فعّلنا " + internal + " مفاتيح داخلية — كل حاجة جاهزة ✓"
                    : "كل المميزات مفعّلة أصلاً ✓");
            return;
        }
        guidedActive = true;
        guidedAwaitingReturn = false;
        if (internal > 0) {
            toast("فعّلنا " + internal + " مفاتيح داخلية لوحدها — "
                    + "باقي " + guidedQueue.size() + " خطوات نظام");
        }
        showGuidedStep(null);
    }

    private String guidedStepTitle(String step) {
        switch (step) {
            case "pairing": return "الإقران بالكمبيوتر";
            case "post_notif": return "إذن إشعارات التطبيق";
            case "restricted": return "فك قفل «الإعدادات المقيدة»";
            case "notif_access": return "الوصول إلى الإشعارات";
            case "photos": return "إذن الصور";
            case "camera": return "إذن الكاميرا";
            case "battery": return "استثناء توفير البطارية";
            case "autostart": return "التشغيل التلقائي (شاومي/ريدمي)";
            default: return step;
        }
    }

    private String guidedStepDesc(String step) {
        switch (step) {
            case "pairing":
                return "لسه مفيش كمبيوتر مقترن. الإقران بيتم من تبويب الأجهزة "
                        + "برمز تأكيد. روح اقترن وبعدين ارجع اضغط «فعّل الكل» "
                        + "تاني، أو تخطى وكمل باقي التفعيل دلوقتي.";
            case "post_notif":
                return "هنطلب إذن الإشعارات: إشعار الاتصال الثابت وتنبيهات "
                        + "الرنين والملفات. دوس «سماح» في رسالة النظام.";
            case "restricted":
                return "أندرويد بيقفل «الوصول إلى الإشعارات» للتطبيقات المثبتة "
                        + "من بره المتجر، فالزرار بيبقى رمادي. هنفتح «معلومات "
                        + "التطبيق»: دوس ⋮ أعلى الشاشة ← «السماح بالإعدادات "
                        + "المقيدة» (Allow restricted settings) وأكّد، وبعدين "
                        + "ارجع هنا والخطوة اللي بعدها هتظهر لوحدها.";
            case "notif_access":
                return "هنفتح صفحة «الوصول إلى الإشعارات»: فعّل الزرار جنب "
                        + "Djn Link وأكّد رسالة التحذير. دي اللي بتخلي إشعاراتك "
                        + "والميديا يظهروا على الكمبيوتر. لو الزرار لسه رمادي، "
                        + "ارجع وكرر خطوة فك القفل اللي فاتت.";
            case "photos":
                return "هنطلب إذن الصور عشان أحدث الصور والنسخ الاحتياطي. "
                        + "دوس «سماح».";
            case "camera":
                return "هنطلب إذن الكاميرا عشان «صوّر وابعت للاب» والماسح "
                        + "وقارئ QR. دوس «سماح».";
            case "battery":
                return "هنطلب استثناء دجن لينك من توفير البطارية عشان "
                        + "الاتصال ما يموتش والشاشة مقفولة. أكّد الطلب. "
                        + "يدوياً: الإعدادات ← البطارية ← توفير البطارية "
                        + "للتطبيقات ← Djn Link ← بدون قيود.";
            case "autostart":
                return "هنفتح إعدادات التشغيل التلقائي في MIUI: فعّله لـ "
                        + "Djn Link، واقفل التطبيق بالقفل في التطبيقات "
                        + "الحديثة. يدوياً: الإعدادات ← التطبيقات ← Djn Link "
                        + "← التشغيل التلقائي.";
            default: return "";
        }
    }

    private boolean guidedStepSatisfied(String step) {
        switch (step) {
            case "pairing": {
                LinkService s = svc();
                return (s != null && s.isPairedSession()) || store.hasTrustedDevices();
            }
            case "post_notif":
                return Build.VERSION.SDK_INT < 33
                        || permGranted(Manifest.permission.POST_NOTIFICATIONS);
            case "restricted":
                return NotificationMirrorService.accessGranted(this);
            case "notif_access":
                return NotificationMirrorService.accessGranted(this);
            case "photos": return hasPhotoPermission();
            case "camera": return permGranted(Manifest.permission.CAMERA);
            case "battery": return batteryExempt();
            case "autostart": return store.autostartReviewed();
            default: return true;
        }
    }

    private void showGuidedStep(String note) {
        if (!guidedActive || !canShowDialog()) return;
        if (guidedDialog != null && guidedDialog.isShowing()) return;
        if (peerDialogShowing || localDialogShowing) {
            handler.postDelayed(() -> showGuidedStep(note), 1000);
            return;
        }
 // Auto-skip anything that became enabled meanwhile.
        while (!guidedQueue.isEmpty()
                && !"restricted".equals(guidedQueue.get(0))
                && guidedStepSatisfied(guidedQueue.get(0))) {
            String doneStep = guidedQueue.remove(0);
            guidedProcessed++;
            guidedSucceeded++;
            if ("notif_access".equals(doneStep) && guidedRestrictedVisited) {
                guidedSucceeded++; // unlock verified by the real grant
                guidedRestrictedVisited = false;
            }
        }
        if (guidedQueue.isEmpty()) { finishGuidedActivation(); return; }
        String step = guidedQueue.get(0);
        int current = Math.min(guidedProcessed + 1, guidedTotal);
        String actionLabel = "pairing".equals(step) ? "روح للأجهزة"
                : "restricted".equals(step) ? "افتح معلومات التطبيق"
                : "notif_access".equals(step) ? "افتح الوصول إلى الإشعارات"
                : "battery".equals(step) ? "اطلب الاستثناء"
                : "autostart".equals(step) ? "افتح إعدادات التشغيل التلقائي"
                : "اطلب الإذن";
        guidedDialog = harden(new AlertDialog.Builder(this)
                .setTitle("فعّل الكل — خطوة " + current + " من " + guidedTotal)
                .setMessage((note != null ? note + "\n\n" : "")
                        + guidedStepTitle(step) + "\n" + guidedStepDesc(step))
                .setPositiveButton(actionLabel, (d, w) -> launchGuidedStep(step))
                .setNeutralButton("تخطي الخطوة دي", (d, w) -> {
                    guidedDialog = null;
                    guidedQueue.remove(0);
                    guidedProcessed++;
                    if ("notif_access".equals(step)) guidedRestrictedVisited = false;
                    guidedSkipped.add(guidedStepTitle(step));
                    showGuidedStep(null);
                })
                .setNegativeButton("وقف التدفق", (d, w) -> {
                    guidedActive = false;
                    guidedAwaitingReturn = false;
                    toast("وقفنا تدفق التفعيل — تقدر تكمل أي وقت من «فعّل الكل»");
                    sigWizard = "";
                    refresh();
                })
                .setCancelable(false)
                .show());
        guidedDialog.setOnDismissListener(d -> {
            if (guidedDialog == d) guidedDialog = null;
        });
    }

    private void launchGuidedStep(String step) {
        if ("pairing".equals(step)) {
            guidedActive = false;
            guidedAwaitingReturn = false;
            selectTab(TAB_DEVICES);
            toast("اقترن بالكمبيوتر وبعدين ارجع اضغط «فعّل الكل» عشان نكمل");
            return;
        }
        guidedAwaitingReturn = true;
        switch (step) {
            case "post_notif":
                requestRuntimePerms(
                        new String[]{Manifest.permission.POST_NOTIFICATIONS},
                        REQ_NOTIF, "الإشعارات");
                break;
            case "restricted":
                openAppInfoSettings();
                break;
            case "notif_access":
                openNotificationAccessSettings();
                break;
            case "photos":
                requestRuntimePerms(new String[]{
                        Build.VERSION.SDK_INT >= 33
                                ? Manifest.permission.READ_MEDIA_IMAGES
                                : Manifest.permission.READ_EXTERNAL_STORAGE},
                        REQ_PHOTOS, "الصور");
                break;
            case "camera":
                pendingCameraMode = null;
                requestRuntimePerms(
                        new String[]{Manifest.permission.CAMERA}, REQ_CAMERA,
                        "الكاميرا");
                break;
            case "battery":
                try {
                    startActivity(new Intent(
                            Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS,
                            Uri.parse("package:" + getPackageName())));
                } catch (Exception e) {
                    openSettingsIntent(
                            new Intent(Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS),
                            "المسار اليدوي: الإعدادات ← البطارية ← توفير "
                                    + "البطارية للتطبيقات ← Djn Link ← بدون قيود.");
                }
                break;
            case "autostart":
                try {
                    if (!isSystemPackage("com.miui.securitycenter")) {
                        throw new Exception("not system");
                    }
                    Intent i = new Intent();
                    i.setComponent(new android.content.ComponentName(
                            "com.miui.securitycenter",
                            "com.miui.permcenter.autostart.AutoStartManagementActivity"));
                    startActivity(i);
                } catch (Exception e) {
                    openAppInfoSettings();
                }
                break;
            default:
                guidedAwaitingReturn = false;
                break;
        }
    }

    /** Returning from a settings page / permission dialog auto-advances. */
    private void guidedOnReturn() {
        if (!guidedActive || !guidedAwaitingReturn || guidedQueue.isEmpty()) return;
        guidedAwaitingReturn = false;
        String step = guidedQueue.get(0);
        handler.postDelayed(() -> {
            if (!guidedActive || guidedQueue.isEmpty()
                    || !step.equals(guidedQueue.get(0))) return;
            sigWizard = "";
            refresh();
            if ("restricted".equals(step)) {
 // Unlock state is not readable: move to the actual
 // notification-access toggle WITHOUT counting a success
 // yet. Credit lands when access is really granted.
                guidedRestrictedVisited = true;
                guidedQueue.remove(0);
                guidedProcessed++;
                showGuidedStep(null);
            } else if ("autostart".equals(step)
                    && !store.autostartReviewed()) {
 // MIUI state is unreadable: ask, never fake the check.
                new AlertDialog.Builder(this)
                        .setTitle("فعّل الكل — خطوة "
                                + Math.min(guidedProcessed + 1, guidedTotal)
                                + " من " + guidedTotal)
                        .setMessage("فعّلت «التشغيل التلقائي» لـ Djn Link؟ "
                                + "أندرويد ما بيقدرش يقرأ الحالة دي من MIUI، "
                                + "فمش هنعلّمها من نفسنا.")
                        .setPositiveButton("أيوه، فعّلته", (d, w) -> {
                            guidedDialog = null;
                            store.setAutostartReviewed();
                            guidedQueue.remove(0);
                            guidedProcessed++;
                            guidedSucceeded++;
                            showGuidedStep(null);
                        })
                        .setNeutralButton("تخطي", (d, w) -> {
                            guidedDialog = null;
                            guidedQueue.remove(0);
                            guidedProcessed++;
                            guidedSkipped.add(guidedStepTitle(step));
                            showGuidedStep(null);
                        })
                        .setNegativeButton("وقف التدفق", (d, w) -> {
                            guidedActive = false;
                            sigWizard = "";
                            refresh();
                        })
                        .setCancelable(false)
                        .show();
            } else if (guidedStepSatisfied(step)) {
                guidedQueue.remove(0);
                guidedProcessed++;
                guidedSucceeded++;
                if ("notif_access".equals(step) && guidedRestrictedVisited) {
                    guidedSucceeded++;
                    guidedRestrictedVisited = false;
                }
                showGuidedStep(null);
            } else {
                showGuidedStep("لسه «" + guidedStepTitle(step)
                        + "» مش مفعّلة — جرّب تاني أو تخطى الخطوة.");
            }
        }, 450);
    }

    private void finishGuidedActivation() {
        guidedActive = false;
        guidedRestrictedVisited = false;
        guidedAwaitingReturn = false;
        sigWizard = "";
        refresh();
        List<WizardRow> rows = wizardRows(svc());
        int done = 0;
        for (WizardRow r : rows) if (r.done) done++;
        StringBuilder msg = new StringBuilder();
        msg.append("خلصنا تدفق التفعيل: ").append(guidedSucceeded)
                .append(" من ").append(guidedTotal).append(" خطوة اتفعّلت.");
        if (!guidedSkipped.isEmpty()) {
            msg.append("\nاتخطينا: ")
                    .append(String.join("، ", guidedSkipped))
                    .append(" — تقدر تفعّلهم أي وقت من القائمة أو «فعّل الكل» تاني.");
        }
        msg.append("\nالحالة الحقيقية دلوقتي: ").append(done)
                .append(" من ").append(rows.size()).append(" مفعّلة في القائمة.");
        if (done == rows.size()) msg.append("\nكل المميزات جاهزة ✓");
        new AlertDialog.Builder(this)
                .setTitle("فعّل الكل — خلصنا")
                .setMessage(msg.toString())
                .setPositiveButton("تمام", null)
                .show();
    }

    private void renderWizard(LinearLayout box, List<WizardRow> rows,
                              int done, boolean home) {
        box.removeAllViews();
        boolean allDone = done == rows.size();
        LinearLayout card = Ui.card(this, "تفعيل كل المميزات");
        if (allDone) {
            card.addView(Ui.body(this,
                    "كل المميزات مفعّلة ✓ (" + done + " من " + rows.size() + ")"));
            card.addView(Ui.caption(this,
                    "الإقران والإشعارات والميديا والحافظة والصور والكاميرا والبطارية — كله جاهز. النقل والتحكم والرنين ومركز الأمان شغالين من غير أذونات إضافية."));
            if (home) {
                Button open = Ui.wideButton(this, "راجع التفعيل في الإعدادات", false);
                open.setOnClickListener(v -> selectTab(TAB_SETTINGS));
                card.addView(open);
            }
            box.addView(card);
            return;
        }
        card.addView(Ui.body(this, done + " من " + rows.size() + " مفعّلة"));
        ProgressBar bar = progressBar();
        bar.setVisibility(View.VISIBLE);
        bar.setProgress(rows.isEmpty() ? 100 : done * 100 / rows.size());
        card.addView(bar);
        card.addView(Ui.caption(this,
                "اضغط «فعّل الكل» وهنمشي بيك خطوة خطوة. المفاتيح الداخلية "
                + "هتتفعّل لوحدها: مرآة الإشعارات والميديا والحافظة، "
                + "واستقبال الملفات بسؤالك لو كان رفض الكل. مفيش نسخ "
                + "تلقائي ولا أتمتة ولا قبول ملفات من غير سؤالك. وبعدين "
                + "كل إذن وصفحة نظام لوحدها — انت بس دوس سماح/تفعيل وارجع. "
                + "تقدر تتخطى أي خطوة، أو فعّل كل صف لوحده من تحت."));
        Button activateAll = Ui.wideButton(this, "فعّل الكل — خطوة بخطوة", true);
        activateAll.setTextSize(17);
        activateAll.setMinHeight(Ui.dp(this, 58));
        activateAll.setOnClickListener(v -> startGuidedActivation());
        card.addView(activateAll);
        for (WizardRow r : rows) {
            LinearLayout item = Ui.itemCard(this);
            LinearLayout head = Ui.row(this);
            TextView title = Ui.bold(this, r.title, Ui.TEXT, 15);
            title.setLayoutParams(new LinearLayout.LayoutParams(
                    0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
            head.addView(title);
            TextView status = Ui.bold(this, r.status,
                    r.done ? Ui.GREEN : Ui.GOLD, 12);
            head.addView(status);
            item.addView(head);
            item.addView(Ui.caption(this, r.desc));
            if (!r.done && r.action != null) {
                Button action = Ui.wideButton(this, r.actionLabel, true);
                action.setOnClickListener(v -> r.action.run());
                item.addView(action);
            }
            card.addView(item);
        }
        box.addView(card);
    }

    /** Keep settings switches in sync when the wizard flips a toggle. */
    private void syncSwitches() {
        syncingSwitches = true;
        try {
            if (notifMirrorSwitch != null) {
                notifMirrorSwitch.setChecked(store.notifMirrorEnabled());
            }
            if (mediaSwitch != null) mediaSwitch.setChecked(store.mediaSyncEnabled());
            if (clipboardSwitch != null) {
                clipboardSwitch.setChecked(store.clipboardSyncEnabled());
            }
            if (linkOpenSwitch != null) {
                linkOpenSwitch.setChecked(store.linkOpenEnabled());
            }
        } finally {
            syncingSwitches = false;
        }
    }

    private void refreshV02Ui(LinkService s) {
        if (pcMediaText == null) return;
 // Capture once: s.session can go null on a service thread
 // between isPairedSession() and s.session.peerName (NPE race).
        LinkService.Session session = s.session;
        boolean paired = s.isPairedSession() && session != null;
        controlStatusText.setText(paired
                ? "متصل بـ " + trunc(session.peerName, 80) + " — التحكم والميديا شغالين."
                : "التحكم والميديا محتاجين كمبيوتر مقترن ومتصل من تبويب الأجهزة.");

        if (s.pcMediaKnown) {
            pcMediaText.setText(trunc((s.pcMediaPlaying ? "بيشتغل: " : "واقف: ")
                    + s.pcMediaTitle
                    + (s.pcMediaArtist.isEmpty() ? "" : " — " + s.pcMediaArtist)
                    + (s.pcMediaApp.isEmpty() ? "" : "\n" + s.pcMediaApp), 600));
        } else {
            pcMediaText.setText("مفيش حاجة شغالة على الكمبيوتر دلوقتي.");
        }

        MediaHub.NowPlaying np = s.mediaHub == null ? null : s.mediaHub.current;
        if (np != null && np.available) {
            phoneMediaText.setText(trunc((np.playing ? "بيشتغل: " : "واقف: ") + np.title
                    + (np.artist.isEmpty() ? "" : " — " + np.artist)
                    + (np.app.isEmpty() ? "" : "\n" + np.app), 600));
        } else {
            phoneMediaText.setText(NotificationMirrorService.accessGranted(this)
                    ? "مفيش ميديا شغالة على الموبايل دلوقتي."
                    : "مفيش ميديا ظاهرة — قراءة جلسات الميديا محتاجة صلاحية الوصول إلى الإشعارات من الإعدادات.");
        }

        boolean notifAccess = NotificationMirrorService.accessGranted(this);
        notifAccessText.setText(notifAccess
                ? "صلاحية الوصول إلى الإشعارات: مفعّلة ✓"
                        + (store.notifMirrorEnabled() ? "" : " (بس مرآة الإشعارات مقفولة من المفتاح تحت)")
                : "صلاحية الوصول إلى الإشعارات: مش مفعّلة — الإشعارات مش هتظهر على الكمبيوتر. لو الزرار في النظام رمادي: الإعدادات ← التطبيقات ← Djn Link ← ⋮ ← «السماح بالإعدادات المقيدة» الأول.");
        mediaPermText.setText(notifAccess
                ? "صلاحية قراءة جلسات الميديا: متاحة ✓"
                : "صلاحية قراءة جلسات الميديا: مش متاحة — فعّل الوصول إلى الإشعارات فوق.");

        refreshNotifApps();
    }

    private void refreshNotifApps() {
        if (notifAppsBox == null) return;
        List<Store.NotifApp> apps = store.notifApps();
        StringBuilder sig = new StringBuilder();
        for (Store.NotifApp a : apps) sig.append(a.pkg).append(a.enabled).append(';');
        if (sig.toString().equals(sigNotifApps)) return;
        sigNotifApps = sig.toString();
        notifAppsBox.removeAllViews();
        if (apps.isEmpty()) {
            notifAppsBox.addView(Ui.emptyState(this, R.drawable.ic_tab_settings,
                    "لسه مفيش تطبيقات",
                    "أول ما يوصل إشعار من أي تطبيق، هيظهر هنا وتقدر تقفله لوحده."));
            return;
        }
        for (Store.NotifApp a : apps) {
            LinearLayout row = Ui.row(this);
            row.setPadding(0, Ui.dp(this, 4), 0, Ui.dp(this, 4));
            LinearLayout labels = Ui.column(this);
            labels.setLayoutParams(new LinearLayout.LayoutParams(
                    0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
            labels.addView(Ui.body(this, a.appName));
            labels.addView(Ui.faint(this, a.pkg));
            row.addView(labels);
            Switch sw = new Switch(this);
            sw.setChecked(a.enabled);
            sw.setMinHeight(Ui.dp(this, 48));
            final String pkg = a.pkg;
            sw.setOnCheckedChangeListener((button, checked) -> {
                    if (syncingSwitches) return;
                store.setNotifAppEnabled(pkg, checked);
                sigNotifApps = "";
            });
            row.addView(sw);
            notifAppsBox.addView(row);
        }
    }

    private void setPill(LinearLayout box, int dotColor, String label) {
        String sig = dotColor + ":" + label;
        if (sig.equals(box.getTag())) return;
        box.setTag(sig);
        box.removeAllViews();
        box.addView(Ui.pill(this, dotColor, label));
    }

    private void refreshPairing(LinkService s, LinkService.Session session) {
 // Keyed by session instance: SAS is deterministic per keypair, so
 // peerId+sas suppressed the dialog AND stale UI on every re-pair.
        String sig = session == null || session.established
                ? "none:" + (s.pairingStatus == null ? "" : s.pairingStatus)
                : session.seq + ":" + session.sas + ":" + session.peerConfirmed
                        + ":" + session.localConfirmed + ":"
                        + (s.pairingStatus == null ? "" : s.pairingStatus);
        if (sig.equals(sigPairing)) return;
        sigPairing = sig;
        pairingBox.removeAllViews();
        if (session == null || session.established) {
            if (s.pairingStatus != null && !s.pairingStatus.isEmpty()
                    && session == null) {
                TextView st = Ui.caption(this, s.pairingStatus);
                st.setGravity(Gravity.CENTER);
                st.setPadding(0, Ui.dp(this, 10), 0, 0);
                pairingBox.addView(st);
            }
            return;
        }

        TextView sas = Ui.bold(this, session.sas, Ui.GOLD, 44);
        sas.setGravity(Gravity.CENTER);
        sas.setPadding(0, Ui.dp(this, 14), 0, Ui.dp(this, 4));
        pairingBox.addView(sas);
        TextView note = Ui.caption(this,
                session.peerConfirmed
                        ? session.peerName + " أكد الرمز — دورك تأكد لو متطابق."
                        : "مستنيين تأكيد الطرفين. ما تأكدش لو الرمز مختلف!");
        note.setGravity(Gravity.CENTER);
        pairingBox.addView(note);
 // Live pairing status: sending / confirmed / waiting / error.
        TextView status = Ui.body(this,
                s.pairingStatus == null ? "" : s.pairingStatus);
        status.setGravity(Gravity.CENTER);
        status.setPadding(0, Ui.dp(this, 8), 0, 0);
        pairingBox.addView(status);
        LinearLayout row = Ui.row(this);
        row.setPadding(0, Ui.dp(this, 10), 0, 0);
        Button confirm = Ui.flexButton(this,
                session.localConfirmed
                        ? "ابعت التأكيد تاني" : "الرمز متطابق، اقترن", true);
        confirm.setMinHeight(Ui.dp(this, 56));
        confirm.setOnClickListener(v -> {
            toast("بنبعت تأكيدك للكمبيوتر…");
            s.confirmPairing(true);
            sigPairing = "";
            refresh();
        });
        Button reject = Ui.flexButton(this, "ارفض", false);
        reject.setMinHeight(Ui.dp(this, 56));
        reject.setOnClickListener(v -> {
            s.confirmPairing(false);
            sigPairing = "";
            refresh();
        });
        row.addView(confirm);
        row.addView(reject);
        pairingBox.addView(row);

        String key = "pair:" + session.seq;
        long nowMs = System.currentTimeMillis();
        if (canShowDialog() && !dialogBusy()
                && nowMs - lastPairDialogAt >= 10_000
                && !shownDialogs.contains(key)) {
 // A peer spamming pairing attempts must not dialog/tab-
 // hijack in a loop; the inline SAS card is always there.
            lastPairDialogAt = nowMs;
            peerDialogShowing = true;
            shownDialogs.add(key);
 // Pairing UI lives on home — bring the user to it instead of
 // leaving them on الأجهزة wondering why connect did nothing.
            if (currentTab != TAB_HOME) selectTab(TAB_HOME);
            final long pairSessionSeq = session.seq;
            activePeerDialog = harden(new AlertDialog.Builder(this)
                    .setTitle("طلب إقران من " + trunc(session.peerName, 80))
                    .setMessage("رمز التأكيد:\n\n" + session.sas
                            + "\n\nأكد بس لو نفس الرمز ظاهر على الكمبيوتر.")
                    .setPositiveButton("متطابق، اقترن", (d, w) -> {
                        if (s.session == null || s.session.seq != pairSessionSeq) {
                            toast("طلب الإقران اتغير — راجع الرمز الجديد");
                            return;
                        }
                        toast("بنبعت تأكيدك للكمبيوتر…");
                        s.confirmPairing(true);
                        sigPairing = "";
                        refresh();
                    })
                    .setNegativeButton("رفض", (d, w) -> {
                        if (s.session != null && s.session.seq == pairSessionSeq) {
                            s.confirmPairing(false);
                        }
                        sigPairing = "";
                        refresh();
                    })
                    .setOnDismissListener(d -> {
                        peerDialogShowing = false;
                        activePeerDialog = null;
                    })
                    .show());
        } else if (!shownDialogs.contains(key) && !pairDialogRetryScheduled) {
 // Suppressed by rate-limit/dialog arbitration: retry once
 // later (sig cache would otherwise swallow it forever).
            pairDialogRetryScheduled = true;
            handler.postDelayed(() -> {
                pairDialogRetryScheduled = false;
                sigPairing = "";
                refresh();
            }, 10_500);
        }
    }

    private void refreshHeroActions(LinkService s, LinkService.Session session) {
        String sig = (session == null ? "none" : session.established ? "est" : "pairing")
                + ":" + s.ringing;
        if (sig.equals(sigHeroActions)) return;
        sigHeroActions = sig;
        heroActionsBox.removeAllViews();
        if (session == null) {
            Button go = Ui.wideButton(this, "شوف الأجهزة على شبكتك", true);
            go.setOnClickListener(v -> selectTab(TAB_DEVICES));
            heroActionsBox.addView(go);
            return;
        }
        LinearLayout row = Ui.row(this);
        if (s.ringing) {
            Button stopRing = Ui.flexButton(this, "إيقاف الرنين", true);
            stopRing.setOnClickListener(v -> s.stopRing());
            row.addView(stopRing);
        }
        Button disconnect = Ui.flexButton(this, "قطع الاتصال", false);
        disconnect.setOnClickListener(v -> s.disconnect());
        row.addView(disconnect);
        heroActionsBox.addView(row);
    }

    private void refreshOffers(LinkService s) {
        StringBuilder sig = new StringBuilder();
        for (LinkService.Offer o : s.pendingOffers.values()) sig.append(o.transferId).append(';');
        if (sig.toString().equals(sigOffers)) return;
        sigOffers = sig.toString();
        offersBox.removeAllViews();
        for (LinkService.Offer o : s.pendingOffers.values()) {
            LinearLayout item = Ui.itemCard(this);
            item.addView(Ui.bold(this, o.name, Ui.TEXT, 15));
            item.addView(Ui.caption(this, "من " + o.from + " • "
                    + Protocol.humanBytes(o.size) + " • هيروح التنزيلات/DjnLink"));
            LinearLayout row = Ui.row(this);
            Button accept = Ui.flexButton(this, "قبول", true);
            accept.setOnClickListener(v -> s.respondOffer(o.transferId, true));
            Button reject = Ui.flexButton(this, "رفض", false);
            reject.setOnClickListener(v -> s.respondOffer(o.transferId, false));
            row.addView(accept);
            row.addView(reject);
            item.addView(row);
            offersBox.addView(item);
        }
    }

    private void refreshDevices(LinkService s) {
        long now = System.currentTimeMillis();
        List<LinkService.Device> devices = new ArrayList<>();
        for (LinkService.Device d : s.discovered.values()) {
            if (now - d.lastSeen <= 10_000) devices.add(d);
        }
        Set<String> trustedIds = new HashSet<>();
        for (Store.Trusted t : store.trustedList()) trustedIds.add(t.deviceId);
        StringBuilder sig = new StringBuilder();
        for (LinkService.Device d : devices) {
            sig.append(d.id).append('|').append(d.name).append('|').append(d.ip)
                    .append('|').append(trustedIds.contains(d.id)).append(';');
        }
        sig.append('#').append(s.connectStatus).append(s.connecting)
                .append(s.legacyWarning);
        if (sig.toString().equals(sigDevices)) return;
        sigDevices = sig.toString();

        devicesBox.removeAllViews();
        if (s.connectStatus != null && !s.connectStatus.isEmpty()) {
            TextView cs = Ui.body(this, s.connectStatus);
            cs.setPadding(0, Ui.dp(this, 4), 0, Ui.dp(this, 8));
            devicesBox.addView(cs);
        }
        if (s.legacyWarning != null && !s.legacyWarning.isEmpty()) {
            TextView lw = Ui.body(this, s.legacyWarning);
            lw.setPadding(0, Ui.dp(this, 4), 0, Ui.dp(this, 8));
            devicesBox.addView(lw);
        }
        if (devices.isEmpty()) {
            devicesBox.addView(Ui.emptyState(this, R.drawable.ic_tab_devices,
                    "لسه مفيش أجهزة ظاهرة",
                    "تأكد إن دجن لينك شغال على الكمبيوتر وإنكم على نفس الواي فاي، أو استخدم الاتصال اليدوي تحت."));
            return;
        }
        for (LinkService.Device d : devices) {
            LinearLayout item = Ui.itemCard(this);
            LinearLayout top = Ui.row(this);
            LinearLayout labels = Ui.column(this);
            labels.setLayoutParams(new LinearLayout.LayoutParams(
                    0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
            labels.addView(Ui.bold(this, d.name, Ui.TEXT, 16));
            labels.addView(Ui.caption(this, d.platform + " • " + d.ip));
            top.addView(labels);
            if (trustedIds.contains(d.id)) {
                // Discovery is unauthenticated UDP: this id only CLAIMS
                // to be the trusted PC. Real trust is proven by key at
                // connect time — never render a green "trusted" here.
                top.addView(Ui.pill(this, Ui.GOLD, "يدّعي إنه موثوق"));
            }
            item.addView(top);
            Button connect = Ui.wideButton(this, "اتصل", true);
            connect.setOnClickListener(v -> {
                if (!connectTapAllowed()) return;
                toast("بنتصل بـ " + trunc(d.name, 80) + "…");
                s.connectTo(d.ip, d.port, false, null);
                selectTab(TAB_HOME);
                refresh();
            });
            item.addView(connect);
            devicesBox.addView(item);
        }
    }

    private void refreshLists() {
        if (clipBox == null) return;
        refreshClipboard();
        refreshTrusted();
    }

    private void refreshClipboard() {
        List<Store.ClipItem> clips = store.clipboardHistory();
        StringBuilder sig = new StringBuilder();
        for (Store.ClipItem c : clips) {
            long secsLeft = c.expiresAt > 0
                    ? Math.max(0, (c.expiresAt - System.currentTimeMillis()) / 1000) : -1;
 // 10s buckets: per-second rebuilds recreated copy/delete
 // buttons under the user's finger while a code counted down.
            sig.append(c.id).append(':')
                    .append(secsLeft < 0 ? -1 : secsLeft / 10).append(';');
        }
        if (sig.toString().equals(sigClip)) return;
        sigClip = sig.toString();

        clipBox.removeAllViews();
        for (Store.ClipItem c : clips) {
            LinearLayout item = Ui.itemCard(this);
            String cbody = c.body == null ? "" : c.body;
            String text = cbody.length() > 160 ? cbody.substring(0, 160) + "…" : cbody;
            TextView body = Ui.body(this, text);
            body.setPadding(0, Ui.dp(this, 6), 0, Ui.dp(this, 2));
            item.addView(body);
            long secsLeft = c.expiresAt > 0
                    ? Math.max(0, (c.expiresAt - System.currentTimeMillis()) / 1000) : -1;
            item.addView(Ui.faint(this, "من " + c.source
                    + (secsLeft >= 0 ? " • كود — هيتمسح بعد " + secsLeft + " ثانية" : "")));
            LinearLayout row = Ui.row(this);
            Button copy = Ui.chip(this, "انسخ");
            copy.setOnClickListener(v -> { copyToClipboard(c.body); toast("اتنسخ"); });
            row.addView(copy);
            Button resend = Ui.chip(this, "ابعت للكمبيوتر");
            resend.setOnClickListener(v -> {
                boolean ok = svc() != null && svc().isPairedSession()
                        && svc().sendClipboard(c.body);
                toast(ok ? "اتبعتت للكمبيوتر"
                        : "ما اتبعتتش — مفيش كمبيوتر مقترن متصل أو مزامنة الحافظة مقفولة");
            });
            row.addView(resend);
            Button del = Ui.chip(this, "امسح");
            del.setOnClickListener(v -> {
                store.removeClipboard(c.id); sigClip = ""; refreshLists();
            });
            row.addView(del);
            item.addView(row);
            clipBox.addView(item);
        }
        if (clips.isEmpty()) {
            clipBox.addView(Ui.emptyState(this, R.drawable.ic_tab_clipboard,
                    "السجل فاضي",
                    "اللي تبعته أو تستقبله من الحافظة هيظهر هنا."));
        }
    }

    private void refreshTrusted() {
        List<Store.Trusted> trusted = store.trustedList();
        StringBuilder sig = new StringBuilder();
        for (Store.Trusted t : trusted) sig.append(t.deviceId).append(t.name).append(';');
        if (sig.toString().equals(sigTrusted)) return;
        sigTrusted = sig.toString();
        fillTrusted(trustedDevicesBox, trusted);
        fillTrusted(trustedSettingsBox, trusted);
    }

    private void fillTrusted(LinearLayout box, List<Store.Trusted> trusted) {
        box.removeAllViews();
        if (trusted.isEmpty()) {
            box.addView(Ui.emptyState(this, R.drawable.ic_tab_devices,
                    "مفيش أجهزة موثوقة لسه",
                    "أول ما تقترن بكمبيوتر وتأكد رمز التأكيد، هيظهر هنا."));
            return;
        }
        for (Store.Trusted t : trusted) {
            LinearLayout item = Ui.itemCard(this);
            LinearLayout top = Ui.row(this);
            LinearLayout labels = Ui.column(this);
            labels.setLayoutParams(new LinearLayout.LayoutParams(
                    0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
            labels.addView(Ui.bold(this, t.name, Ui.TEXT, 16));
            String fp = t.fingerprint == null ? "" : t.fingerprint;
            labels.addView(Ui.caption(this, t.platform + " • بصمة "
                    + fp.substring(0, Math.min(16, fp.length())) + "…"));
            top.addView(labels);
            top.addView(Ui.pill(this, Ui.GREEN, "موثوق"));
            item.addView(top);
            Button unpair = Ui.wideButton(this, "إلغاء الإقران", false);
            unpair.setOnClickListener(v -> new AlertDialog.Builder(this)
                    .setTitle("إلغاء إقران " + trunc(t.name, 80) + "؟")
                    .setMessage("الثقة هتتمسح فوراً، والاتصال الجاي هيحتاج إقران ورمز تأكيد من الأول.")
                    .setPositiveButton("إلغاء الإقران", (d, w) -> {
 // Full unpair in the service: trust + last-peer
 // cleared, PC notified, session closed, no
 // auto-reconnect resurrection. Re-pair is fresh.
                        LinkService s = svc();
                        if (s != null) s.unpair(t.deviceId);
                        else store.removeTrusted(t.deviceId);
                        sigTrusted = "";
                        sigDevices = "";
                        sigPairing = "";
                        toast("اتلغى إقران " + t.name
                                + " — تقدر تقترن تاني أي وقت");
                        refresh();
                    })
                    .setNegativeButton("رجوع", null)
                    .show());
            item.addView(unpair);
            box.addView(item);
        }
    }

    private void copyToClipboard(String body) {
        if (body == null) return;
        if (body.length() > 100_000) {
            toast("النص كبير جداً على الحافظة — ابعته كملف");
            return;
        }
        ClipboardManager cm = (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
        if (cm == null) return;
        try {
            ClipData clip = ClipData.newPlainText("Djn Link", body);
 // Tray/clip-history bodies may be codes/passwords: mark
 // sensitive so Android 13+ hides the clipboard preview.
            if (Build.VERSION.SDK_INT >= 33) {
                android.os.PersistableBundle extras =
                        new android.os.PersistableBundle();
                extras.putBoolean("android.content.extra.IS_SENSITIVE", true);
                clip.getDescription().setExtras(extras);
            }
            cm.setPrimaryClip(clip);
        } catch (Exception e) {
            toast("ما قدرناش ننسخ — الحافظة رفضت");
        }
    }

 // ---- recent photos -----------------------------------------------------------
    private boolean hasPhotoPermission() {
        if (Build.VERSION.SDK_INT >= 33) {
            return checkSelfPermission(Manifest.permission.READ_MEDIA_IMAGES)
                    == PackageManager.PERMISSION_GRANTED;
        }
        return checkSelfPermission(Manifest.permission.READ_EXTERNAL_STORAGE)
                == PackageManager.PERMISSION_GRANTED;
    }

    private void loadRecentPhotos(boolean askPermission) {
        if (!hasPhotoPermission()) {
            if (photosBox != null && photosBox.getChildCount() == 0) {
                photosBox.addView(Ui.emptyState(this, R.drawable.ic_tab_home,
                        "محتاجين إذن الصور",
                        "اسمح بالوصول للصور عشان نعرض أحدثها هنا. باقي الميزات شغالة من غيره."));
            }
            if (askPermission) {
 // Explain first + permanent-denial escape, like every
 // other permission (this used to ask raw).
                explainThen("إذن الصور",
                        "بنقرأ أحدث الصور عشان نعرضها هنا وتبعت اللي تختاره للكمبيوتر المقترن. الصور مش بتروح لأي سيرفر، وباقي الميزات شغالة من غير الإذن.",
                        "تمام، اطلب الإذن",
                        () -> requestRuntimePerms(new String[]{
                                Build.VERSION.SDK_INT >= 33
                                        ? Manifest.permission.READ_MEDIA_IMAGES
                                        : Manifest.permission.READ_EXTERNAL_STORAGE},
                                REQ_PHOTOS, "الصور"));
            }
            return;
        }
        final int gen = ++photosGeneration;
        new Thread(() -> {
            List<Photos.Item> items = Photos.recent(this, 12, true);
            handler.post(() -> {
                if (gen != photosGeneration || isDestroyed()
                        || photosBox == null) return;
                photosLoaded = true;
                photosBox.removeAllViews();
                if (items.isEmpty()) {
                    photosBox.addView(Ui.emptyState(this, R.drawable.ic_tab_home,
                            "مفيش صور", "مفيش صور على الموبايل لسه."));
                    return;
                }
                HorizontalScrollView hsv = new HorizontalScrollView(this);
                hsv.setLayoutDirection(View.LAYOUT_DIRECTION_RTL);
                hsv.setHorizontalScrollBarEnabled(false);
                LinearLayout row = Ui.row(this);
                for (Photos.Item it : items) {
                    LinearLayout cell = Ui.column(this);
                    cell.setGravity(Gravity.CENTER_HORIZONTAL);
                    cell.setPadding(Ui.dp(this, 4), Ui.dp(this, 4), Ui.dp(this, 4), Ui.dp(this, 4));
                    cell.setMinimumWidth(Ui.dp(this, 104));
                    ImageView iv = new ImageView(this);
                    int size = Ui.dp(this, 96);
                    iv.setLayoutParams(new LinearLayout.LayoutParams(size, size));
                    iv.setScaleType(ImageView.ScaleType.CENTER_CROP);
                    Bitmap thumb = it.thumb;
                    if (thumb != null) iv.setImageBitmap(thumb);
                    iv.setBackground(Ui.rounded(Ui.CARD2, Ui.BORDER, 16, this));
                    iv.setClipToOutline(true);
                    cell.addView(iv);
                    TextView name = Ui.faint(this, it.name == null ? "صورة" : it.name);
                    name.setMaxLines(1);
                    name.setGravity(Gravity.CENTER);
                    name.setPadding(0, Ui.dp(this, 6), 0, 0);
                    cell.addView(name);
                    cell.setOnClickListener(v -> {
                        if (svc() == null || !svc().isEstablished()) {
                            toast("مش متصل بكمبيوتر — اقترن واتصل الأول وبعدين دوس على الصورة");
                            return;
                        }
                        v.setEnabled(false);
                        svc().sendFile(it.uri, "photo");
                        toast("بنبعت الصورة بجودتها الكاملة — شوف التقدم في «النقل الحالي»");
                        handler.postDelayed(() -> v.setEnabled(true), 2000);
                    });
                    row.addView(cell);
                }
                hsv.addView(row);
                photosBox.addView(hsv);
            });
        }).start();
    }

 // ---- intents / permissions -----------------------------------------------------
    @Override public void onRequestPermissionsResult(int requestCode,
            String[] permissions, int[] grantResults) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults);
        if (requestCode == REQ_NOTIF) {
            boolean granted = grantResults.length > 0
                    && grantResults[0] == PackageManager.PERMISSION_GRANTED;
            toast(granted ? "إشعارات التطبيق اتفعّلت"
                    : "من غير إذن الإشعارات تنبيهات الرنين والملفات مش هتظهر — تقدر تفعّله من «فعّل الكل»");
            sigWizard = "";
            refresh();
        } else if (requestCode == REQ_PHOTOS
                && grantResults.length > 0
                && grantResults[0] == PackageManager.PERMISSION_GRANTED) {
            if (photosBox != null) photosBox.removeAllViews();
            photosLoaded = false;
            loadRecentPhotos(false);
        } else if (requestCode == REQ_PHOTOS) {
            toast("من غير إذن الصور مش هنقدر نعرض أحدث الصور — باقي الميزات شغالة عادي");
        } else if (requestCode == REQ_CAMERA) {
            boolean granted = grantResults.length > 0
                    && grantResults[0] == PackageManager.PERMISSION_GRANTED;
            String mode = pendingCameraMode;
            pendingCameraMode = null;
            if (granted && mode != null) {
                launchCameraMode(mode);
            } else if (!granted) {
                toast("من غير إذن الكاميرا الويب كام والماسح وقارئ الأكواد مش هيشتغلوا — باقي الميزات شغالة عادي");
            }
            refresh();
        }
    }

    @Override protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (resultCode != RESULT_OK || data == null) return;
        if (requestCode == REQ_SYNC_FOLDER) {
            Uri tree = data.getData();
            if (tree != null) {
                String oldSaf = store.syncSafUri();
                try {
                    getContentResolver().takePersistableUriPermission(tree,
                            Intent.FLAG_GRANT_READ_URI_PERMISSION);
                } catch (Exception ignored) {}
                if (!oldSaf.isEmpty() && !oldSaf.equals(tree.toString())) {
                    try {
                        getContentResolver().releasePersistableUriPermission(
                                Uri.parse(oldSaf),
                                Intent.FLAG_GRANT_READ_URI_PERMISSION);
                    } catch (Exception ignored) {}
                }
                String label = tree.getLastPathSegment();
                if (label != null && label.contains(":")) {
                    label = label.substring(label.lastIndexOf(':') + 1);
                }
                if (label != null && label.contains("/")) {
                    label = label.substring(label.lastIndexOf('/') + 1);
                }
                store.setSyncSaf(tree.toString(),
                        label == null || label.isEmpty() ? "مجلد مختار" : label);
                store.setSyncSource("SAF");
                toast("اتختار مجلد النسخ: " + store.syncSafLabel());
                refresh();
            }
            return;
        }
        if (requestCode != REQ_FILE) return;
        LinkService s = svc();
        if (s == null || !s.isEstablished()) {
            toast("مش متصل بكمبيوتر — الملف ما اتبعتش. اقترن واتصل واختاره تاني");
            return;
        }
        int sent = 0;
        if (data.getClipData() != null) {
            int count = Math.min(data.getClipData().getItemCount(), 50);
            for (int i = 0; i < count; i++) {
                Uri uri = data.getClipData().getItemAt(i).getUri();
                if (uri != null) { s.sendFile(uri, "file"); sent++; }
            }
            if (data.getClipData().getItemCount() > 50) {
                toast("بعتنا أول 50 ملف بس — ابعت الباقي في دفعة تانية");
            }
        } else if (data.getData() != null) {
            s.sendFile(data.getData(), "file");
            sent = 1;
        }
        if (sent > 0) toast("بنبعت " + sent + " ملف — شوف التقدم في «النقل الحالي»");
        refresh();
    }

    /** Real display name + size + MIME for the share confirm, so the
     *  user approves a known file, not a bare numeric id. */
    private String sharePreview(Uri u) {
        String name = null;
        long size = -1;
        try (android.database.Cursor c = getContentResolver().query(u,
                new String[]{android.provider.OpenableColumns.DISPLAY_NAME,
                        android.provider.OpenableColumns.SIZE}, null, null, null)) {
            if (c != null && c.moveToFirst()) {
                int ni = c.getColumnIndex(
                        android.provider.OpenableColumns.DISPLAY_NAME);
                int si = c.getColumnIndex(android.provider.OpenableColumns.SIZE);
                if (ni >= 0 && !c.isNull(ni)) name = c.getString(ni);
                if (si >= 0 && !c.isNull(si)) size = c.getLong(si);
            }
        } catch (Exception ignored) {}
        if (name == null || name.isEmpty()) {
            name = String.valueOf(u.getLastPathSegment());
        }
        String mime = null;
        try { mime = getContentResolver().getType(u); } catch (Exception ignored) {}
        return name + (size >= 0 ? " • " + Protocol.humanBytes(size) : "")
                + (mime != null ? " • " + mime : "");
    }

    /** Confused-deputy guard: another app must not make us read our
     *  own update provider or raw file:// paths and send
     *  them to the PC. Only content:// from other authorities. */
    private boolean shareUriAllowed(Uri uri) {
        if (uri == null || !"content".equals(uri.getScheme())) return false;
        String auth = uri.getAuthority();
        if (auth == null) return false;
        String a0 = auth.toLowerCase(java.util.Locale.US);
        if (a0.startsWith("com.ziad.djnlink")) return false;
 // Confused deputy, round 2: we hold READ_MEDIA_IMAGES, so a hostile app firing
 // ACTION_SEND with a contacts/call-log/telephony/calendar URI
 // (no grant needed — OUR permissions read it) could get that
 // data shipped to the PC behind a generic confirm. Those
 // providers are never a legitimate file share.
        String a = auth.toLowerCase(java.util.Locale.US);
        return !a.contains("contacts") && !a.contains("call_log")
                && !a.contains("telephony") && !a.contains("sms")
                && !a.contains("mms") && !a.contains("calendar")
                && !a.equals("settings") && !a.contains("user_dictionary")
                // We hold READ_MEDIA_IMAGES: a hostile ACTION_SEND with
                // a guessed media/downloads/externalstorage URI needs
                // no grant — our permission reads it. Legit shares
                // arrive via the sender app's own provider + grant.
                && !a.equals("media") && !a.contains("media.documents")
                && !a.contains("providers.media") && !a.contains("providers.downloads")
                && !a.equals("downloads") && !a.contains("downloads.documents")
                && !a.contains("externalstorage");
    }

    private boolean shareConfirmShown = false;

    private void handleShareIntent(Intent intent) {
        if (intent == null) return;
        String action = intent.getAction();
        try {
            if (Intent.ACTION_SEND.equals(action)) {
                String text = intent.getStringExtra(Intent.EXTRA_TEXT);
 // Type-check the extra: a hostile/buggy sender putting
 // a String in EXTRA_STREAM used to ClassCast-crash us.
                Object streamObj = intent.getParcelableExtra(Intent.EXTRA_STREAM);
                Uri stream = streamObj instanceof Uri ? (Uri) streamObj : null;
                boolean granted = (intent.getFlags()
                        & Intent.FLAG_GRANT_READ_URI_PERMISSION) != 0;
                if (stream != null && (!granted || !shareUriAllowed(stream))) {
                    toast("الملف المشترك من غير إذن قراءة صريح أو من مصدر محمي — مش هنبعته");
                } else if (stream != null) {
                    if (pendingShareUris.size() < 20) pendingShareUris.add(stream);
                    pendingShareAt = System.currentTimeMillis();
                    toast("هنبعت الملف أول ما الاتصال يجهز — اقترن بكمبيوترك");
                } else if (text != null && !text.trim().isEmpty()) {
                    String trimmed = text.trim();
                    if (trimmed.length() > 20000) {
                        toast("النص المشترك طويل جداً على الإرسال — ابعته كملف");
                        return;
                    }
                    pendingShareText = trimmed;
                    pendingShareAt = System.currentTimeMillis();
 // Not prefilled into sendInput: another app's text
 // sitting in the manual box invites a mistaken tap.
                    toast("هنبعت النص أول ما الاتصال يجهز — اقترن بكمبيوترك");
                }
            } else if (Intent.ACTION_SEND_MULTIPLE.equals(action)) {
                boolean granted = (intent.getFlags()
                        & Intent.FLAG_GRANT_READ_URI_PERMISSION) != 0;
                ArrayList<?> streams = granted
                        ? intent.getParcelableArrayListExtra(Intent.EXTRA_STREAM)
                        : null;
                int added = 0;
                if (streams != null) {
                    int seen = 0;
                    for (Object o : streams) {
                        if (++seen > 100) break; // hostile giant list
                        if (o instanceof Uri && shareUriAllowed((Uri) o)
                                && pendingShareUris.size() < 20) {
                            pendingShareUris.add((Uri) o);
                            added++;
                        }
                    }
                }
                if (added > 0) {
                    pendingShareAt = System.currentTimeMillis();
                    toast("هنبعت " + added + " ملف أول ما الاتصال يجهز");
                }
            }
        } catch (Exception e) {
            toast("ما قدرناش نقرأ اللي اتشارك — جرّب تبعته من تبويب النقل");
        } finally {
 // Consume the intent so a recreate/re-delivery cannot
 // re-share the same payload.
            if (Intent.ACTION_SEND.equals(action)
                    || Intent.ACTION_SEND_MULTIPLE.equals(action)) {
                setIntent(new Intent(this, MainActivity.class));
            }
        }
    }
}
