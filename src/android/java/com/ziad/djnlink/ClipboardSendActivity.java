package com.ziad.djnlink;

import android.app.Activity;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.net.Uri;
import android.app.AlertDialog;
import android.app.KeyguardManager;
import android.content.ClipDescription;
import android.os.Bundle;
import android.widget.Toast;

/**
 * Transparent, focused activity whose only job is reading the clipboard
 * (allowed because it has focus) and sending it to the paired PC.
 * Text goes as a clipboard message; an image goes as a clipboard_image
 * file so the PC can put it on its clipboard ready to paste.
 */
public class ClipboardSendActivity extends Activity {
    private boolean sent = false;
    private final Runnable sendRunnable = this::sendAndFinish;

    @Override protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        getWindow().addFlags(android.view.WindowManager.LayoutParams.FLAG_SECURE);
        getWindow().getDecorView().setFilterTouchesWhenObscured(true);
 // Process-death restore re-delivers onCreate with saved state:
 // the user did not tap again, so do not re-send the clipboard.
 // (exported=false in the manifest, so only our tile/UI and the
 // system can start this; intent extras are never read.)
        if (savedInstanceState != null) { finish(); return; }
        try {
            LinkService.ensureStarted(this);
        } catch (Exception e) {
            toast("دجن لينك مش قادر يبدأ دلوقتي — افتح التطبيق الأول");
            finish();
            return;
        }
 // Give the window focus first, then read the clipboard.
        getWindow().getDecorView().postDelayed(sendRunnable, 150);
    }

    @Override protected void onDestroy() {
 // Rotation/recreate or an early finish must not leave a second
 // delayed send behind (double clipboard send / toast from a
 // destroyed activity).
        getWindow().getDecorView().removeCallbacks(sendRunnable);
        super.onDestroy();
    }

    private void sendAndFinish() {
        if (sent || isFinishing() || isDestroyed()) return;
 // Locked since the tap (or launched onto a locked device):
 // clipboard contents must not leave an unlocked-session
 // boundary the user did not cross.
        KeyguardManager kg = (KeyguardManager)
                getSystemService(Context.KEYGUARD_SERVICE);
        if (kg != null && kg.isKeyguardLocked()) { finish(); return; }
        sent = true;
        LinkService svc = LinkService.instance;
        ClipboardManager cm = (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
        ClipData clip = cm == null ? null : cm.getPrimaryClip();
 // Paired session only: a guest session is established too, and
 // clipboard (text or image) must never go to a guest host the
 // user merely sent a file to once.
        if (svc == null || !svc.isPairedSession()) {
            toast("دجن لينك مش متصل بكمبيوتر مقترن — افتح التطبيق واقترن الأول");
            finish();
            return;
        }
        if (clip == null || clip.getItemCount() == 0) {
            toast("الحافظة فاضية");
            finish();
            return;
        }
        ClipData.Item item = clip.getItemAt(0);
        if (item == null) {
            toast("الحافظة فاضية");
            finish();
            return;
        }
 // Sensitive clip (password manager / OTP marked it): sending
 // is allowed only after an explicit second confirmation —
 // a stray tile tap must not ship a just-copied password.
        boolean sensitive = false;
        try {
            ClipDescription desc = clip.getDescription();
            if (desc != null && desc.getExtras() != null) {
                sensitive = desc.getExtras().getBoolean(
                        "android.content.extra.IS_SENSITIVE", false);
            }
        } catch (Exception ignored) {}
        if (sensitive) {
            sent = false; // dialog decides; guard re-entry via dialog itself
            new AlertDialog.Builder(this)
                    .setTitle("حافظة حساسة")
                    .setMessage("الحافظة متعلمة كبيانات حساسة (كلمة سر أو كود). "
                            + "تبعتها للكمبيوتر المقترن فعلاً؟")
                    .setPositiveButton("ابعت", (d, w) -> doSend(clip))
                    .setNegativeButton("إلغاء", (d, w) -> finish())
                    .setOnCancelListener(d -> finish())
                    .show();
            return;
        }
        sent = false;
        doSend(clip);
    }

    private void doSend(android.content.ClipData snapshot) {
        if (sent || isFinishing() || isDestroyed()) return;
        sent = true;
        KeyguardManager kg = (KeyguardManager)
                getSystemService(Context.KEYGUARD_SERVICE);
        if (kg != null && kg.isKeyguardLocked()) { finish(); return; }
        LinkService svc = LinkService.instance;
        // Send the snapshot the user confirmed, never a re-read clip
        // swapped in while the sensitive dialog was open.
        ClipData clip = snapshot;
        if (svc == null || !svc.isPairedSession() || clip == null
                || clip.getItemCount() == 0 || clip.getItemAt(0) == null) {
            toast("دجن لينك مش متصل بكمبيوتر مقترن — افتح التطبيق واقترن الأول");
            finish();
            return;
        }
        ClipData.Item item = clip.getItemAt(0);
        Uri uri = item.getUri();
 // getText only, never coerceToText: coercion loads URI/intent
 // clip items through providers (hangs, huge bodies, and an
 // intent: URI string shipped as "text").
        CharSequence text = item.getText();
        String type = clip.getDescription() != null
                && clip.getDescription().getMimeTypeCount() > 0
                ? String.valueOf(clip.getDescription().getMimeType(0)) : "";
        if (uri != null && type.startsWith("image/")) {
 // Confused deputy: a clipboard image URI pointing at our
 // own sensitive/update providers or at contacts/call-log/
 // telephony providers (which WE hold permissions for)
 // must not be read and shipped as a "clipboard image".
            String auth = uri.getAuthority();
            if (!"content".equals(uri.getScheme()) || auth == null
                    || auth.startsWith("com.ziad.djnlink")
                    || auth.contains("contacts") || auth.contains("call_log")
                    || auth.contains("telephony") || auth.contains("sms")
                    || auth.equals("media") || auth.contains("media.documents")
                    || auth.equals("downloads")
                    || auth.contains("externalstorage")) {
                toast("الصورة دي من مصدر مش مسموح نبعت منه");
                finish();
                return;
            }
            svc.sendFile(uri, "clipboard_image");
            toast("بنبعت الصورة للكمبيوتر — هتوصل للحافظة جاهزة للصق");
        } else if (text != null && text.length() > 0) {
            if (text.length() > 100_000) {
 // A multi-MB clip cannot fit the 1 MiB frame; say so
 // instead of failing silently inside the service.
                toast("الحافظة كبيرة جداً على الإرسال (" + text.length()
                        + " حرف) — ابعتها كملف من تبويب النقل");
                finish();
                return;
            }
            boolean ok = svc.sendClipboard(text.toString());
            toast(ok ? "اتبعتت الحافظة للكمبيوتر ✓"
                    : "مزامنة الحافظة مقفولة — فعّلها من «تفعيل كل المميزات» في التطبيق");
        } else {
            toast("الحافظة فيها حاجة مش عارفين نبعتها");
        }
        finish();
    }

    private void toast(String s) {
        Toast.makeText(this, s, Toast.LENGTH_LONG).show();
    }
}
