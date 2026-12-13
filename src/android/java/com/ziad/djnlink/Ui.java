package com.ziad.djnlink;

import android.content.Context;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.widget.Button;
import android.widget.EditText;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.TextView;

/**
 * Design system for Djn Link — navy/violet/gold, Arabic RTL.
 * Tokens mirror res/values/colors.xml. Spacing scale: 4/8/12/16/20dp,
 * cards radius 20dp, controls radius 14dp, touch targets >= 48dp.
 */
final class Ui {
    static final int BG = Color.parseColor("#0B1026");
    static final int BG2 = Color.parseColor("#0E1433");
    static final int CARD = Color.parseColor("#151B3D");
    static final int CARD2 = Color.parseColor("#1C2450");
    static final int BORDER = Color.parseColor("#2A3468");
    static final int GOLD = Color.parseColor("#D4AF37");
    static final int GOLD_SOFT = Color.parseColor("#2A2410");
    static final int VIOLET_DEEP = Color.parseColor("#3B2A7A");
    static final int TEXT = Color.WHITE;
    static final int MUTED = Color.parseColor("#A8B0D8");
    static final int FAINT = Color.parseColor("#6E78A8");
    static final int GREEN = Color.parseColor("#3DDC84");
    static final int RED = Color.parseColor("#FF6B6B");
    static final int ON_GOLD = Color.parseColor("#14102E");

    private Ui() {}

    /** Peer/notification/media strings are untrusted length: a 1 MiB
     *  tray body or media title in a TextView janks/OOMs layout.
     *  Every Ui-built label is capped; callers that need the full
     *  value keep it in their model, never in the view. */
    /** Strip bidi overrides/isolates, directional marks and C0/C1
     *  controls (keeping \n/\t) from untrusted display strings.
     *  Peer/device/app/notification names are attacker-chosen: a
     *  U+202E in a peer name could visually impersonate a trusted
     *  device or reverse a filename extension in pairing/offer
     *  dialogs. ZWJ/ZWNJ stay (legitimate in Arabic/Persian names). */
    static String cleanDisplay(String s) {
        if (s == null) return "";
        StringBuilder out = new StringBuilder(s.length());
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c == '\n' || c == '\t') { out.append(c); continue; }
            if (c < 0x20 || (c >= 0x7f && c <= 0x9f)) { out.append(' '); continue; }
            if ((c >= '\u202a' && c <= '\u202e')
                    || (c >= '\u2066' && c <= '\u2069')
                    || c == '\u200e' || c == '\u200f' || c == '\u061c'
                    || (c >= '\u200b' && c <= '\u200d') || c == '\u00ad'
                    || (c >= '\ufe00' && c <= '\ufe0f')
                    || c == '\ufeff' || c == '\u2060') continue;
            out.append(c);
        }
        return out.toString();
    }

    static String cap(String s, int max) {
        if (s == null) return "";
        String clean = cleanDisplay(s);
        if (clean.length() <= max) return clean;
        int end = max;
 // Never split a surrogate pair at the cut.
        if (end > 0 && Character.isHighSurrogate(clean.charAt(end - 1))) end--;
        return clean.substring(0, end) + "…";
    }

    static int dp(Context c, int v) {
        return (int) (v * c.getResources().getDisplayMetrics().density + 0.5f);
    }

    static GradientDrawable rounded(int fill, int stroke, int radiusDp, Context c) {
        GradientDrawable d = new GradientDrawable();
        d.setColor(fill);
        d.setCornerRadius(dp(c, radiusDp));
        if (stroke != 0) d.setStroke(Math.max(1, dp(c, 1)), stroke);
        return d;
    }

    /** Hero gradient: deep violet into navy, diagonal. */
    static GradientDrawable heroGradient(Context c) {
        GradientDrawable d = new GradientDrawable(
                GradientDrawable.Orientation.TL_BR,
                new int[]{VIOLET_DEEP, CARD, BG2});
        d.setCornerRadius(dp(c, 24));
        d.setStroke(Math.max(1, dp(c, 1)), BORDER);
        return d;
    }

    static LinearLayout column(Context c) {
        LinearLayout l = new LinearLayout(c);
        l.setOrientation(LinearLayout.VERTICAL);
        l.setLayoutDirection(View.LAYOUT_DIRECTION_RTL);
        return l;
    }

    static LinearLayout row(Context c) {
        LinearLayout l = new LinearLayout(c);
        l.setOrientation(LinearLayout.HORIZONTAL);
        l.setLayoutDirection(View.LAYOUT_DIRECTION_RTL);
        l.setGravity(Gravity.CENTER_VERTICAL);
        return l;
    }

    /** Full-width card; parent screen supplies the 16dp side padding. */
    static LinearLayout card(Context c, String title) {
        LinearLayout card = column(c);
        card.setBackground(rounded(CARD, BORDER, 20, c));
        card.setPadding(dp(c, 16), dp(c, 16), dp(c, 16), dp(c, 16));
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        lp.setMargins(0, dp(c, 6), 0, dp(c, 6));
        card.setLayoutParams(lp);
        if (title != null) card.addView(sectionTitle(c, title));
        return card;
    }

    /** Inner list-item surface inside a card. */
    static LinearLayout itemCard(Context c) {
        LinearLayout item = column(c);
        item.setBackground(rounded(CARD2, BORDER, 16, c));
        item.setPadding(dp(c, 14), dp(c, 12), dp(c, 14), dp(c, 12));
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        lp.setMargins(0, dp(c, 4), 0, dp(c, 4));
        item.setLayoutParams(lp);
        return item;
    }

    static TextView sectionTitle(Context c, String text) {
        TextView t = new TextView(c);
        t.setText(cap(text, 300));
        t.setTextColor(TEXT);
        t.setTextSize(16);
        t.setTypeface(Typeface.DEFAULT_BOLD);
        t.setPadding(0, 0, 0, dp(c, 10));
        return t;
    }

    /** Kept for compatibility with older call sites. */
    static TextView title(Context c, String text) { return sectionTitle(c, text); }

    static TextView text(Context c, String s, int color, float size) {
        TextView t = new TextView(c);
        t.setText(cap(s, 2000));
        t.setTextColor(color);
        t.setTextSize(size);
        t.setLineSpacing(dp(c, 2), 1.15f);
        return t;
    }

    static TextView body(Context c, String s) { return text(c, s, TEXT, 15); }
    static TextView caption(Context c, String s) { return text(c, s, MUTED, 13); }
    static TextView faint(Context c, String s) { return text(c, s, FAINT, 12); }

    static TextView bold(Context c, String s, int color, float size) {
        TextView t = text(c, s, color, size);
        t.setTypeface(Typeface.DEFAULT_BOLD);
        return t;
    }

    /** Status pill: colored dot + label on a soft surface. */
    static LinearLayout pill(Context c, int dotColor, String label) {
        LinearLayout p = row(c);
        p.setBackground(rounded(CARD2, BORDER, 999, c));
        p.setPadding(dp(c, 10), dp(c, 5), dp(c, 10), dp(c, 5));
        View dot = new View(c);
        int d = dp(c, 8);
        LinearLayout.LayoutParams dlp = new LinearLayout.LayoutParams(d, d);
        dlp.setMarginEnd(dp(c, 6));
        dot.setLayoutParams(dlp);
        GradientDrawable dotBg = new GradientDrawable();
        dotBg.setShape(GradientDrawable.OVAL);
        dotBg.setColor(dotColor);
        dot.setBackground(dotBg);
        p.addView(dot);
        p.addView(bold(c, label, TEXT, 12));
        p.setLayoutParams(new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT));
        return p;
    }

    static Button button(Context c, String label, boolean primary) {
        Button b = new Button(c);
        b.setFilterTouchesWhenObscured(true);
        b.setText(cap(label, 120));
        b.setAllCaps(false);
        b.setTextSize(15);
        b.setTypeface(Typeface.DEFAULT_BOLD);
        b.setTextColor(primary ? ON_GOLD : TEXT);
        b.setBackground(rounded(primary ? GOLD : CARD2, primary ? 0 : BORDER, 14, c));
        b.setPadding(dp(c, 14), dp(c, 10), dp(c, 14), dp(c, 10));
        b.setMinHeight(dp(c, 48));
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        lp.setMargins(dp(c, 4), dp(c, 4), dp(c, 4), dp(c, 4));
        b.setLayoutParams(lp);
        return b;
    }

    static Button wideButton(Context c, String label, boolean primary) {
        Button b = button(c, label, primary);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        lp.setMargins(0, dp(c, 5), 0, dp(c, 5));
        b.setLayoutParams(lp);
        return b;
    }

    /** Equal-width action button for rows (weight 1). */
    static Button flexButton(Context c, String label, boolean primary) {
        Button b = button(c, label, primary);
        b.setTextSize(14);
        b.setPadding(dp(c, 6), dp(c, 10), dp(c, 6), dp(c, 10));
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
        lp.setMargins(dp(c, 3), dp(c, 4), dp(c, 3), dp(c, 4));
        b.setLayoutParams(lp);
        return b;
    }

    /** Small list action (copy/pin/delete...), still a real touch target. */
    static Button chip(Context c, String label) {
        Button b = button(c, label, false);
        b.setTextSize(13);
        b.setMinHeight(dp(c, 44));
        b.setPadding(dp(c, 6), dp(c, 6), dp(c, 6), dp(c, 6));
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
        lp.setMargins(dp(c, 3), dp(c, 6), dp(c, 3), dp(c, 2));
        b.setLayoutParams(lp);
        return b;
    }

    static EditText input(Context c, String hint) {
        EditText e = new EditText(c);
        e.setHint(cap(hint, 200));
        e.setHintTextColor(FAINT);
        e.setTextColor(TEXT);
        e.setTextSize(15);
        e.setBackground(rounded(BG2, BORDER, 14, c));
        e.setPadding(dp(c, 14), dp(c, 12), dp(c, 14), dp(c, 12));
        e.setMinHeight(dp(c, 52));
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        lp.setMargins(0, dp(c, 5), 0, dp(c, 5));
        e.setLayoutParams(lp);
        return e;
    }

    static View divider(Context c) {
        View v = new View(c);
        v.setBackgroundColor(BORDER);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, Math.max(1, dp(c, 1)));
        lp.setMargins(0, dp(c, 12), 0, dp(c, 12));
        v.setLayoutParams(lp);
        return v;
    }

    static View spacer(Context c, int heightDp) {
        View v = new View(c);
        v.setLayoutParams(new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, dp(c, heightDp)));
        return v;
    }

    /** Friendly empty state: icon, headline, one helpful line. */
    static LinearLayout emptyState(Context c, int iconRes, String headline, String hint) {
        LinearLayout box = column(c);
        box.setGravity(Gravity.CENTER_HORIZONTAL);
        box.setBackground(rounded(BG2, BORDER, 16, c));
        box.setPadding(dp(c, 16), dp(c, 20), dp(c, 16), dp(c, 20));
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        lp.setMargins(0, dp(c, 4), 0, dp(c, 4));
        box.setLayoutParams(lp);
        ImageView iv = new ImageView(c);
        int size = dp(c, 36);
        iv.setLayoutParams(new LinearLayout.LayoutParams(size, size));
        iv.setImageResource(iconRes);
        iv.setColorFilter(FAINT);
        box.addView(iv);
        TextView h = bold(c, headline, MUTED, 15);
        h.setGravity(Gravity.CENTER);
        h.setPadding(0, dp(c, 10), 0, dp(c, 4));
        box.addView(h);
        TextView t = caption(c, hint);
        t.setGravity(Gravity.CENTER);
        box.addView(t);
        return box;
    }

    static ImageView icon(Context c, int res, int sizeDp, int tint) {
        ImageView iv = new ImageView(c);
        int size = dp(c, sizeDp);
        iv.setLayoutParams(new LinearLayout.LayoutParams(size, size));
        iv.setImageResource(res);
        iv.setColorFilter(tint);
        return iv;
    }
}
