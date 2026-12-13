package com.ziad.djnlink;

import android.content.ContentUris;
import android.content.Context;
import android.database.Cursor;
import android.graphics.Bitmap;
import android.graphics.BitmapFactory;
import android.net.Uri;
import android.os.Build;
import android.provider.MediaStore;
import android.util.Size;

import java.io.InputStream;
import java.util.ArrayList;
import java.util.List;

/** Local recent-photos strip via MediaStore. Thumbnails are shown
 *  on this phone only; tapping one sends that photo explicitly.
 *  (PC pull of the gallery was removed in round 3.) */
final class Photos {
    static final class Item {
        long id;
        String name;
        Uri uri;
        Bitmap thumb;
    }

    private static final int MAX_ITEMS = 60;
    private static final int THUMB_PX = 192;

    private Photos() {}

    static synchronized List<Item> recent(Context ctx, int limit, boolean withThumbs) {
        List<Item> out = new ArrayList<>();
        if (ctx == null || limit <= 0) return out;
        int cap = Math.min(limit, MAX_ITEMS);
        Uri collection = MediaStore.Images.Media.EXTERNAL_CONTENT_URI;
        String[] proj = {MediaStore.Images.Media._ID, MediaStore.Images.Media.DISPLAY_NAME};
        try (Cursor c = ctx.getContentResolver().query(collection, proj, null, null,
                MediaStore.Images.Media.DATE_ADDED + " DESC, "
                        + MediaStore.Images.Media._ID + " DESC")) {
            if (c == null) return out;
            int idCol = c.getColumnIndex(MediaStore.Images.Media._ID);
            int nameCol = c.getColumnIndex(MediaStore.Images.Media.DISPLAY_NAME);
            if (idCol < 0) return out;
            java.util.Set<Long> seenIds = new java.util.HashSet<>();
            while (out.size() < cap && c.moveToNext()) {
                long id = c.getLong(idCol);
                if (id <= 0 || !seenIds.add(id)) continue;
                Item it = new Item();
                it.id = id;
 // Provider-controlled name: cap + strip controls/bidi
 // before it reaches UI or the peer.
                it.name = nameCol >= 0 ? safeName(c.getString(nameCol)) : null;
                it.uri = ContentUris.withAppendedId(collection, it.id);
                if (withThumbs) it.thumb = thumbnail(ctx, it);
                out.add(it);
            }
        } catch (Exception ignored) {
 // No permission / provider gone: empty, honest, no crash.
 // Keep whatever was already collected.
        }
        return out;
    }

    /** A provider may ignore the requested thumbnail size and hand back
     *  a full-resolution bitmap; never keep anything larger than a
     *  thumbnail, whatever the source claims. */
    private static Bitmap capThumb(Bitmap b) {
        if (b == null) return null;
        int w = b.getWidth(), h = b.getHeight();
        if (w <= 0 || h <= 0) {
            try { b.recycle(); } catch (Exception ignored) {}
            return null;
        }
        int max = THUMB_PX * 2;
        if (w <= max && h <= max) return b;
        float scale = Math.min((float) max / w, (float) max / h);
        try {
            Bitmap scaled = Bitmap.createScaledBitmap(b,
                    Math.max(1, Math.round(w * scale)),
                    Math.max(1, Math.round(h * scale)), true);
            if (scaled != b) {
                try { b.recycle(); } catch (Exception ignored) {}
            }
            return scaled;
        } catch (Exception | OutOfMemoryError e) {
            try { b.recycle(); } catch (Exception ignored) {}
            return null;
        }
    }

    static Bitmap thumbnail(Context ctx, Item it) {
        if (ctx == null || it == null || it.uri == null) return null;
        try {
            if (Build.VERSION.SDK_INT >= 29) {
                Bitmap b = ctx.getContentResolver()
                        .loadThumbnail(it.uri, new Size(THUMB_PX, THUMB_PX), null);
                if (b != null) return capThumb(b);
            } else {
                Bitmap b = MediaStore.Images.Thumbnails.getThumbnail(
                        ctx.getContentResolver(), it.id,
                        MediaStore.Images.Thumbnails.MINI_KIND, null);
                if (b != null) return capThumb(b);
            }
        } catch (Exception | OutOfMemoryError ignored) {}
 // Fallback: bounds first, then a downsampled decode. A fixed
 // inSampleSize=8 on a huge photo still allocates a giant bitmap.
        int sample = 1;
        try (InputStream in = ctx.getContentResolver().openInputStream(it.uri)) {
            if (in == null) return null;
            BitmapFactory.Options bounds = new BitmapFactory.Options();
            bounds.inJustDecodeBounds = true;
            BitmapFactory.decodeStream(in, null, bounds);
            int w = bounds.outWidth, h = bounds.outHeight;
            if (w <= 0 || h <= 0 || w > 20000 || h > 20000
                    || (long) w * h > 50_000_000L) return null;
 // Sample by the LARGER dimension and total pixels: the old
 // both-dimensions rule decoded a 100000x100 panorama at
 // sample=1 (aspect-ratio allocation bomb).
            while ((w / (sample * 2) >= THUMB_PX
                    || h / (sample * 2) >= THUMB_PX
                    || (long) (w / sample) * (h / sample) > 1024L * 1024)
                    && sample < 65536) {
                sample *= 2;
            }
        } catch (Exception e) {
            return null;
        }
        try (InputStream in = ctx.getContentResolver().openInputStream(it.uri)) {
            if (in == null) return null;
            BitmapFactory.Options o = new BitmapFactory.Options();
            o.inSampleSize = sample;
            return capThumb(BitmapFactory.decodeStream(in, null, o));
        } catch (Exception | OutOfMemoryError e) {
            return null;
        }
    }

    /** Display name only: no path separators or control characters ever
     *  reach the peer (it may use the name as a file name). */
    private static String safeName(String name) {
        if (name == null || name.trim().isEmpty()) return "photo.jpg";
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < name.length() && sb.length() < 255; i++) {
            char c = name.charAt(i);
 // Separators, ADS/reserved chars, controls and bidi/format
 // (RLO extension spoofing on the receiver) become '_'.
            if (c == '/' || c == '\\' || c < 0x20 || c == 0x7f
                    || c == ':' || c == '*' || c == '?' || c == '"'
                    || c == '<' || c == '>' || c == '|'
                    || (c >= 0x200b && c <= 0x200f)
                    || (c >= 0x2028 && c <= 0x202e)
                    || (c >= 0x2066 && c <= 0x2069)
                    || c == 0xfeff || c == 0x061c) {
                sb.append('_');
            } else sb.append(c);
        }
        String s = sb.toString().trim();
        while (s.endsWith(".") || s.endsWith(" ")) {
            s = s.substring(0, s.length() - 1);
        }
        while (s.startsWith(".")) s = s.substring(1);
        if (s.isEmpty()) return "photo.jpg";
        String base = s;
        int dot = base.indexOf('.');
        if (dot > 0) base = base.substring(0, dot);
        String upper = base.toUpperCase(java.util.Locale.US);
        if (upper.equals("CON") || upper.equals("PRN") || upper.equals("AUX")
                || upper.equals("NUL") || upper.matches("COM[1-9]")
                || upper.matches("LPT[1-9]")) {
            s = "_" + s;
        }
        return s;
    }

}
