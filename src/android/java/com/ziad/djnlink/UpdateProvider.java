package com.ziad.djnlink;

import android.content.ContentProvider;
import android.content.ContentValues;
import android.content.Context;
import android.database.Cursor;
import android.database.MatrixCursor;
import android.net.Uri;
import android.os.ParcelFileDescriptor;
import android.system.ErrnoException;
import android.system.Os;
import android.system.OsConstants;
import android.system.StructStat;
import android.provider.OpenableColumns;

import java.io.File;
import java.io.FileNotFoundException;
import java.nio.file.Files;
import java.util.List;
import java.util.regex.Pattern;

/**
 * Serves a downloaded update APK from cache/updates to the system
 * installer via a per-URI grant. Not exported.
 *
 * Only the exact file shape UpdateManager produces is ever served:
 * one URI segment named djn-link-<numeric version>.apk, a direct
 * (non-symlink) child of cache/updates. Any other *.apk that somehow
 * lands in the cache is not installable through this provider.
 */
public class UpdateProvider extends ContentProvider {
    static final String AUTHORITY = "com.ziad.djnlink.update";
    private static final Pattern APK_NAME =
            Pattern.compile("djn-link-[0-9]+(\\.[0-9]+){1,3}\\.apk");

    static Uri uriFor(String fileName) {
        return new Uri.Builder().scheme("content").authority(AUTHORITY)
                .appendPath(fileName).build();
    }

    private File resolve(Uri uri) throws FileNotFoundException {
        Context ctx = getContext();
        if (ctx == null || uri == null
                || !AUTHORITY.equals(uri.getAuthority())) {
            throw new FileNotFoundException("gone");
        }
        List<String> segments = uri.getPathSegments();
        if (segments == null || segments.size() != 1) {
            throw new FileNotFoundException("bad name");
        }
        String name = segments.get(0);
        if (name == null || !APK_NAME.matcher(name).matches()) {
            throw new FileNotFoundException("bad name");
        }
        File dir = new File(ctx.getCacheDir(), "updates");
        File f = new File(dir, name);
        try {
 // The dir itself must be cache/updates, not a symlink
 // redirecting the whole grant elsewhere.
            String expectedDir = new File(ctx.getCacheDir()
                    .getCanonicalPath(), "updates").getPath();
            File parent = f.getCanonicalFile().getParentFile();
            if (parent == null || !expectedDir.equals(dir.getCanonicalPath())
                    || Files.isSymbolicLink(dir.toPath())
                    || !expectedDir.equals(parent.getPath())) {
                throw new FileNotFoundException("outside updates dir");
            }
            if (Files.isSymbolicLink(f.toPath())) {
                throw new FileNotFoundException("symlink refused");
            }
        } catch (FileNotFoundException e) {
            throw e;
        } catch (Exception e) {
            throw new FileNotFoundException("unreadable");
        }
        if (!f.isFile()) throw new FileNotFoundException("gone");
        return f;
    }

    @Override public boolean onCreate() { return true; }

    @Override public ParcelFileDescriptor openFile(Uri uri, String mode)
            throws FileNotFoundException {
        if (mode != null && !mode.equals("r") && !mode.equals("rt")) {
            throw new FileNotFoundException("read only");
        }
        File f = resolve(uri);
        try {
 // O_NOFOLLOW closes the resolve->open symlink-swap race:
 // the descriptor we hand out is the regular file we checked,
 // never a link target swapped in afterwards.
            java.io.FileDescriptor fd = Os.open(f.getAbsolutePath(),
                    OsConstants.O_RDONLY | OsConstants.O_NOFOLLOW, 0);
            try {
                StructStat st = Os.fstat(fd);
                if (!OsConstants.S_ISREG(st.st_mode)
                        || st.st_size <= 0
                        || st.st_size > 100L * 1024 * 1024) {
                    Os.close(fd);
                    throw new FileNotFoundException("bad apk");
                }
            } catch (ErrnoException e) {
                try { Os.close(fd); } catch (Exception ignored) {}
                throw new FileNotFoundException("unreadable");
            }
            ParcelFileDescriptor pfd = ParcelFileDescriptor.dup(fd);
            Os.close(fd);
            return pfd;
        } catch (FileNotFoundException e) {
            throw e;
        } catch (Exception e) {
            throw new FileNotFoundException("unreadable");
        }
    }

    @Override public Cursor query(Uri uri, String[] projection, String selection,
                                  String[] selectionArgs, String sortOrder) {
 // Whitelist + cap: a caller-supplied projection must not make
 // us allocate an unbounded cursor row.
        String[] cols = new String[]{
                OpenableColumns.DISPLAY_NAME, OpenableColumns.SIZE};
        if (projection != null && projection.length > 0) {
            java.util.List<String> wanted = new java.util.ArrayList<>();
            for (String col : projection) {
                if ((OpenableColumns.DISPLAY_NAME.equals(col)
                        || OpenableColumns.SIZE.equals(col))
                        && !wanted.contains(col)) {
                    wanted.add(col);
                }
            }
            if (!wanted.isEmpty()) {
                cols = wanted.toArray(new String[0]);
            }
        }
        MatrixCursor c = new MatrixCursor(cols);
        try {
            File f = resolve(uri);
            Object[] row = new Object[cols.length];
            for (int i = 0; i < cols.length; i++) {
                if (OpenableColumns.DISPLAY_NAME.equals(cols[i])) row[i] = f.getName();
                else if (OpenableColumns.SIZE.equals(cols[i])) row[i] = f.length();
                else row[i] = null;
            }
            c.addRow(row);
        } catch (Exception ignored) {
 // Empty cursor: do not leak existence/size of refused names.
        }
        return c;
    }

    @Override public String getType(Uri uri) {
 // Only a resolvable update APK claims the package MIME type;
 // anything else must not be sniffed/treated as installable.
        try {
            resolve(uri);
            return "application/vnd.android.package-archive";
        } catch (Exception e) {
            return "application/octet-stream";
        }
    }

    @Override public Uri insert(Uri uri, ContentValues values) { return null; }
    @Override public int delete(Uri uri, String s, String[] a) { return 0; }
    @Override public int update(Uri uri, ContentValues v, String s, String[] a) { return 0; }
}
