namespace DjnLink.Core;

/// <summary>
/// Where received files land (v0.5). Ziad's complaint was simple: files
/// arrive and he cannot find them. Everything from the phone now lands in
/// one visible folder on the Desktop — "Djn Link" — with Photos / Scans /
/// Sync subfolders, created automatically at startup.
///
/// Migration rule: a stored receive folder that still equals an old app
/// default (Downloads\DjnLink) is switched to the Desktop folder once. A
/// folder the user explicitly customized is respected and never moved.
/// </summary>
public static class StoragePaths
{
    public const string FolderName = "Djn Link";
    public const string PhotosSubfolder = "Photos";
    public const string ScansSubfolder = "Scans";
    public const string SyncSubfolder = "Sync";
    public const string SensitiveSubfolder = "Sensitive";

    /// <summary>The real Desktop, honoring OneDrive/redirected desktops.
    /// Falls back to ~/Desktop when the shell folder is unknown.</summary>
    public static string DesktopDirectory()
    {
        string desktop = Environment.GetFolderPath(
            Environment.SpecialFolder.DesktopDirectory);
        if (!string.IsNullOrWhiteSpace(desktop)) return desktop;
        string home = Environment.GetFolderPath(
            Environment.SpecialFolder.UserProfile);
        return Path.Combine(home, "Desktop");
    }

    public static string DefaultReceiveFolder() =>
        Path.Combine(DesktopDirectory(), FolderName);

    public static string PhotosFolder(string receiveFolder) =>
        Path.Combine(receiveFolder, PhotosSubfolder);

    public static string ScansFolder(string receiveFolder) =>
        Path.Combine(receiveFolder, ScansSubfolder);

    public static string DefaultSyncFolder(string receiveFolder) =>
        Path.Combine(receiveFolder, SyncSubfolder);

    /// <summary>Legacy sensitive-transfer folder. The feature was
    /// removed; this path helper stays only so the app can find/clean up
    /// arrivals from older versions. Nothing new is written there and
    /// the folder is no longer created.</summary>
    public static string SensitiveFolder(string receiveFolder) =>
        Path.Combine(receiveFolder, SensitiveSubfolder);

    /// <summary>Receive folders older versions defaulted to. A stored value
    /// equal to one of these was never a deliberate user choice (the old UI
    /// pre-filled it), so v0.5 may move it to the Desktop.</summary>
    public static IReadOnlyList<string> LegacyDefaultReceiveFolders()
    {
        string home = Environment.GetFolderPath(
            Environment.SpecialFolder.UserProfile);
        return new[]
        {
            Path.Combine(home, "Downloads", "DjnLink"),
            Path.Combine(home, "Downloads", "Djn Link"),
            Path.Combine(DesktopDirectory(), "DjnLink"),
        };
    }

    public static bool IsLegacyDefault(string? folder)
    {
        if (string.IsNullOrWhiteSpace(folder)) return true;
        string normalized = Normalize(folder);
        return LegacyDefaultReceiveFolders().Any(
            legacy => Normalize(legacy) == normalized);
    }

    /// <summary>
    /// One-time migration decision, pure for tests. Returns the receive
    /// folder to use: the Desktop default when the stored value is empty
    /// or an old default and the user never customized it; otherwise the
    /// stored folder unchanged.
    /// </summary>
    public static string MigrateReceiveFolder(
        string? storedFolder, bool userCustomized, string desktopDefault)
    {
        if (userCustomized && !string.IsNullOrWhiteSpace(storedFolder))
            return storedFolder.Trim();
        if (string.IsNullOrWhiteSpace(storedFolder) || IsLegacyDefault(storedFolder))
            return desktopDefault;
        // A non-default stored folder was typed/chosen by the user in an
        // older version (before the customized flag existed): respect it.
        return storedFolder.Trim();
    }

    /// <summary>Sync folder follows the receive folder unless the user
    /// explicitly chose a different sync location.</summary>
    public static string MigrateSyncFolder(
        string? storedSyncFolder, bool syncFolderChosen, string receiveFolder)
    {
        if (syncFolderChosen && !string.IsNullOrWhiteSpace(storedSyncFolder))
            return storedSyncFolder.Trim();
        return DefaultSyncFolder(receiveFolder);
    }

    /// <summary>Create the receive folder and every subfolder. Throws with
    /// the real OS error when the Desktop is not writable — callers must
    /// surface that, never pretend files have somewhere to land.</summary>
    public static void EnsureReceiveTree(string receiveFolder, string? syncFolder = null)
    {
        Directory.CreateDirectory(receiveFolder);
        foreach (string sub in new[]
                 {
                     PhotosFolder(receiveFolder), ScansFolder(receiveFolder),
                     string.IsNullOrWhiteSpace(syncFolder)
                         ? DefaultSyncFolder(receiveFolder) : syncFolder,
                 })
        {
            if (IsReparsePoint(sub))
                throw new IOException(
                    $"Refusing to use '{sub}': it is a link/junction, not a real folder");
            Directory.CreateDirectory(sub);
        }
    }

    /// <summary>True only when a probe file can really be written and
    /// deleted — existence alone proved nothing (read-only/redirected
    /// folders exist but reject every arrival).</summary>
    public static bool IsWritable(string folder, out string? error)
    {
        error = null;
        try
        {
            Directory.CreateDirectory(folder);
            string probe = Path.Combine(folder,
                ".djnlink-write-probe-" + Guid.NewGuid().ToString("N") + ".tmp");
            File.WriteAllText(probe, "djn-link");
            File.Delete(probe);
            return true;
        }
        catch (Exception ex)
        {
            error = ex.Message;
            return false;
        }
    }

    /// <summary>True when any existing component at or below
    /// <paramref name="root"/> on the way to <paramref name="candidate"/>
    /// (including the candidate itself) is a symlink/junction. Lexical
    /// confinement alone is not confinement: a pre-planted junction inside
    /// the receive/sync tree would redirect peer files anywhere writable
    /// (Startup, Documents). The root itself may legitimately be a
    /// redirected Desktop, so only components below it are checked.</summary>
    public static bool HasReparsePointBelow(string root, string candidate)
    {
        try
        {
            string rootFull = Path.GetFullPath(root)
                .TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
            string current = Path.GetFullPath(candidate);
            while (current.Length > rootFull.Length &&
                   current.StartsWith(rootFull, StringComparison.OrdinalIgnoreCase))
            {
                if ((File.Exists(current) || Directory.Exists(current)) &&
                    (File.GetAttributes(current) & FileAttributes.ReparsePoint) != 0)
                    return true;
                string? parent = Path.GetDirectoryName(current);
                if (parent is null || parent == current) break;
                current = parent;
            }
            return false;
        }
        catch
        {
            return true; // cannot prove confinement: refuse
        }
    }

    /// <summary>True when <paramref name="path"/> itself exists as a
    /// symlink/junction (used for the receive subfolders, whose parent the
    /// user chose but which must never silently redirect arrivals).</summary>
    public static bool IsReparsePoint(string path)
    {
        try
        {
            return (File.Exists(path) || Directory.Exists(path)) &&
                   (File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0;
        }
        catch { return true; }
    }

    private static string Normalize(string path)
    {
        try
        {
            return Path.GetFullPath(path.Trim())
                .TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar)
                .ToLowerInvariant();
        }
        catch
        {
            return path.Trim().ToLowerInvariant();
        }
    }
}
