using System.IO;
using System.Runtime.InteropServices;
using System.Text.Json;
using DjnLink.Core;
using Microsoft.Win32;

namespace DjnLink.App;

/// <summary>DPAPI wrap for the identity private key at rest (current user).</summary>
public static class Dpapi
{
    [StructLayout(LayoutKind.Sequential)]
    private struct DataBlob
    {
        public int cbData;
        public IntPtr pbData;
    }

    [DllImport("crypt32.dll", SetLastError = true)]
    private static extern bool CryptProtectData(ref DataBlob plain, string? description,
        IntPtr entropy, IntPtr reserved, IntPtr prompt, int flags, ref DataBlob cipher);

    [DllImport("crypt32.dll", SetLastError = true)]
    private static extern bool CryptUnprotectData(ref DataBlob cipher, IntPtr description,
        IntPtr entropy, IntPtr reserved, IntPtr prompt, int flags, ref DataBlob plain);

    [DllImport("kernel32.dll")]
    private static extern IntPtr LocalFree(IntPtr handle);

    private const int CryptProtectUiForbidden = 0x1;

    public static byte[] Protect(byte[] plain) => Transform(plain, protect: true);
    public static byte[] Unprotect(byte[] cipher) => Transform(cipher, protect: false);

    private static byte[] Transform(byte[] input, bool protect)
    {
        var inBlob = new DataBlob
        {
            cbData = input.Length,
            pbData = Marshal.AllocHGlobal(input.Length),
        };
        Marshal.Copy(input, 0, inBlob.pbData, input.Length);
        var outBlob = new DataBlob();
        try
        {
            bool ok = protect
                ? CryptProtectData(ref inBlob, "DjnLink identity", IntPtr.Zero, IntPtr.Zero,
                    IntPtr.Zero, CryptProtectUiForbidden, ref outBlob)
                : CryptUnprotectData(ref inBlob, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero,
                    IntPtr.Zero, CryptProtectUiForbidden, ref outBlob);
            if (!ok) throw new InvalidOperationException(
                $"DPAPI {(protect ? "protect" : "unprotect")} failed: {Marshal.GetLastWin32Error()}");
            var result = new byte[outBlob.cbData];
            Marshal.Copy(outBlob.pbData, result, 0, result.Length);
            return result;
        }
        finally
        {
            if (inBlob.pbData != IntPtr.Zero)
            {
                for (int i = 0; i < input.Length; i++)
                    Marshal.WriteByte(inBlob.pbData, i, 0);
                Marshal.FreeHGlobal(inBlob.pbData);
            }
            if (outBlob.pbData != IntPtr.Zero)
            {
                for (int i = 0; i < outBlob.cbData; i++)
                    Marshal.WriteByte(outBlob.pbData, i, 0);
                LocalFree(outBlob.pbData);
            }
        }
    }
}

public sealed class AppSettings
{
    public string DeviceName { get; set; } = Environment.MachineName;
    // v0.5: Desktop\Djn Link, created at startup, so received files are
    // impossible to lose. Old Downloads defaults migrate once (below);
    // a folder the user explicitly customized is respected.
    public string ReceiveFolder { get; set; } = StoragePaths.DefaultReceiveFolder();
    public bool ReceiveFolderCustomized { get; set; }
    public bool ReceiveFolderMigratedNoticeShown { get; set; }
    public double SizeCapGb { get; set; } = 4;
    public bool Arabic { get; set; } = true;
    public bool ClipboardSync { get; set; } = true;
    public bool StartWithWindows { get; set; }
    // v0.2
    public bool QuietMode { get; set; }
    public bool RemoteInputEnabled { get; set; } = true;
    public bool ExplorerContextMenu { get; set; }
    public List<string> MutedNotificationPackages { get; set; } = new();
    // Security center. Laptop camera from the phone ALWAYS asks on the
    // PC (no no-prompt opt-in exists).
    public bool NotificationPopupsEnabled { get; set; } = true;
    // v0.4 feature activation. Safe features default ON (popups, remote,
    // clipboard above); system-touching ones (startup, Explorer verb,
    // firewall) are one click in the activation checklist rather than
    // silently applied on upgrade. Manual-sync files land in the Sync
    // subfolder of the receive folder (derived, not a setting).
    public bool AutoConnectTrusted { get; set; } = true;
    public bool ActivationChecklistSeen { get; set; }
    // v0.5 in-app update (throttled check + cached latest release)
    public DateTimeOffset LastUpdateCheckUtc { get; set; } = DateTimeOffset.MinValue;
    public string CachedUpdateVersion { get; set; } = "";
    public string CachedUpdateUrl { get; set; } = "";
    public long CachedUpdateSize { get; set; }
    public string UpdateBannerDismissedVersion { get; set; } = "";

    // Local, not Roaming: identity/shelf/settings must not roam to domain
    // servers. One-time migration copies the old Roaming folder across.
    public static string DataDir
    {
        get
        {
            string local = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                "DjnLink");
            try
            {
                string roaming = Path.Combine(
                    Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData),
                    "DjnLink");
                if (!Directory.Exists(local) && Directory.Exists(roaming))
                {
                    Directory.CreateDirectory(local);
                    foreach (string file in Directory.GetFiles(roaming))
                        File.Copy(file, Path.Combine(local, Path.GetFileName(file)),
                            overwrite: false);
                }
            }
            catch { /* migration is best-effort; fresh local dir still works */ }
            return local;
        }
    }

    private static string FilePath => Path.Combine(DataDir, "settings.json");

    public static AppSettings Load()
    {
        AppSettings settings;
        bool corrupt = false;
        try
        {
            settings = File.Exists(FilePath)
                ? JsonSerializer.Deserialize<AppSettings>(ReadCapped(FilePath)) ?? new()
                : new AppSettings();
        }
        catch
        {
            corrupt = true;
            settings = TryLoadBackup() ?? new AppSettings();
            if (TryLoadBackup() is null)
            {
                // Fail closed: a truncated/tampered settings file must not
                // silently re-enable clipboard/remote/auto-connect.
                settings.ClipboardSync = false;
                settings.RemoteInputEnabled = false;
                settings.AutoConnectTrusted = false;
                settings.NotificationPopupsEnabled = false;
            }
        }
        settings.Sanitize();
        settings.MigrateReceiveFolders();
        if (corrupt) { try { settings.Save(); } catch { } }
        return settings;
    }

    private static AppSettings? TryLoadBackup()
    {
        try
        {
            string backup = FilePath + ".bak";
            return File.Exists(backup)
                ? JsonSerializer.Deserialize<AppSettings>(ReadCapped(backup))
                : null;
        }
        catch { return null; }
    }

    private static string ReadCapped(string path)
    {
        var info = new FileInfo(path);
        if (info.Length > 1024 * 1024)
            throw new InvalidOperationException("settings file too large");
        return File.ReadAllText(path);
    }

    /// <summary>Null/range/path validation for anything JSON can hand us.
    /// A tampered settings file must never crash startup or smuggle an
    /// update URL / relative receive folder / unbounded rule list.</summary>
    private void Sanitize()
    {
        DeviceName = Clean(DeviceName, 80, Environment.MachineName);
        ReceiveFolder = AbsoluteOrDefault(ReceiveFolder,
            StoragePaths.DefaultReceiveFolder());
        if (!double.IsFinite(SizeCapGb) || SizeCapGb <= 0) SizeCapGb = 4;
        SizeCapGb = Math.Clamp(SizeCapGb, 0.1, 64);
        MutedNotificationPackages = (MutedNotificationPackages ?? new())
            .Where(x => !string.IsNullOrWhiteSpace(x) && x.Length <= 256)
            .Distinct().Take(200).ToList();
        CachedUpdateVersion = Clean(CachedUpdateVersion, 32, "");
        CachedUpdateUrl = CachedUpdateUrl ?? "";
        if (!UpdateLogic.IsOfficialDownloadUrl(CachedUpdateUrl,
                "v" + CachedUpdateVersion) ||
            CachedUpdateSize <= 0 || CachedUpdateSize > UpdateLogic.MaxUpdateBytes)
        {
            CachedUpdateVersion = "";
            CachedUpdateUrl = "";
            CachedUpdateSize = 0;
        }
        UpdateBannerDismissedVersion = Clean(UpdateBannerDismissedVersion, 32, "");
        // A tampered future timestamp must not suppress update checks.
        if (LastUpdateCheckUtc > DateTimeOffset.UtcNow)
            LastUpdateCheckUtc = DateTimeOffset.MinValue;
    }

    private static string Clean(string? value, int max, string fallback)
    {
        string clean = new string((value ?? "")
            .Where(c => !char.IsControl(c)).Take(max).ToArray()).Trim();
        return clean.Length > 0 ? clean : fallback;
    }

    private static string AbsoluteOrDefault(string? path, string fallback)
    {
        try
        {
            if (string.IsNullOrWhiteSpace(path) || !Path.IsPathFullyQualified(path.Trim()))
                return fallback;
            string full = Path.GetFullPath(path.Trim());
            // Reject UNC/device paths (SMB auth leak + received files on a
            // network share) and persistence/system locations (Startup,
            // Windows): a tampered settings file must not turn phone
            // receives into logon persistence.
            if (full.StartsWith("\\\\") || full.StartsWith("//") ||
                full.StartsWith("/\\") || full.StartsWith("\\/"))
                return fallback;
            // 8.3 short names and trailing-dot segments can alias Startup/
            // system folders past lexical checks.
            foreach (string segment in full.Split('\\', '/'))
                if (segment.Contains('~') ||
                    segment.EndsWith('.') || segment.EndsWith(' '))
                    return fallback;
            // App state / profile roots: receiving must never be able to
            // overwrite settings/trusted/identity or roam the profile.
            foreach (string blocked in new[]
                     {
                         DataDir,
                         Environment.GetFolderPath(
                             Environment.SpecialFolder.ApplicationData),
                         Environment.GetFolderPath(
                             Environment.SpecialFolder.LocalApplicationData),
                     })
            {
                if (blocked.Length > 0 &&
                    (full.Equals(blocked, StringComparison.OrdinalIgnoreCase) ||
                     full.StartsWith(blocked.TrimEnd('\\') + "\\",
                         StringComparison.OrdinalIgnoreCase) ||
                     blocked.StartsWith(full.TrimEnd('\\') + "\\",
                         StringComparison.OrdinalIgnoreCase)))
                    return fallback;
            }
            string home = Environment.GetFolderPath(
                Environment.SpecialFolder.UserProfile);
            if (home.Length > 0 &&
                full.Equals(home, StringComparison.OrdinalIgnoreCase))
                return fallback;
            foreach (var folder in new[]
                     {
                         Environment.SpecialFolder.Startup,
                         Environment.SpecialFolder.CommonStartup,
                         Environment.SpecialFolder.Windows,
                         Environment.SpecialFolder.System,
                         Environment.SpecialFolder.SystemX86,
                     })
            {
                string special = Environment.GetFolderPath(folder);
                if (special.Length > 0 &&
                    (full.Equals(special, StringComparison.OrdinalIgnoreCase) ||
                     full.StartsWith(special.TrimEnd('\\') + "\\",
                         StringComparison.OrdinalIgnoreCase)))
                    return fallback;
            }
            return full;
        }
        catch { return fallback; }
    }

    /// <summary>One-time v0.5 migration: the old app-default receive
    /// folder moves to Desktop\Djn Link; an explicitly customized folder
    /// stays exactly where the user put it.</summary>
    private void MigrateReceiveFolders()
    {
        string before = ReceiveFolder;
        ReceiveFolder = StoragePaths.MigrateReceiveFolder(
            ReceiveFolder, ReceiveFolderCustomized,
            StoragePaths.DefaultReceiveFolder());
        if (!string.Equals(before, ReceiveFolder, StringComparison.OrdinalIgnoreCase))
        {
            ReceiveFolderMigratedNoticeShown = false;
            try { Save(); } catch { /* notice still shows this run */ }
        }
    }

    public void Save()
    {
        Sanitize();
        Directory.CreateDirectory(DataDir);
        string tmp = FilePath + "." + Guid.NewGuid().ToString("N") + ".tmp";
        try
        {
            File.WriteAllText(tmp,
                JsonSerializer.Serialize(this, new JsonSerializerOptions { WriteIndented = true }));
            if (File.Exists(FilePath))
            {
                try
                {
                    string bak = FilePath + ".bak";
                    // Never follow a pre-planted .bak symlink.
                    if (File.Exists(bak) &&
                        (File.GetAttributes(bak) & FileAttributes.ReparsePoint) != 0)
                        File.Delete(bak);
                    File.Copy(FilePath, bak, overwrite: true);
                }
                catch { /* backup is best-effort */ }
            }
            File.Move(tmp, FilePath, overwrite: true);
        }
        finally { try { File.Delete(tmp); } catch { } }
    }

    /// <summary>True when the HKCU Run entry exists and points at this exe.</summary>
    public bool IsStartWithWindowsRegistered()
    {
        try
        {
            using var key = Registry.CurrentUser.OpenSubKey(
                @"Software\Microsoft\Windows\CurrentVersion\Run");
            string? value = key?.GetValue("DjnLink") as string;
            if (string.IsNullOrWhiteSpace(value)) return false;
            string? exe = Environment.ProcessPath;
            return exe is not null &&
                   string.Equals(value.Trim(), $"\"{exe}\"",
                       StringComparison.OrdinalIgnoreCase);
        }
        catch { return false; }
    }

    public void ApplyStartWithWindows()
    {
        using var key = Registry.CurrentUser.CreateSubKey(
            @"Software\Microsoft\Windows\CurrentVersion\Run");
        if (key is null)
            throw new InvalidOperationException(
                "Could not open the HKCU Run key for start-with-Windows");
        if (StartWithWindows)
        {
            string exe = Environment.ProcessPath
                ?? throw new InvalidOperationException(
                    "Cannot locate the app executable for start-with-Windows");
            key.SetValue("DjnLink", $"\"{exe}\"");
        }
        else
            key.DeleteValue("DjnLink", throwOnMissingValue: false);
    }
}
