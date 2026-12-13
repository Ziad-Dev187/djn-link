using System.Security.Cryptography;

namespace DjnLink.Core;

public static class FileNames
{
    private static readonly char[] Invalid = Path.GetInvalidFileNameChars()
        .Concat(new[] { '/', '\\', ':', '*', '?', '"', '<', '>', '|' }).Distinct().ToArray();

    private static readonly HashSet<string> Reserved = new(StringComparer.OrdinalIgnoreCase)
    {
        "CON", "PRN", "AUX", "NUL",
        "COM0", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
        "LPT0", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
        "COM\u00B9", "COM\u00B2", "COM\u00B3", "LPT\u00B9", "LPT\u00B2", "LPT\u00B3",
        "CONIN$", "CONOUT$", "$CON", "$PRN", "$AUX", "$NUL", "$CLOCK$", "CLOCK$",
    };

    /// <summary>
    /// Reduce any incoming name to a safe basename: strip directories
    /// (both separators, traversal, drive letters), invalid chars, trailing
    /// dots/spaces, and Windows reserved device names. Never returns empty,
    /// "." or "..".
    /// </summary>
    public static string Sanitize(string? name)
    {
        if (string.IsNullOrWhiteSpace(name)) return "file";
        var s = name.Replace('\\', '/');
        int slash = s.LastIndexOf('/');
        if (slash >= 0) s = s[(slash + 1)..];
        s = s.Trim();
        // Strip bidi/zero-width controls: "photo\u202Egpj.exe" must not
        // display as "photoexe.jpg" in arrival toasts or Explorer.
        s = new string(s.Where(c => !char.IsControl(c) &&
            c is not ('\u200B' or '\u200C' or '\u200D' or '\u200E' or '\u200F' or
                      '\u202A' or '\u202B' or '\u202C' or '\u202D' or '\u202E' or
                      '\u2066' or '\u2067' or '\u2068' or '\u2069' or '\uFEFF')).ToArray());
        foreach (var c in Invalid) s = s.Replace(c, '_');
        s = s.TrimEnd('.', ' ');
        if (s is "" or "." or "..") return "file";
        var stem = Path.GetFileNameWithoutExtension(s).TrimEnd('.', ' ');
        if (Reserved.Contains(stem)) s = "_" + s;
        if (s.Length > 180)
        {
            var ext = Path.GetExtension(s);
            if (ext.Length > 32) ext = ext[..32];
            s = s[..(180 - ext.Length)] + ext;
        }
        s = s.TrimEnd('.', ' ');
        if (s is "" or "." or "..") return "file";
        return s;
    }

    private static readonly HashSet<string> DangerousExtensions =
        new(StringComparer.OrdinalIgnoreCase)
        {
            ".exe", ".com", ".scr", ".bat", ".cmd", ".ps1", ".vbs", ".vbe",
            ".js", ".jse", ".wsf", ".wsh", ".msi", ".msp", ".jar", ".hta",
            ".lnk", ".url", ".reg", ".cpl", ".dll", ".sys", ".ocx", ".gadget",
            ".application", ".appref-ms", ".xbap", ".xaml", ".scf", ".inf",
            ".pif", ".msh", ".msh1", ".msh2", ".psc1", ".psc2", ".sct",
            ".msix", ".appx", ".msixbundle", ".appxbundle", ".chm", ".iso",
            ".img", ".docm", ".xlsm", ".pptm", ".dotm", ".xltm", ".potm",
            ".ade", ".adp", ".cpl", ".diagcab", ".diagcfg", ".diagpack",
            ".msc", ".html", ".htm", ".svg", ".mht", ".mhtml", ".xml", ".xsl",
            ".theme", ".themepack", ".deskthemepack", ".library-ms",
            ".searchconnector-ms", ".search-ms", ".settingcontent-ms",
            ".msrcincident", ".website", ".jnlp", ".py", ".pyw", ".rb", ".pl",
            ".sh", ".sln", ".csproj", ".vcxproj", ".props", ".targets",
            ".vhd", ".vhdx", ".wim", ".cab", ".msu", ".mst", ".accde", ".mde",
            ".xps", ".appinstaller", ".ws", ".wsc", ".zip", ".rar", ".7z",
            ".doc", ".xls", ".ppt", ".rtf", ".epub", ".ani", ".cur",
            ".xll", ".wll", ".docb", ".xlam", ".ppam", ".sldm", ".vsdm",
            ".one", ".iqy", ".dqy", ".rqy", ".slk", ".ops", ".vsto", ".xap",
            ".mof", ".nsh", ".ins", ".isp", ".uue", ".vxd", ".apk", ".ppkg",
            ".cer", ".crt", ".p7b", ".p12", ".pfx", ".deploy", ".clickonce",
            ".bgi", ".sfx", ".kext", ".dmg", ".pkg", ".deb", ".rpm",
            ".com", ".pif", ".gadget", ".msi", ".msp", ".mst", ".cpl",
            ".rdp", ".docx", ".xlsx", ".pptx", ".xlsb", ".xla", ".ppa",
            ".pps", ".ppsx", ".ppsm", ".dot", ".pot", ".xlt", ".vsdx",
            ".accdb", ".pub", ".oqy", ".csv", ".pdf", ".psm1", ".psd1",
            ".ps1xml", ".cdxml", ".csx", ".fsx", ".xoml", ".xslt",
            ".xhtml", ".htc", ".manifest", ".air", ".swf", ".ipa", ".tar",
            ".tgz", ".gz", ".bz2", ".xz", ".zst", ".vmdk", ".ova", ".shb",
            ".shs", ".rgs", ".mshxml", ".fsproj", ".vbproj", ".wixproj",
            ".config", ".nuspec", ".runsettings", ".lnk", ".url",
        };

    private static readonly HashSet<string> DangerousBasenames =
        new(StringComparer.OrdinalIgnoreCase)
        { "desktop.ini", ".gitattributes", ".gitmodules", ".gitconfig",
          ".npmrc", ".env", "autorun.inf", "thumbs.db" };

    private static readonly HashSet<string> ImageExtensions =
        new(StringComparer.OrdinalIgnoreCase)
        { ".jpg", ".jpeg", ".png", ".gif", ".webp", ".bmp", ".heic",
          ".heif", ".tif", ".tiff", ".avif" };

    /// <summary>Auto-accepted kinds are allowlisted by extension: a
    /// photo/scan/clipboard image must actually look like an image.</summary>
    private static readonly HashSet<string> SyncDocumentExtensions =
        new(StringComparer.OrdinalIgnoreCase)
        { ".docx", ".xlsx", ".pptx", ".pdf", ".csv", ".rtf", ".doc",
          ".xls", ".ppt", ".txt", ".md", ".odt", ".ods", ".odp" };

    /// <summary>Sync is manifest-bound backup: documents may sync (MOTW +
    /// open-warning still apply), executable/active content may not.</summary>
    public static bool IsDangerousForSync(string? name)
    {
        if (name is null) return false;
        string clean = Sanitize(name);
        if (DangerousBasenames.Contains(clean)) return true;
        return IsDangerous(name) &&
               !SyncDocumentExtensions.Contains(Path.GetExtension(clean));
    }

    public static bool IsAutoAcceptableImage(string? name) =>
        name is not null &&
        ImageExtensions.Contains(Path.GetExtension(Sanitize(name))) &&
        !IsDangerous(name);

    /// <summary>Executable/script/shortcut payloads. They are never opened
    /// automatically; auto-accepted kinds (photo/scan/sync) refuse them,
    /// and every other arrival/open path must warn first.</summary>
    public static bool IsDangerous(string? name)
    {
        if (string.IsNullOrWhiteSpace(name)) return false;
        string clean = Sanitize(name);
        if (DangerousBasenames.Contains(clean)) return true;
        if (DangerousExtensions.Contains(Path.GetExtension(clean))) return true;
        // Double extensions ("photo.jpg.exe" is caught above; also catch a
        // dangerous middle extension hidden by a benign final one).
        var parts = clean.Split('.', StringSplitOptions.RemoveEmptyEntries);
        return parts.Skip(1).Any(p => DangerousExtensions.Contains("." + p));
    }

    /// <summary>Unique path inside <paramref name="folder"/> for a sanitized name.</summary>
    public static string UniquePath(string folder, string sanitizedName)
    {
        var candidate = Path.Combine(folder, sanitizedName);
        if (IsFree(candidate)) return candidate;
        var stem = Path.GetFileNameWithoutExtension(sanitizedName);
        var ext = Path.GetExtension(sanitizedName);
        for (int i = 1; ; i++)
        {
            candidate = Path.Combine(folder, $"{stem} ({i}){ext}");
            if (IsFree(candidate)) return candidate;
        }
    }

    // A broken symlink/junction reports Exists=false on both checks yet
    // writing to it follows the link out of the receive folder.
    private static bool IsFree(string path) =>
        !File.Exists(path) && !Directory.Exists(path) &&
        new FileInfo(path).LinkTarget is null &&
        new DirectoryInfo(path).LinkTarget is null;

    public static async Task<string> Sha256HexAsync(string path, CancellationToken ct = default)
    {
        await using var fs = File.OpenRead(path);
        var hash = await SHA256.HashDataAsync(fs, ct).ConfigureAwait(false);
        return Convert.ToHexString(hash).ToLowerInvariant();
    }
}
