namespace DjnLink.Core;

/// <summary>One file in a sync_manifest. Path is relative to the sync folder;
/// Modified is Unix time (seconds or milliseconds, normalized on read).</summary>
public sealed record SyncEntry(string Path, long Size, long Modified, string? Sha256);

/// <summary>Result of diffing a manifest against the local sync folder.</summary>
public sealed record SyncDiff(
    IReadOnlyList<string> WantPaths,
    int TotalEntries,
    int SkippedIdentical,
    int RejectedPaths,
    long WantBytes);

/// <summary>
/// Folder-sync / photo-backup diffing (v0.3). The receiver answers a
/// sync_manifest with only the missing/changed files, so unchanged photos
/// never travel twice. Relative paths are confined to the sync folder on
/// both the manifest side and the file_offer side — traversal, absolute
/// paths, and drive paths are rejected, never "cleaned into" the folder.
/// </summary>
public static class SyncEngine
{
    public const int MaxManifestEntries = 20_000;

    /// <summary>
    /// Normalize a relative sync path to forward-slash form, or null if it
    /// is absolute, escapes via "..", or contains illegal segments.
    /// Each segment is filename-sanitized; "." segments are dropped.
    /// </summary>
    public static string? NormalizeRelativePath(string? path)
    {
        if (string.IsNullOrWhiteSpace(path)) return null;
        var s = path.Trim().Replace('\\', '/');
        if (s.StartsWith('/')) return null;                    // absolute
        if (s.Length >= 2 && s[1] == ':') return null;        // drive path
        var segments = new List<string>();
        foreach (var raw in s.Split('/', StringSplitOptions.RemoveEmptyEntries))
        {
            if (segments.Count >= 32 || raw.Length > 255 ||
                raw.Any(char.IsControl)) return null;
            if (raw == ".") continue;
            if (raw == "..") return null;                      // escape attempt
            var segment = FileNames.Sanitize(raw);
            // Tooling config must never be overwritten by sync
            // (.git/config, .vscode/tasks.json = later code execution).
            // Compare the SANITIZED segment: ".git ", ".git.", ".git\u200B"
            // all normalize to ".git" and must not slip past.
            if (segment.ToLowerInvariant() is ".git" or ".vscode" or ".idea" or
                "desktop.ini" or ".svn" or ".hg" or ".github" or ".husky" or
                ".devcontainer" or ".ssh" or ".aws" or ".kube" or ".docker" or
                ".config" or ".vs" or ".settings" or ".gitmodules" or
                ".gitattributes" or ".gitconfig" or ".npmrc" or ".env" or
                "autorun.inf" or "thumbs.db")
                return null;
            if (segment is "" or "." or "..") return null;
            segments.Add(segment);
        }
        if (segments.Count == 0) return null;
        string joined = string.Join('/', segments);
        return joined.Length <= 400 ? joined : null;
    }

    /// <summary>Absolute path for a normalized relative path, guaranteed
    /// inside <paramref name="root"/> (canonical prefix check).</summary>
    public static string? ConfinedPath(string root, string normalizedRelative)
    {
        string rootFull = Path.GetFullPath(root);
        string candidate = Path.GetFullPath(Path.Combine(rootFull,
            normalizedRelative.Replace('/', Path.DirectorySeparatorChar)));
        string prefix = rootFull.EndsWith(Path.DirectorySeparatorChar)
            ? rootFull : rootFull + Path.DirectorySeparatorChar;
        return candidate.StartsWith(prefix, StringComparison.OrdinalIgnoreCase)
            ? candidate : null;
    }

    /// <summary>
    /// Diff a manifest against the local folder. A file is wanted when it is
    /// missing, its size differs, its SHA-256 differs (when the sender sent
    /// one), or — with no hash — its mtime differs by more than 2 seconds
    /// (filesystem timestamp granularity). Identical files are skipped.
    /// </summary>
    public static async Task<SyncDiff> DiffAsync(string syncFolder,
        IReadOnlyList<SyncEntry> entries, CancellationToken ct = default)
    {
        var want = new List<string>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        int skipped = 0, rejected = 0;
        long wantBytes = 0;
        long hashedBytes = 0;
        const long HashBudgetBytes = 2L * 1024 * 1024 * 1024;
        foreach (var entry in entries.Take(MaxManifestEntries))
        {
            string? rel = NormalizeRelativePath(entry.Path);
            string? local = rel is null ? null : ConfinedPath(syncFolder, rel);
            if (rel is null || local is null || entry.Size < 0 ||
                entry.Size > Protocol.DefaultSizeCapBytes ||
                !seen.Add(rel) || StoragePaths.HasReparsePointBelow(syncFolder, local))
            {
                rejected++;
                continue;
            }
            bool identical;
            if (!string.IsNullOrWhiteSpace(entry.Sha256) &&
                hashedBytes + entry.Size > HashBudgetBytes)
            {
                identical = false; // hash budget exhausted: want, don't hash
            }
            else
            {
                if (!string.IsNullOrWhiteSpace(entry.Sha256))
                    hashedBytes += entry.Size;
                identical = await IsIdenticalAsync(local, entry, ct)
                    .ConfigureAwait(false);
            }
            if (identical)
            {
                skipped++;
            }
            else
            {
                want.Add(rel);
                wantBytes = Math.Min(long.MaxValue / 4, wantBytes + entry.Size);
            }
        }
        return new SyncDiff(want, Math.Min(entries.Count, MaxManifestEntries),
            skipped, rejected, wantBytes);
    }

    private static async Task<bool> IsIdenticalAsync(string localPath,
        SyncEntry entry, CancellationToken ct)
    {
        var info = new FileInfo(localPath);
        if (!info.Exists || info.Length != entry.Size) return false;
        if (!string.IsNullOrWhiteSpace(entry.Sha256) && entry.Sha256.Length == 64)
        {
            string actual = await FileNames.Sha256HexAsync(localPath, ct)
                .ConfigureAwait(false);
            return string.Equals(actual, entry.Sha256, StringComparison.OrdinalIgnoreCase);
        }
        long remoteSeconds = NormalizeUnixSeconds(entry.Modified);
        if (remoteSeconds <= 0) return true; // same size, no time/hash: assume same
        long localSeconds = new DateTimeOffset(info.LastWriteTimeUtc).ToUnixTimeSeconds();
        return Math.Abs(localSeconds - remoteSeconds) <= 2;
    }

    /// <summary>Accept Unix seconds or milliseconds.</summary>
    public static long NormalizeUnixSeconds(long value) =>
        value > 100_000_000_000 ? value / 1000 : value;
}
