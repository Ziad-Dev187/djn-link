using System.Text.Json.Nodes;

namespace DjnLink.Core;

/// <summary>One downloadable release asset (the Windows exe).</summary>
public sealed record UpdateRelease(
    string Version, string Tag, string DownloadUrl, long Size, string AssetName,
    string? Sha256 = null);

/// <summary>
/// Pure update logic: semantic-version compare + GitHub release parsing.
/// Kept in Core so the v1.0.0 &gt; 0.5.0 ordering and asset selection are
/// unit-tested, not eyeballed. The app owns HTTP/download/swap.
/// </summary>
public static class UpdateLogic
{
    public const string ReleasesApiUrl =
        "https://api.github.com/repos/Ziad-Dev187/djn-link/releases/latest";
    public const string WindowsAssetName = "DjnLink.exe";
    public const long MaxUpdateBytes = 512L * 1024 * 1024;

    /// <summary>Only the official GitHub release asset URL shape is ever
    /// downloaded/executed. A tampered settings cache or release payload
    /// pointing anywhere else (http, another host/repo) is refused.</summary>
    public static bool IsOfficialDownloadUrl(string? url, string? tag = null)
    {
        if (!Uri.TryCreate(url, UriKind.Absolute, out var uri)) return false;
        if (uri.Scheme != Uri.UriSchemeHttps ||
            !string.Equals(uri.Host, "github.com", StringComparison.OrdinalIgnoreCase) ||
            uri.UserInfo.Length > 0 || uri.Port != 443 ||
            uri.Query.Length > 0 || uri.Fragment.Length > 0)
            return false;
        string path = Uri.UnescapeDataString(uri.AbsolutePath);
        const string prefix = "/Ziad-Dev187/djn-link/releases/download/";
        if (!path.StartsWith(prefix, StringComparison.OrdinalIgnoreCase)) return false;
        string rest = path[prefix.Length..];
        var segments = rest.Split('/', StringSplitOptions.RemoveEmptyEntries);
        if (segments.Length != 2 ||
            !string.Equals(segments[1], WindowsAssetName, StringComparison.OrdinalIgnoreCase))
            return false;
        return tag is null ||
               string.Equals(segments[0], tag, StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>Parse strict release versions "v1.0.0" / "0.5.0" / "1.0".
    /// Pre-release/build suffixes and four-part versions are rejected so
    /// a beta tag can never compare as the stable release.</summary>
    public static bool TryParseVersion(string? text, out (int Major, int Minor, int Patch) version)
    {
        version = (0, 0, 0);
        if (string.IsNullOrWhiteSpace(text)) return false;
        string core = text.Trim().TrimStart('v', 'V');
        if (core.IndexOfAny(new[] { '-', '+' }) >= 0) return false;
        var parts = core.Split('.');
        if (parts.Length is < 1 or > 3) return false;
        var numbers = new int[3];
        for (int i = 0; i < Math.Min(3, parts.Length); i++)
        {
            if (!int.TryParse(parts[i], out numbers[i]) || numbers[i] < 0)
                return false;
        }
        version = (numbers[0], numbers[1], numbers[2]);
        return true;
    }

    /// <returns>&gt;0 when a is newer than b, 0 equal, &lt;0 older.
    /// Unparseable versions compare as oldest, never as "newer".</returns>
    public static int CompareVersions(string? a, string? b)
    {
        bool okA = TryParseVersion(a, out var va);
        bool okB = TryParseVersion(b, out var vb);
        if (!okA && !okB) return 0;
        if (!okA) return -1;
        if (!okB) return 1;
        int c = va.Major.CompareTo(vb.Major);
        if (c != 0) return c;
        c = va.Minor.CompareTo(vb.Minor);
        if (c != 0) return c;
        return va.Patch.CompareTo(vb.Patch);
    }

    public static bool IsNewer(string? candidate, string? current) =>
        CompareVersions(candidate, current) > 0;

    /// <summary>Extract the DjnLink.exe asset from a GitHub
    /// releases/latest JSON payload. Null when the release has no usable
    /// Windows asset (never guess a download URL).</summary>
    public static UpdateRelease? ParseRelease(string json)
    {
        try
        {
            if (JsonNode.Parse(json) is not JsonObject root) return null;
            string tag = root["tag_name"]?.GetValue<string>() ?? "";
            if (!TryParseVersion(tag, out _)) return null;
            if (root["assets"] is not JsonArray assets) return null;
            foreach (var node in assets.OfType<JsonObject>())
            {
                string name = node["name"]?.GetValue<string>() ?? "";
                if (!string.Equals(name, WindowsAssetName,
                        StringComparison.OrdinalIgnoreCase))
                    continue;
                string url = node["browser_download_url"]?.GetValue<string>() ?? "";
                long size = node["size"]?.GetValue<long>() ?? 0;
                if (!IsOfficialDownloadUrl(url, tag) ||
                    size <= 0 || size > MaxUpdateBytes) return null;
                string? digest = null;
                try { digest = node["digest"]?.GetValue<string>(); } catch { }
                string? sha = null;
                if (string.IsNullOrWhiteSpace(digest)) return null;
                {
                    // GitHub asset digest: "sha256:<hex>". Anything else is
                    // not a verification we understand: refuse the update.
                    if (!digest.StartsWith("sha256:", StringComparison.OrdinalIgnoreCase))
                        return null;
                    sha = digest[7..].Trim().ToLowerInvariant();
                    if (sha.Length != 64 || sha.Any(c => !Uri.IsHexDigit(c)))
                        return null;
                }
                return new UpdateRelease(
                    tag.Trim().TrimStart('v', 'V'), tag, url, size, name, sha);
            }
        }
        catch
        {
            return null;
        }
        return null;
    }
}
