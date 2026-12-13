using System.Text.Json;

namespace DjnLink.Core;

public sealed record TrustedDevice(
    string DeviceId,
    string Name,
    string Platform,
    string PublicKeyBase64,
    string Fingerprint,
    DateTimeOffset PairedAt,
    DateTimeOffset LastSeenAt,
    bool SeenForwardSecret = false);

/// <summary>
/// Paired-device trust, persisted as JSON. Trust requires BOTH the deviceId
/// and the public-key fingerprint to match; a changed key is a new pairing.
/// </summary>
public sealed class TrustedStore
{
    private readonly string _path;
    private readonly object _lock = new();
    private List<TrustedDevice> _devices = new();

    public TrustedStore(string path)
    {
        _path = path;
        Load();
    }

    public IReadOnlyList<TrustedDevice> Devices
    {
        get { lock (_lock) return _devices.ToList(); }
    }

    public static string Canon(string deviceId) =>
        Guid.TryParse(deviceId, out var g) ? g.ToString() : deviceId;

    public bool IsTrusted(string deviceId, byte[] publicKey)
    {
        deviceId = Canon(deviceId);
        var fp = LinkCrypto.Fingerprint(publicKey);
        lock (_lock)
            return _devices.Any(d => d.DeviceId == deviceId && d.Fingerprint == fp);
    }

    /// <summary>True once this exact device+key has spoken v1 forward
    /// secrecy; legacy downgrade is then refused forever.</summary>
    public bool HasSeenForwardSecret(string deviceId, byte[] publicKey)
    {
        deviceId = Canon(deviceId);
        var fp = LinkCrypto.Fingerprint(publicKey);
        lock (_lock)
            return _devices.Any(d => d.DeviceId == deviceId &&
                                     d.Fingerprint == fp &&
                                     d.SeenForwardSecret);
    }

    public void MarkForwardSecret(string deviceId, byte[] publicKey)
    {
        deviceId = Canon(deviceId);
        var fp = LinkCrypto.Fingerprint(publicKey);
        lock (_lock)
        {
            int i = _devices.FindIndex(d => d.DeviceId == deviceId &&
                                            d.Fingerprint == fp);
            if (i >= 0 && !_devices[i].SeenForwardSecret)
            {
                _devices[i] = _devices[i] with { SeenForwardSecret = true };
                SaveLocked();
            }
        }
    }

    public TrustedDevice? FindByFingerprint(string fingerprint)
    {
        lock (_lock) return _devices.FirstOrDefault(d =>
            string.Equals(d.Fingerprint, fingerprint,
                StringComparison.OrdinalIgnoreCase));
    }

    public TrustedDevice? Find(string deviceId)
    {
        deviceId = Canon(deviceId);
        lock (_lock) return _devices.FirstOrDefault(d => d.DeviceId == deviceId);
    }

    public void Trust(string deviceId, string name, string platform, byte[] publicKey)
    {
        deviceId = Canon(deviceId);
        lock (_lock)
        {
            bool seenFs = _devices.Any(d => d.DeviceId == deviceId &&
                d.Fingerprint == LinkCrypto.Fingerprint(publicKey) &&
                d.SeenForwardSecret);
            _devices.RemoveAll(d => d.DeviceId == deviceId);
            _devices.Add(new TrustedDevice(deviceId, name, platform,
                Convert.ToBase64String(publicKey), LinkCrypto.Fingerprint(publicKey),
                DateTimeOffset.Now, DateTimeOffset.Now, seenFs));
            SaveLocked();
        }
    }

    public void Touch(string deviceId)
    {
        deviceId = Canon(deviceId);
        lock (_lock)
        {
            int i = _devices.FindIndex(d => d.DeviceId == deviceId);
            if (i >= 0)
            {
                _devices[i] = _devices[i] with { LastSeenAt = DateTimeOffset.Now };
                SaveLocked();
            }
        }
    }

    /// <summary>Unpairing deletes trust immediately.</summary>
    public bool Unpair(string deviceId)
    {
        deviceId = Canon(deviceId);
        lock (_lock)
        {
            bool removed = _devices.RemoveAll(d => d.DeviceId == deviceId) > 0;
            if (removed) SaveLocked();
            return removed;
        }
    }

    private void Load()
    {
        try
        {
            if (File.Exists(_path))
            {
                if (new FileInfo(_path).Length > 1024 * 1024)
                    throw new InvalidOperationException("trusted store too large");
                var loaded = JsonSerializer.Deserialize<List<TrustedDevice>>(
                    File.ReadAllText(_path)) ?? new();
                var seen = new HashSet<string>();
                _devices = loaded
                    .Where(d => d is not null && Guid.TryParse(d.DeviceId, out var gid) &&
                                seen.Add(gid.ToString()) &&
                                d.Fingerprint is { Length: 64 } &&
                                d.Fingerprint.All(Uri.IsHexDigit) &&
                                IsValidPublicKey(d.PublicKeyBase64, d.Fingerprint))
                    .Take(64)
                    .Select(d => d with
                    {
                        DeviceId = Canon(d.DeviceId),
                        Fingerprint = d.Fingerprint.ToLowerInvariant(),
                        Name = Clean(d.Name, 80),
                        Platform = d.Platform is "android" or "windows"
                            ? d.Platform : "unknown",
                    })
                    .ToList();
            }
        }
        catch
        {
            // Never silently empty trust (next save would overwrite the
            // evidence): quarantine the corrupt file for inspection.
            _devices = new();
            try
            {
                if (File.Exists(_path))
                    File.Move(_path, _path + ".corrupt-" +
                        DateTime.Now.ToString("yyyyMMddHHmmss"), overwrite: true);
            }
            catch { }
        }
    }

    private static string Clean(string? value, int max)
    {
        string clean = new string((value ?? "")
            .Where(c => !char.IsControl(c)).Take(max).ToArray()).Trim();
        return clean.Length > 0 ? clean : "Unknown";
    }

    private static bool IsValidPublicKey(string? base64, string fingerprint)
    {
        try
        {
            byte[] key = Convert.FromBase64String(base64 ?? "");
            return key.Length == 65 && key[0] == 0x04 &&
                   string.Equals(LinkCrypto.Fingerprint(key), fingerprint,
                       StringComparison.OrdinalIgnoreCase);
        }
        catch { return false; }
    }

    private void SaveLocked()
    {
        Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(_path))!);
        var tmp = _path + "." + Guid.NewGuid().ToString("N") + ".tmp";
        try
        {
            File.WriteAllText(tmp, JsonSerializer.Serialize(_devices,
                new JsonSerializerOptions { WriteIndented = true }));
            File.Move(tmp, _path, overwrite: true);
        }
        finally { try { File.Delete(tmp); } catch { } }
    }
}
