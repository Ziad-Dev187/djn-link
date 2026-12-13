using System.Security.Cryptography;
using System.Text.Json;

namespace DjnLink.Core;

/// <summary>Long-lived device identity: UUID + P-256 keypair.</summary>
public sealed class DeviceIdentity : IDisposable
{
    public required string DeviceId { get; init; }
    public required string Name { get; set; }
    public required ECDiffieHellman Key { get; init; }
    public byte[] PublicKey => LinkCrypto.ExportPublicKey(Key);
    public string Fingerprint => LinkCrypto.Fingerprint(PublicKey);
    public void Dispose() => Key.Dispose();

    public static DeviceIdentity CreateNew(string name) => new()
    {
        DeviceId = Guid.NewGuid().ToString(),
        Name = name,
        Key = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256),
    };
}

/// <summary>
/// Persistence abstraction for the identity. Core ships a plain file store;
/// the Windows app wraps the private key with DPAPI before it hits disk.
/// </summary>
public interface IIdentityStore
{
    DeviceIdentity? TryLoad();
    void Save(DeviceIdentity identity);
}

/// <summary>JSON file store. <paramref name="protect"/>/<paramref name="unprotect"/>
/// let the app encrypt the private-key bytes at rest (DPAPI on Windows).</summary>
public sealed class FileIdentityStore : IIdentityStore
{
    private readonly string _path;
    private readonly Func<byte[], byte[]>? _protect;
    private readonly Func<byte[], byte[]>? _unprotect;

    public FileIdentityStore(string path,
        Func<byte[], byte[]>? protect = null,
        Func<byte[], byte[]>? unprotect = null)
    {
        _path = path;
        _protect = protect;
        _unprotect = unprotect;
    }

    private sealed record Stored(string DeviceId, string Name, string PrivateKeyPkcs8, bool Protected);

    public DeviceIdentity? TryLoad()
    {
        if (!File.Exists(_path)) return null;
        try
        {
            var stored = JsonSerializer.Deserialize<Stored>(File.ReadAllText(_path));
            if (stored is null || !Guid.TryParse(stored.DeviceId, out _) ||
                string.IsNullOrWhiteSpace(stored.PrivateKeyPkcs8))
                return null;
            // When the app supplies DPAPI protection, a plaintext stored
            // key is never accepted (downgrade/tamper): caller creates a
            // fresh protected identity and re-pairs.
            if (_protect is not null && !stored.Protected) return null;
            var keyBytes = Convert.FromBase64String(stored.PrivateKeyPkcs8);
            if (stored.Protected)
            {
                if (_unprotect is null) return null;
                keyBytes = _unprotect(keyBytes);
            }
            var ecdh = ECDiffieHellman.Create();
            ecdh.ImportPkcs8PrivateKey(keyBytes, out _);
            CryptographicOperations.ZeroMemory(keyBytes);
            if (ecdh.ExportParameters(false).Curve.Oid.Value !=
                ECCurve.NamedCurves.nistP256.Oid.Value)
            {
                ecdh.Dispose();
                return null;
            }
            string name = new string((stored.Name ?? "")
                .Where(c => !char.IsControl(c)).Take(80).ToArray()).Trim();
            return new DeviceIdentity
            {
                DeviceId = TrustedStore.Canon(stored.DeviceId),
                Name = name.Length > 0 ? name : "PC",
                Key = ecdh,
            };
        }
        catch
        {
            return null; // corrupt identity file => caller creates a fresh one
        }
    }

    public void Save(DeviceIdentity identity)
    {
        var keyBytes = identity.Key.ExportPkcs8PrivateKey();
        bool protect = _protect is not null;
        var toStore = protect ? _protect!(keyBytes) : keyBytes;
        var stored = new Stored(identity.DeviceId, identity.Name,
            Convert.ToBase64String(toStore), protect);
        Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(_path))!);
        var tmp = _path + "." + Guid.NewGuid().ToString("N") + ".tmp";
        try
        {
            File.WriteAllText(tmp, JsonSerializer.Serialize(stored));
            File.Move(tmp, _path, overwrite: true);
        }
        finally
        {
            try { File.Delete(tmp); } catch { }
            CryptographicOperations.ZeroMemory(keyBytes);
            if (!ReferenceEquals(toStore, keyBytes))
                CryptographicOperations.ZeroMemory(toStore);
        }
    }

    /// <summary>Load existing identity or create+persist a new one.</summary>
    public DeviceIdentity LoadOrCreate(string defaultName)
    {
        var existing = TryLoad();
        if (existing is not null) return existing;
        var created = DeviceIdentity.CreateNew(defaultName);
        Save(created);
        return created;
    }
}
