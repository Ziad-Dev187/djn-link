using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Text;

namespace DjnLink.Core;

public sealed record DiscoveredDevice(
    string DeviceId, string Name, string Platform, string IpAddress, int TcpPort, DateTimeOffset LastSeenAt);

/// <summary>
/// UDP discovery on 47231: broadcast
/// "DJNLINK1 &lt;deviceId&gt; &lt;tcpPort&gt; &lt;base64-utf8-name&gt; &lt;platform&gt;"
/// every 3s, keep heard entries for 10s.
/// </summary>
public sealed class Discovery : IDisposable
{
    private readonly DeviceIdentity _identity;
    private readonly string _platform;
    private readonly int _tcpPort;
    private readonly int _udpPort;
    private readonly object _lock = new();
    private readonly Dictionary<string, DiscoveredDevice> _seen = new();
    private UdpClient? _udp;
    private CancellationTokenSource? _cts;

    public event Action<IReadOnlyList<DiscoveredDevice>>? DevicesChanged;

    public Discovery(DeviceIdentity identity, string platform, int tcpPort, int udpPort = Protocol.DiscoveryPort)
    {
        _identity = identity;
        _platform = platform;
        _tcpPort = tcpPort;
        _udpPort = udpPort;
    }

    public IReadOnlyList<DiscoveredDevice> Devices
    {
        get
        {
            lock (_lock)
            {
                PruneLocked();
                return _seen.Values.OrderBy(d => d.Name).ToList();
            }
        }
    }

    public void Start()
    {
        if (_udp is not null) return;
        _cts = new CancellationTokenSource();
        _udp = new UdpClient(AddressFamily.InterNetwork);
        _udp.Client.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.ReuseAddress, true);
        _udp.Client.Bind(new IPEndPoint(IPAddress.Any, _udpPort));
        _udp.EnableBroadcast = true;
        _ = ListenLoopAsync(_cts.Token);
        _ = BroadcastLoopAsync(_cts.Token);
    }

    public void Stop()
    {
        _cts?.Cancel();
        _udp?.Dispose();
        _udp = null;
    }

    public void Dispose() => Stop();

    /// <summary>Parse one discovery datagram. Returns false for malformed
    /// input or our own announcement.</summary>
    public static bool TryParseAnnouncement(string text, string remoteIp,
        string ownDeviceId, out DiscoveredDevice? device)
    {
        device = null;
        if (text.Length > 1024) return false;
        var parts = text.Trim().Split(' ', StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length != 5 || parts[0] != Protocol.DiscoveryMagic) return false;
        if (!Guid.TryParse(parts[1], out var guid)) return false;
        string deviceId = guid.ToString();
        if (deviceId == TrustedStore.Canon(ownDeviceId)) return false;
        // Only the protocol port: a spoofed announcement must not aim
        // auto-connect at an arbitrary LAN service.
        if (!int.TryParse(parts[2], out int tcpPort) ||
            tcpPort != Protocol.TcpPort) return false;
        if (parts[3].Length > 512) return false;
        string name;
        try { name = Encoding.UTF8.GetString(Convert.FromBase64String(parts[3])); }
        catch { return false; }
        name = new string(name.Where(c => !char.IsControl(c) &&
            c is not ('\u202A' or '\u202B' or '\u202C' or '\u202D' or
                      '\u202E' or '\u2066' or '\u2067' or '\u2068' or
                      '\u2069' or '\u200B' or '\u200C' or '\u200D' or
                      '\u200E' or '\u200F' or '\u061C' or '\u2060' or '\uFEFF')).Take(80).ToArray()).Trim();
        if (name.Length == 0) name = "Unknown";
        string platform = parts[4].ToLowerInvariant();
        if (platform is not ("android" or "windows")) platform = "unknown";
        device = new DiscoveredDevice(deviceId, name, platform, remoteIp, tcpPort, DateTimeOffset.Now);
        return true;
    }

    private string Announcement() =>
        $"{Protocol.DiscoveryMagic} {_identity.DeviceId} {_tcpPort} " +
        $"{Convert.ToBase64String(Encoding.UTF8.GetBytes(_identity.Name))} {_platform}";

    private async Task BroadcastLoopAsync(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            try
            {
                var bytes = Encoding.UTF8.GetBytes(Announcement());
                foreach (var target in BroadcastTargets())
                {
                    try { await _udp!.SendAsync(bytes, new IPEndPoint(target, _udpPort), ct); }
                    catch { /* one dead interface must not stop discovery */ }
                }
                PruneAndNotify();
            }
            catch (OperationCanceledException) { return; }
            catch { /* keep announcing */ }
            try { await Task.Delay(3000, ct); } catch { return; }
        }
    }

    /// <summary>Directed broadcast per active IPv4 interface + limited broadcast.</summary>
    private static IEnumerable<IPAddress> BroadcastTargets()
    {
        // Loopback too: a second instance on the same PC (dev/testing) hears
        // us; our own announcements are filtered by deviceId.
        var targets = new HashSet<IPAddress> { IPAddress.Broadcast, IPAddress.Loopback };
        try
        {
            foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (nic.OperationalStatus != OperationalStatus.Up) continue;
                if (nic.NetworkInterfaceType == NetworkInterfaceType.Loopback) continue;
                foreach (var addr in nic.GetIPProperties().UnicastAddresses)
                {
                    if (addr.Address.AddressFamily != AddressFamily.InterNetwork) continue;
                    var ip = addr.Address.GetAddressBytes();
                    var mask = addr.IPv4Mask.GetAddressBytes();
                    var bcast = new byte[4];
                    for (int i = 0; i < 4; i++) bcast[i] = (byte)(ip[i] | ~mask[i]);
                    targets.Add(new IPAddress(bcast));
                }
            }
        }
        catch { /* limited broadcast still works on many networks */ }
        return targets;
    }

    private async Task ListenLoopAsync(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            UdpReceiveResult result;
            try { result = await _udp!.ReceiveAsync(ct); }
            catch { return; }
            try
            {
                if (result.Buffer.Length > 1024) continue;
                var text = Encoding.UTF8.GetString(result.Buffer);
                if (!TryParseAnnouncement(text, result.RemoteEndPoint.Address.ToString(),
                        _identity.DeviceId, out var device) || device is null)
                    continue;
                bool changed;
                lock (_lock)
                {
                    PruneLocked();
                    // Spoofed-announcement flood must not grow the table or
                    // churn the UI without bound.
                    if (!_seen.ContainsKey(device.DeviceId) && _seen.Count >= 64)
                        continue;
                    // Per-source cap: one host cannot flood the table with
                    // spoofed IDs and block the real phone's announcement.
                    if (!_seen.ContainsKey(device.DeviceId) &&
                        _seen.Values.Count(d => d.IpAddress == device.IpAddress) >= 4)
                        continue;
                    changed = !_seen.TryGetValue(device.DeviceId, out var old)
                              || old.IpAddress != device.IpAddress || old.Name != device.Name;
                    _seen[device.DeviceId] = device;
                }
                if (changed) DevicesChanged?.Invoke(Devices);
            }
            catch { /* malformed datagram: ignore */ }
        }
    }

    private void PruneLocked()
    {
        var cutoff = DateTimeOffset.Now.AddSeconds(-10);
        foreach (var key in _seen.Where(kv => kv.Value.LastSeenAt < cutoff).Select(kv => kv.Key).ToList())
            _seen.Remove(key);
    }

    private void PruneAndNotify()
    {
        int before;
        lock (_lock) { before = _seen.Count; PruneLocked(); }
        if (Devices.Count != before) DevicesChanged?.Invoke(Devices);
    }

    /// <summary>Best-effort local IPv4 for QR/manual-entry display.</summary>
    public static string? LocalIpv4()
    {
        try
        {
            foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (nic.OperationalStatus != OperationalStatus.Up) continue;
                if (nic.NetworkInterfaceType == NetworkInterfaceType.Loopback) continue;
                foreach (var addr in nic.GetIPProperties().UnicastAddresses)
                    if (addr.Address.AddressFamily == AddressFamily.InterNetwork)
                        return addr.Address.ToString();
            }
        }
        catch { }
        return null;
    }
}
