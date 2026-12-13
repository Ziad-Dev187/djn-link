namespace DjnLink.Core;

public sealed class LinkHostOptions
{
    public string Platform { get; set; } = "windows";
    public int TcpPort { get; set; } = Protocol.TcpPort;
    public int DiscoveryPort { get; set; } = Protocol.DiscoveryPort;
    public bool EnableDiscovery { get; set; } = true;
    // v0.5: everything received lands in Desktop\Djn Link (visible, not
    // buried in Downloads) with Photos/Scans/Sync subfolders.
    public string ReceiveFolder { get; set; } = StoragePaths.DefaultReceiveFolder();
    public long SizeCapBytes { get; set; } = Protocol.DefaultSizeCapBytes;
    // v0.3: folder-sync / photo-backup destination (confined, see SyncEngine).
    public string SyncFolder { get; set; } =
        StoragePaths.DefaultSyncFolder(StoragePaths.DefaultReceiveFolder());
    // Security-center feature toggles enforced in Core.
    public bool RemoteInputEnabled { get; set; } = true;
}

/// <summary>A live (or pairing) encrypted session with one peer.</summary>
public sealed class PeerInfo
{
    public required string DeviceId { get; init; }
    public required string Name { get; init; }
    public required string Platform { get; init; }
    public required string RemoteAddress { get; init; }
    public required string Sas { get; init; }
    public required string Fingerprint { get; init; }
    /// <summary>True when the peer hello carried no ephemeral key and the
    /// session fell back to the legacy static-static derivation. Only
    /// allowed for already-trusted peers; UI must warn to update.</summary>
    public bool IsLegacySession { get; internal set; }
    /// <summary>True only after the peer proved possession of the private
    /// key for its claimed identity by sending a valid encrypted frame.</summary>
    public bool IsAuthenticated { get; internal set; }
    public bool IsTrusted { get; internal set; }
    public bool IsConnected { get; internal set; } = true;
    public int ProtocolVersion { get; internal set; } = 1;
    public int Battery { get; internal set; } = -1;
    public bool Charging { get; internal set; }
    public DateTimeOffset ConnectedAt { get; } = DateTimeOffset.Now;
    public DateTimeOffset LastSeenAt { get; internal set; } = DateTimeOffset.Now;
}

public sealed record PairingRequest(PeerInfo Peer, string Sas);
public sealed record FileOfferInfo(PeerInfo Peer, string TransferId, string Name, long Size, string Sha256, string Kind,
    int ExpiresSeconds = 0, string RelativePath = "");
public sealed record TransferProgress(string TransferId, string Name, long Transferred,
    long Total, bool Incoming, string PeerName,
    string Kind = "file", string DeviceId = "");

/// <summary>A transfer was cancelled (by us or by the peer). Distinct
/// from failure: UI shows a calm cancelled notice, never an error.</summary>
public sealed record TransferCancelledInfo(string TransferId, string Name,
    bool Incoming, string PeerName, bool ByPeer, string Kind = "file");
public sealed record ReceivedFile(PeerInfo Peer, string Path, string Name, long Size, string Kind,
    int ExpiresSeconds = 0, string RelativePath = "");
/// <summary>
/// User-decision callbacks. The host never silently trusts a new device
/// or an incoming file: pairing and every file offer (sync included)
/// ask through here. Return false to reject.
/// </summary>
public interface ILinkApprovals
{
    /// <summary>Show the SAS and ask the user to confirm it matches the other screen.</summary>
    Task<bool> ApprovePairingAsync(PairingRequest request, CancellationToken ct);
    /// <summary>Ask before receiving a file. Called for every offer,
    /// trusted sync/photo/scan included: no auto-accept.</summary>
    Task<bool> ApproveFileOfferAsync(FileOfferInfo offer, CancellationToken ct);
}

/// <summary>Default approvals: deny everything. Trusted files are NOT
/// auto-accepted; without a real approvals handler asking the user,
/// every offer is refused.</summary>
public sealed class DenyApprovals : ILinkApprovals
{
    public Task<bool> ApprovePairingAsync(PairingRequest r, CancellationToken ct) => Task.FromResult(false);
    public Task<bool> ApproveFileOfferAsync(FileOfferInfo o, CancellationToken ct) =>
        Task.FromResult(false);
}

// ------------------------------------------------------------ v0.2 messages

/// <summary>Phone notification mirrored to the PC (notification_posted).</summary>
public sealed record PhoneNotification(string Id, string Package, string AppName,
    string Title, string Body, bool CanReply, DateTimeOffset Time);

/// <summary>media_state: the sender's now-playing.</summary>
public sealed record MediaState(string Title, string Artist, string App,
    bool Playing, long PositionMs, long DurationMs,
    bool Available = true, string Reason = "");

/// <summary>Validated remote_input from a paired phone.</summary>
public sealed record RemoteInput(string Kind, int Dx, int Dy, string Button,
    string Key, string Body);

/// <summary>
/// Validation + rate limiting for remote_input. Pure logic (no OS calls) so
/// it is unit-testable: kinds are whitelisted, deltas clamped, text length
/// capped, and a sliding window caps events per second per session.
/// </summary>
public sealed class RemoteInputGate
{
    public const int MaxEventsPerSecond = 120;
    public const int MaxDelta = 2000;
    public const int MaxTextLength = 1000;
    private readonly Queue<DateTimeOffset> _window = new();
    private readonly object _lock = new();
    private static readonly HashSet<string> Kinds = new() { "move", "click", "scroll", "key", "text" };
    private static readonly HashSet<string> Buttons = new() { "left", "right", "middle" };

    /// <returns>Normalized input, or null if invalid / over the rate limit.</returns>
    public RemoteInput? TryAccept(string kind, long dx, long dy, string button,
        string key, string body, DateTimeOffset now)
    {
        if (!Kinds.Contains(kind)) return null;
        if (kind == "click" && !Buttons.Contains(button)) return null;
        if (kind == "key" && (key.Length == 0 || key.Length > 32 ||
            key.Any(c => !(char.IsLetterOrDigit(c) || c is '_' or '+' or '-')))) return null;
        // Win/Meta combos are refused outright: Win+L locks the PC, and
        // connecting/controlling must never lock, sleep, or blank it.
        if (kind == "key")
        {
            var parts = key.ToLowerInvariant()
                .Split('+', StringSplitOptions.RemoveEmptyEntries);
            if (parts.Length is 0 or > 4 || parts.Distinct().Count() != parts.Length)
                return null;
            if (parts.Any(part => part is "win" or "meta" or "super" or "cmd"))
                return null;
            // Ctrl+Alt+Del cannot be synthesized anyway; refuse it plainly
            // instead of pretending the touchpad can lock/secure-attention.
            if (parts.Contains("ctrl") && parts.Contains("alt") &&
                (parts.Contains("del") || parts.Contains("delete")))
                return null;
            // Ctrl+Esc is the Win key by another name (Start menu ->
            // type "powershell" + Enter = shell); Alt+F4/Tab/Space and
            // Ctrl+Shift+Esc likewise escape the controlled app.
            if (parts.Contains("esc") || parts.Contains("escape"))
                return null;
            if (parts.Contains("alt") &&
                (parts.Contains("f4") || parts.Contains("tab") ||
                 parts.Contains("space")))
                return null;
        }
        if (kind == "text" && (body.Length == 0 || body.Length > MaxTextLength ||
            body.Any(c => char.IsControl(c) && c is not ('\n' or '\t')))) return null;
        lock (_lock)
        {
            while (_window.Count > 0 && now - _window.Peek() >= TimeSpan.FromSeconds(1))
                _window.Dequeue();
            if (_window.Count >= MaxEventsPerSecond) return null;
            _window.Enqueue(now);
        }
        return new RemoteInput(kind,
            (int)Math.Clamp(dx, -MaxDelta, MaxDelta),
            (int)Math.Clamp(dy, -MaxDelta, MaxDelta),
            button, key, body);
    }
}

// ------------------------------------------------------------ v0.3 messages

/// <summary>sync_manifest handled: what we asked for vs already had.</summary>
public sealed record SyncManifestResult(string FolderId, SyncDiff Diff);

/// <summary>One webcam JPEG frame (binary frame kind V).</summary>
public sealed record WebcamFrame(byte[] Jpeg, DateTimeOffset At);
