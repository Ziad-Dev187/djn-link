using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace DjnLink.Core;

/// <summary>
/// The Djn Link node: TCP listener + outbound connections, v6 commitment
/// handshake, ECDH/SAS pairing, AES-256-GCM sessions, message dispatch,
/// and file transfer with .part resume. Implements PROTOCOL.md (v6
/// commitment handshake; a direct pre-v6 hello is accepted only from an
/// exact trusted deviceId+fingerprint).
/// </summary>
public sealed class LinkHost : IDisposable
{
    private readonly DeviceIdentity _identity;
    private readonly TrustedStore _trusted;
    private readonly LinkHostOptions _options;
    private readonly ILinkApprovals _approvals;
    private readonly object _lock = new();
    private readonly Dictionary<string, Session> _sessions = new();
    private TcpListener? _listener;
    private CancellationTokenSource? _cts;
    private readonly Dictionary<string, int> _handshakesByIp = new();
    private readonly Dictionary<string, DateTimeOffset> _pairingCooldownUntil = new();
    private readonly Dictionary<string, (long Size, string? Sha, DateTimeOffset Expiry)>
        _syncWants = new();
    private readonly SemaphoreSlim _handshakeGate = new(16, 16);
    private readonly object _replayLock = new();
    private readonly HashSet<string> _seenFrameHashes = new();
    private readonly Queue<string> _seenFrameOrder = new();
    private int _pairingApprovalsInFlight;
    private int _pendingOffers;
    // Devices whose sync/backup batch the user cancelled: further sync
    // offers are refused until explicitly resumed, so a surprise batch
    // can really be stopped from the PC (not just one file of it).
    private readonly HashSet<string> _syncSuppressed = new();

    /// <summary>Single source of truth for webcam start/stop dedupe and
    /// frame diagnostics (received/decoded/dropped/coalesced).</summary>
    public WebcamSessionGate WebcamGate { get; } = new();
    public Discovery Discovery { get; }
    public DeviceIdentity Identity => _identity;
    public TrustedStore Trusted => _trusted;
    public LinkHostOptions Options => _options;
    public bool IsRunning => _listener is not null;

    public event Action<PeerInfo>? PeerConnected;
    public event Action<PeerInfo>? PeerDisconnected;
    public event Action<PeerInfo, bool, string?>? PairingCompleted;
    public event Action<PeerInfo>? UnpairReceived;
    public event Action<PeerInfo, string>? TextReceived;
    public event Action<PeerInfo, string>? LinkReceived;
    public event Action<PeerInfo, string>? ClipboardReceived;
    public event Action<PeerInfo>? RingReceived;
    public event Action<PeerInfo>? StatusChanged;
    public event Action<ReceivedFile>? FileReceived;
    public event Action<TransferProgress>? TransferProgressChanged;
    public event Action<string, string>? TransferFailed;
    public event Action<TransferCancelledInfo>? TransferCancelled;
    // v0.2
    public event Action<PeerInfo, PhoneNotification>? NotificationPosted;
    public event Action<PeerInfo, string>? NotificationRemoved;
    public event Action<PeerInfo, MediaState>? MediaStateReceived;
    public event Action<PeerInfo, string>? MediaControlReceived;
    public event Action<PeerInfo, RemoteInput>? RemoteInputReceived;
    // v0.3
    public event Action<PeerInfo, SyncManifestResult>? SyncManifestHandled;
    // Laptop camera -> phone (the phone-camera direction was removed).
    // The phone asks with
    // webcam_start {direction:"pc"}; the app owns capture and answers
    // through SendWebcamStartedAsync/SendWebcamFrameAsync.
    public event Action<PeerInfo, WebcamDirection, bool>? WebcamDirectionStateChanged;
    public event Action<PeerInfo, int, int, int>? PcWebcamStartRequested;
    public event Action<PeerInfo>? PcWebcamStopRequested;
    public event Action<string>? Log;

    public LinkHost(DeviceIdentity identity, TrustedStore trusted,
        LinkHostOptions? options = null, ILinkApprovals? approvals = null)
    {
        _identity = identity;
        _trusted = trusted;
        _options = options ?? new LinkHostOptions();
        _approvals = approvals ?? new DenyApprovals();
        Discovery = new Discovery(identity, _options.Platform, _options.TcpPort, _options.DiscoveryPort);
        StoragePaths.EnsureReceiveTree(_options.ReceiveFolder, _options.SyncFolder);
    }

    public IReadOnlyList<PeerInfo> Peers
    {
        get { lock (_lock) return _sessions.Values.Select(s => s.Peer).ToList(); }
    }

    public void Start()
    {
        if (_listener is not null) return;
        _cts = new CancellationTokenSource();
        _listener = new TcpListener(IPAddress.Any, _options.TcpPort);
        _listener.Start();
        if (_options.EnableDiscovery) Discovery.Start();
        _ = AcceptLoopAsync(_cts.Token);
        Log?.Invoke($"Listening on TCP {_options.TcpPort}");
    }

    public void Stop()
    {
        WebcamGate.ResetAll();
        _cts?.Cancel();
        Discovery.Stop();
        try { _listener?.Stop(); } catch { }
        _listener = null;
        List<Session> sessions;
        lock (_lock) { sessions = _sessions.Values.ToList(); _sessions.Clear(); }
        foreach (var s in sessions) s.Close();
    }

    public void Dispose() => Stop();

    // ------------------------------------------------------------ connecting

    /// <summary>Connect out to a peer (discovered or manual IP). Pairing, if
    /// needed, proceeds asynchronously through the approvals callback.</summary>
    public async Task<PeerInfo> ConnectAsync(string ipAddress, int port = Protocol.TcpPort,
        CancellationToken ct = default,
        string? expectedDeviceId = null, string? expectedFingerprint = null)
    {
        // Explicit IPv4 socket for LAN addresses: a dual-mode IPv6 socket can
        // be intercepted/misrouted on some networks, and discovery is IPv4.
        var client = IPAddress.TryParse(ipAddress, out var ip) &&
                     ip.AddressFamily == AddressFamily.InterNetwork
            ? new TcpClient(AddressFamily.InterNetwork)
            : new TcpClient();
        try
        {
            await client.ConnectAsync(ipAddress, port, ct).ConfigureAwait(false);
            var session = await HandshakeAsync(client, isClientRole: true, ct,
                    expectedDeviceId, expectedFingerprint)
                .ConfigureAwait(false);
            if (!RegisterAndRun(session))
            {
                // A duplicate fresh session already exists; RegisterAndRun
                // closed this new socket and kept the live one.
                lock (_lock)
                {
                    var live = _sessions.Values.FirstOrDefault(
                        x => x.Peer.DeviceId == session.Peer.DeviceId &&
                             x.Peer.Fingerprint == session.Peer.Fingerprint);
                    if (live is not null) return live.Peer;
                }
            }
            return session.Peer;
        }
        catch
        {
            try { client.Dispose(); } catch { }
            throw;
        }
    }

    private async Task AcceptLoopAsync(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            TcpClient client;
            try { client = await _listener!.AcceptTcpClientAsync(ct).ConfigureAwait(false); }
            catch { return; }
            string remoteIp = (client.Client.RemoteEndPoint as IPEndPoint)
                ?.Address.ToString() ?? "?";
            lock (_lock)
            {
                if (_handshakesByIp.GetValueOrDefault(remoteIp) >= 2)
                {
                    try { client.Dispose(); } catch { }
                    continue;
                }
                _handshakesByIp[remoteIp] =
                    _handshakesByIp.GetValueOrDefault(remoteIp) + 1;
            }
            if (!_handshakeGate.Wait(0))
            {
                // Connection-flood guard: never spawn unbounded handshake
                // tasks/sockets for a hostile LAN device.
                lock (_lock) _handshakesByIp[remoteIp]--;
                try { client.Dispose(); } catch { }
                continue;
            }
            _ = Task.Run(async () =>
            {
                try
                {
                    var session = await HandshakeAsync(client, isClientRole: false, ct)
                        .ConfigureAwait(false);
                    RegisterAndRun(session);
                }
                catch (Exception ex)
                {
                    Log?.Invoke($"Incoming connection rejected: {ex.Message}");
                    try { client.Dispose(); } catch { }
                }
                finally
                {
                    _handshakeGate.Release();
                    lock (_lock)
                    {
                        if (_handshakesByIp.TryGetValue(remoteIp, out int n) &&
                            n <= 1) _handshakesByIp.Remove(remoteIp);
                        else _handshakesByIp[remoteIp] = n - 1;
                    }
                }
            }, ct);
        }
    }

    private JsonObject HelloJson(int version, byte[] ephemeralPublicKey, byte[] nonce) =>
        new()
        {
            ["type"] = "hello",
            ["version"] = version,
            ["deviceId"] = _identity.DeviceId,
            ["name"] = _identity.Name,
            ["platform"] = _options.Platform,
            ["pubKey"] = Convert.ToBase64String(_identity.PublicKey),
            // Fresh ephemeral P-256 key + 16-byte nonce on every hello,
            // both roles (forward secrecy; bound by the v6 commitment).
            ["eph"] = Convert.ToBase64String(ephemeralPublicKey),
            ["nonce"] = Convert.ToBase64String(nonce),
            ["guest"] = false,
        };

    private static JsonObject CommitJson(byte[] commit) => new()
    {
        ["type"] = "commit",
        ["version"] = Protocol.HelloVersion,
        ["commit"] = Convert.ToBase64String(commit),
    };

    /// <summary>Canonical base64 only (exact length, padded, re-encode
    /// matches): key/commitment material must have exactly one accepted
    /// encoding, never whitespace/junk-tolerant variants.</summary>
    private static byte[]? StrictBase64(string text, int expectedLength)
    {
        if (text.Length == 0 || text.Length > 200) return null;
        byte[] decoded;
        try { decoded = Convert.FromBase64String(text); }
        catch { return null; }
        if (decoded.Length != expectedLength) return null;
        return Convert.ToBase64String(decoded) == text ? decoded : null;
    }

    private static byte[] ParseHelloKey(string text, string field)
    {
        byte[] key = StrictBase64(text, 65)
            ?? throw new IOException($"hello {field} invalid");
        if (key[0] != 0x04)
            throw new IOException($"hello {field} is not a P-256 point");
        try
        {
            using var validated = LinkCrypto.ImportPublicKey(key);
        }
        catch { throw new IOException($"hello {field} is not on the P-256 curve"); }
        return key;
    }

    /// <summary>Read one plaintext handshake frame (commit or hello).
    /// Duplicate keys are rejected: parser differentials between
    /// implementations must not create two readings of a handshake.</summary>
    private static async Task<JsonObject> ReadPlainJsonAsync(
        Stream stream, CancellationToken ct, string what)
    {
        var bytes = await Framing.ReadFrameAsync(stream, Protocol.MaxHelloBytes, ct)
            .ConfigureAwait(false)
            ?? throw new IOException($"Peer closed during {what}");
        string text = Encoding.UTF8.GetString(bytes);
        JsonObject msg;
        try
        {
            msg = JsonNode.Parse(text) as JsonObject
                ?? throw new IOException($"{what} is not a JSON object");
        }
        catch (Exception ex) when (ex is not IOException)
        {
            throw new IOException($"Malformed {what}", ex);
        }
        foreach (string field in new[] { "type", "version", "commit", "deviceId",
                     "name", "platform", "pubKey", "eph", "nonce", "guest",
                     "guestCode" })
            // "field": with the colon, so the commit frame's
            // "type":"commit" value is not counted as a duplicate field.
            if (System.Text.RegularExpressions.Regex.Matches(
                    text, "\"" + field + "\"\\s*:").Count > 1)
                throw new IOException($"{what} duplicate {field}");
        return msg;
    }

    /// <summary>Strict JSON integer version: 6 only, never 6.0 or "6".</summary>
    private static bool TryStrictVersion(JsonObject msg, out long version)
    {
        version = 0;
        return msg["version"] is JsonValue value &&
               value.TryGetValue<long>(out version);
    }

    private static byte[] ParseCommitFrame(JsonObject msg)
    {
        if (SafeStr(msg, "type") != "commit" ||
            !TryStrictVersion(msg, out long version) ||
            version != Protocol.HelloVersion)
            throw new IOException(
                "Peer did not answer with a v6 commit; update the other app");
        return StrictBase64(SafeStr(msg, "commit"), 32)
            ?? throw new IOException("commit frame commitment invalid");
    }

    private async Task<Session> HandshakeAsync(TcpClient client, bool isClientRole,
        CancellationToken ct,
        string? expectedDeviceId = null, string? expectedFingerprint = null)
    {
        client.NoDelay = true;
        // Roomy buffers so a remote_input burst is absorbed by the
        // socket instead of back-pressuring the phone into a stall.
        try
        {
            client.ReceiveBufferSize = 512 * 1024;
            client.SendBufferSize = 512 * 1024;
        }
        catch { /* buffer sizing is best-effort */ }
        var stream = client.GetStream();
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeout.CancelAfter(TimeSpan.FromSeconds(10));
        using var ephemeral = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
        byte[] myEphemeralPub = LinkCrypto.ExportPublicKey(ephemeral);
        byte[] myNonce = RandomNumberGenerator.GetBytes(16);
        // Our commitment binds exactly the hello fields we will reveal:
        // raw deviceId/name/platform, identity+eph keys, nonce, guest 0.
        byte[] myCommit = LinkCrypto.Commitment(Protocol.HelloVersion,
            _identity.DeviceId, _identity.Name, _options.Platform,
            _identity.PublicKey, myEphemeralPub, myNonce);

        // v6 commitment round (PROTOCOL.md): initiator commit, responder
        // commit, initiator hello v6, responder hello v6. The initiator
        // ALWAYS commits first; an old responder answering hello-first
        // fails ParseCommitFrame and the connection closes, by design.
        // The responder also accepts a direct pre-v6 hello, but only from
        // an exact trusted deviceId+fingerprint (checked below, before
        // our hello reply); new pairing without commitment is refused.
        bool commitProtocol;
        byte[]? peerCommit = null;
        JsonObject hello;
        if (isClientRole)
        {
            await Framing.WriteFrameAsync(stream,
                Encoding.UTF8.GetBytes(CommitJson(myCommit).ToJsonString()),
                timeout.Token).ConfigureAwait(false);
            var commitMsg = await ReadPlainJsonAsync(stream, timeout.Token, "commit")
                .ConfigureAwait(false);
            peerCommit = ParseCommitFrame(commitMsg);
            commitProtocol = true;
            await Framing.WriteFrameAsync(stream,
                Encoding.UTF8.GetBytes(HelloJson(Protocol.HelloVersion,
                    myEphemeralPub, myNonce).ToJsonString()),
                timeout.Token).ConfigureAwait(false);
            hello = await ReadPlainJsonAsync(stream, timeout.Token, "hello")
                .ConfigureAwait(false);
        }
        else
        {
            var first = await ReadPlainJsonAsync(stream, timeout.Token, "handshake")
                .ConfigureAwait(false);
            if (SafeStr(first, "type") == "commit")
            {
                peerCommit = ParseCommitFrame(first);
                commitProtocol = true;
                await Framing.WriteFrameAsync(stream,
                    Encoding.UTF8.GetBytes(CommitJson(myCommit).ToJsonString()),
                    timeout.Token).ConfigureAwait(false);
                hello = await ReadPlainJsonAsync(stream, timeout.Token, "hello")
                    .ConfigureAwait(false);
            }
            else
            {
                commitProtocol = false;
                hello = first;
            }
        }
        if (SafeStr(hello, "type") != "hello")
            throw new IOException("Handshake frame is not hello");
        // Type-confused fields reject, never coerce: two readings of a
        // hello between implementations must be impossible.
        if ((hello["version"] is not null && !TryStrictVersion(hello, out _)) ||
            (hello["guest"] is not null &&
             !(hello["guest"] is JsonValue gv && gv.TryGetValue<bool>(out _))) ||
            (hello["deviceId"] is not null &&
             !(hello["deviceId"] is JsonValue dv && dv.TryGetValue<string>(out _))) ||
            (hello["name"] is not null &&
             !(hello["name"] is JsonValue nmv && nmv.TryGetValue<string>(out _))) ||
            (hello["platform"] is not null &&
             !(hello["platform"] is JsonValue pfv && pfv.TryGetValue<string>(out _))) ||
            (hello["pubKey"] is not null &&
             !(hello["pubKey"] is JsonValue pv && pv.TryGetValue<string>(out _))))
            throw new IOException("hello field type confusion");
        bool hasVersion = TryStrictVersion(hello, out long versionValue);
        int peerVersion = !hasVersion || versionValue == 0
            ? 1 : (int)Math.Clamp(versionValue, -1, 999);
        if (commitProtocol && !(hasVersion && versionValue == Protocol.HelloVersion))
            throw new IOException("hello v6 version must be the strict integer 6");
        if (!commitProtocol && versionValue >= Protocol.HelloVersion)
            throw new IOException(
                "Direct hello version >=6 refused; commitment round required");
        if (peerVersion < 1)
            throw new IOException("Unsupported protocol version");
        // Guest send was removed: guest:true is rejected always, in both
        // roles and both handshake shapes, and a stray guestCode field is
        // refused rather than ignored.
        if (SafeBool(hello, "guest") || hello["guestCode"] is not null)
            throw new IOException("Guest send is not supported; pair with the SAS code");

        // RAW hello fields: the commitment is verified against these
        // exact strings, before any cleaning/casing/canonicalization.
        string peerIdRaw = SafeStr(hello, "deviceId");
        string rawName = SafeStr(hello, "name");
        string rawPlatform = SafeStr(hello, "platform");
        if (commitProtocol &&
            (hello["name"] is null || rawName.Length > 128 ||
             hello["platform"] is null || rawPlatform.Length > 32))
            throw new IOException("hello v6 name/platform invalid");
        if (!Guid.TryParse(peerIdRaw, out var peerGuid))
            throw new IOException("hello deviceId is not a UUID");
        // Canonical form only: GUID format variants (uppercase/braced)
        // must not bypass duplicate/trust/self checks.
        string peerId = peerGuid.ToString();
        string peerName = CleanPeerText(rawName, 80);
        if (peerName.Length == 0) peerName = "Unknown";
        string peerPlatform = rawPlatform.ToLowerInvariant();
        if (peerPlatform is not ("android" or "windows")) peerPlatform = "unknown";
        byte[] peerPub = ParseHelloKey(SafeStr(hello, "pubKey"), "pubKey");
        // Ephemeral fields. No eph = legacy peer (direct hello only, rules
        // below); eph without a valid 16-byte nonce, or nonce without
        // eph, is a malformed/hostile hello. Type-confused eph/nonce
        // (number/object/array) is a downgrade attempt, not legacy:
        // present-but-not-string rejects.
        if ((hello["eph"] is not null && hello["eph"] is not JsonValue) ||
            (hello["nonce"] is not null && hello["nonce"] is not JsonValue) ||
            (hello["eph"] is JsonValue ev && !ev.TryGetValue<string>(out _)) ||
            (hello["nonce"] is JsonValue nv && !nv.TryGetValue<string>(out _)))
            throw new IOException("hello eph/nonce type confusion");
        string ephText = SafeStr(hello, "eph");
        string nonceText = SafeStr(hello, "nonce");
        bool legacy = ephText.Length == 0;
        if (commitProtocol && legacy)
            throw new IOException("hello v6 without eph");
        if (legacy && peerVersion >= 5)
            throw new IOException(
                "hello version >=5 without eph is a downgrade attempt");
        byte[]? peerEph = null;
        byte[]? peerNonce = null;
        if (legacy)
        {
            if (nonceText.Length != 0)
                throw new IOException("hello nonce without eph");
        }
        else
        {
            peerEph = ParseHelloKey(ephText, "eph");
            peerNonce = StrictBase64(nonceText, 16)
                ?? throw new IOException("hello nonce invalid");
        }

        if (peerId == _identity.DeviceId)
            throw new IOException("Refusing to connect to ourselves");

        bool alreadyTrusted = _trusted.IsTrusted(peerId, peerPub);
        if (!commitProtocol && !alreadyTrusted)
            throw new IOException(
                "New pairing requires the v6 commitment handshake; update the other app");
        string peerFingerprint = LinkCrypto.Fingerprint(peerPub);
        // Auto-connect / trusted manual connect must reach the EXPECTED
        // device: discovery is unauthenticated, so a spoofed announcement
        // must not redirect us to an attacker's pairing prompt.
        if (expectedDeviceId is not null &&
            TrustedStore.Canon(expectedDeviceId) != peerId)
            throw new IOException("Connected device is not the expected device");
        if (expectedFingerprint is not null &&
            !string.Equals(expectedFingerprint, peerFingerprint,
                StringComparison.OrdinalIgnoreCase))
            throw new IOException("Connected device key is not the expected key");
        // Relay-malleable deviceId: a key already trusted under another ID
        // must not be re-registered under an attacker-chosen ID.
        var byFingerprint = _trusted.FindByFingerprint(peerFingerprint);
        if (byFingerprint is not null && byFingerprint.DeviceId != peerId)
            throw new IOException(
                "Device key is already paired under a different device id");
        if (alreadyTrusted)
        {
            // Display/automate with the stored identity, not hello claims.
            var stored = _trusted.Find(peerId);
            if (stored is not null)
            {
                peerName = stored.Name;
                peerPlatform = stored.Platform;
            }
        }
        // eph must be a fresh key, never the identity key (or ours).
        if (peerEph is not null &&
            (peerEph.SequenceEqual(peerPub) ||
             peerEph.SequenceEqual(_identity.PublicKey) ||
             peerEph.SequenceEqual(myEphemeralPub) ||
             (peerNonce is not null && peerNonce.SequenceEqual(myNonce))))
            throw new IOException("hello ephemeral key/nonce reuse");
        // Eph-pinning: once this device+key proved forward secrecy,
        // legacy format is refused (downgrade/reflection surface closed
        // for that device). Direct eph hellos from a trusted peer keep
        // the old v5 derivation; only the no-eph legacy form is pinned.
        if (legacy && alreadyTrusted &&
            _trusted.HasSeenForwardSecret(peerId, peerPub))
            throw new IOException(
                "Legacy downgrade refused: device already proved forward secrecy; update the other app");
        if (legacy && !alreadyTrusted)
            throw new IOException(
                "Legacy peer without ephemeral key is not already trusted; update the other app");
        if (commitProtocol)
        {
            // The reveal must match the commitment exactly, over the RAW
            // received name/platform/deviceId strings.
            byte[] expectedCommit = LinkCrypto.Commitment(
                Protocol.HelloVersion, peerIdRaw, rawName, rawPlatform,
                peerPub, peerEph!, peerNonce!);
            if (!CryptographicOperations.FixedTimeEquals(peerCommit!, expectedCommit))
                throw new IOException(
                    "Peer changed its hello after committing; closing");
        }
        if (!isClientRole)
            await Framing.WriteFrameAsync(stream,
                Encoding.UTF8.GetBytes(HelloJson(
                    commitProtocol
                        ? Protocol.HelloVersion
                        : Protocol.LegacyDirectHelloVersion,
                    myEphemeralPub, myNonce).ToJsonString()),
                timeout.Token).ConfigureAwait(false);

        var staticSecret = LinkCrypto.SharedSecret(_identity.Key, peerPub);
        string initiatorId = isClientRole ? _identity.DeviceId : peerId;
        string responderId = isClientRole ? peerId : _identity.DeviceId;
        byte[] initiatorPub = isClientRole ? _identity.PublicKey : peerPub;
        byte[] responderPub = isClientRole ? peerPub : _identity.PublicKey;
        byte[] sessionKey;
        string sas;
        if (legacy)
        {
            // Direct trusted no-eph hello: old static-static derivation.
            sessionKey = LinkCrypto.SessionKey(staticSecret, initiatorId, responderId);
            sas = LinkCrypto.Sas(initiatorPub, responderPub);
        }
        else if (commitProtocol)
        {
            var ephemeralSecret = LinkCrypto.SharedSecret(ephemeral, peerEph!);
            byte[] transcript = LinkCrypto.Transcript(
                isClientRole ? myCommit : peerCommit!,
                isClientRole ? peerCommit! : myCommit);
            sessionKey = LinkCrypto.SessionSecretV6(
                staticSecret, ephemeralSecret, transcript);
            sas = LinkCrypto.SasV6(transcript);
            CryptographicOperations.ZeroMemory(ephemeralSecret);
            CryptographicOperations.ZeroMemory(transcript);
        }
        else
        {
            // Direct trusted eph hello: old v5 forward-secret derivation.
            var ephemeralSecret = LinkCrypto.SharedSecret(ephemeral, peerEph!);
            byte[] nonceInitiator = isClientRole ? myNonce : peerNonce!;
            byte[] nonceResponder = isClientRole ? peerNonce! : myNonce;
            byte[] initiatorEph = isClientRole ? myEphemeralPub : peerEph!;
            byte[] responderEph = isClientRole ? peerEph! : myEphemeralPub;
            sessionKey = LinkCrypto.ForwardSecretSessionKey(
                staticSecret, ephemeralSecret, nonceInitiator, nonceResponder);
            sas = LinkCrypto.SasV1(initiatorPub, responderPub,
                initiatorEph, responderEph);
            CryptographicOperations.ZeroMemory(ephemeralSecret);
        }
        CryptographicOperations.ZeroMemory(staticSecret);

        var peer = new PeerInfo
        {
            DeviceId = peerId,
            Name = peerName,
            Platform = peerPlatform,
            RemoteAddress = (client.Client.RemoteEndPoint as IPEndPoint)?.Address.ToString() ?? "",
            Sas = sas,
            Fingerprint = peerFingerprint,
            ProtocolVersion = peerVersion,
            IsTrusted = alreadyTrusted,
            IsLegacySession = legacy,
        };
        var session = new Session(this, client, stream, sessionKey, peer, peerPub,
            isClientRole, legacy, commitProtocol);
        await AuthenticateSessionAsync(session, timeout.Token).ConfigureAwait(false);
        peer.IsAuthenticated = true;
        if (!legacy && alreadyTrusted)
        {
            try { _trusted.MarkForwardSecret(peerId, peerPub); } catch { }
        }
        return session;
    }

    /// <summary>Key-confirmation before registration/trust/events: the
    /// peer must send a valid encrypted frame (we solicit ping/pong).
    /// Copying a trusted deviceId + public key is not enough. A non-pong
    /// first frame is queued and dispatched after registration.</summary>
    private async Task AuthenticateSessionAsync(Session session, CancellationToken ct)
    {
        using var authTimeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
        authTimeout.CancelAfter(TimeSpan.FromSeconds(10));
        await session.SendJsonAsync(new JsonObject { ["type"] = "ping" })
            .ConfigureAwait(false);
        int bad = 0;
        for (int i = 0; i < 20; i++)
        {
            byte[]? payload = await Framing.ReadFrameAsync(
                session.Stream, Protocol.MaxFrameBytes, authTimeout.Token)
                .ConfigureAwait(false);
            if (payload is null)
                throw new IOException("Peer closed before key confirmation");
            if (session.Peer.IsLegacySession && IsReplay(payload)) continue;
            byte[] plain;
            try { plain = session.DecryptIncoming(payload); }
            catch
            {
                if (++bad >= 5)
                    throw new IOException("Peer failed key confirmation");
                continue;
            }
            if (plain.Length == 0) continue;
            if (plain[0] == (byte)'J')
            {
                try
                {
                    var msg = JsonNode.Parse(
                        Encoding.UTF8.GetString(plain, 1, plain.Length - 1)) as JsonObject;
                    string type = msg is null ? "" : SafeStr(msg, "type");
                    if (type == "ping")
                    {
                        await session.SendJsonAsync(
                            new JsonObject { ["type"] = "pong" }).ConfigureAwait(false);
                        return; // valid encrypted ping proves the key
                    }
                    if (type == "pong") return;
                }
                catch { /* queued below; read loop isolates bad JSON */ }
            }
            session.InitialPlainFrames.Enqueue(plain);
            return;
        }
        throw new IOException("Peer failed key confirmation");
    }

    /// <returns>false when a fresh duplicate session already exists and
    /// this new socket was closed instead of replacing it.</returns>
    private static string SessionKeyOf(Session s) =>
        s.Peer.DeviceId + "|" + s.Peer.Fingerprint;

    private bool RegisterAndRun(Session session)
    {
        lock (_lock)
        {
            string sessionKey = SessionKeyOf(session);
            bool replacing = _sessions.ContainsKey(sessionKey);
            int unpaired = _sessions.Values.Count(s => !s.Peer.IsTrusted);
            if (!replacing && (_sessions.Count >= 16 ||
                (!session.Peer.IsTrusted && unpaired >= 4)))
            {
                session.SuppressDisconnectedEvent = true;
                session.Close();
                return false;
            }
            // Sessions are keyed by deviceId+fingerprint: a new-key
            // pairing attempt claiming a trusted deviceId coexists and
            // can NEVER evict the live trusted session.
            if (_sessions.TryGetValue(sessionKey, out var old) &&
                old.Peer.IsConnected)
            {
                var oldAge = DateTimeOffset.Now - old.Peer.LastSeenAt;
                bool sameTrustedKey = old.Peer.IsTrusted && session.Peer.IsTrusted &&
                    old.Peer.Fingerprint == session.Peer.Fingerprint;
                // Keep-live dedupe for a genuinely live session: same
                // trusted key (both sides auto-connecting), or any
                // duplicate arriving while the trusted session was heard
                // from seconds ago (flap/hijack protection). A fresh
                // pairing attempt against a zombie session (silent >10s,
                // e.g. phone unpaired and reconnects with a new key)
                // replaces it and shows SAS again instead of dying as a
                // silent "duplicate".
                // An unpaired/new-key session NEVER evicts a live
                // trusted session, however silent: keepalive makes
                // LastSeenAt routinely >10s old, and eviction was a
                // LAN disconnect + pairing-prompt spoof.
                bool keepLive = oldAge < TimeSpan.FromSeconds(40);
                if (keepLive)
                {
                    Log?.Invoke($"Duplicate connection from {session.Peer.Name} ignored; live session kept");
                    session.SuppressDisconnectedEvent = true;
                    if (!session.Peer.IsTrusted)
                    {
                        // Visible result, not a dead pair button: tell the
                        // new socket to retry shortly, then close it.
                        _ = Task.Run(async () =>
                        {
                            try
                            {
                                await session.SendJsonAsync(new JsonObject
                                {
                                    ["type"] = "pair_result",
                                    ["accepted"] = false,
                                    ["reason"] = "busy_retry",
                                }).ConfigureAwait(false);
                            }
                            catch { }
                            session.Close();
                        });
                    }
                    else
                    {
                        session.Close();
                    }
                    return false;
                }
                // Stale/zombie session replaced by a reconnect: this is
                // NOT a disconnect, so PeerDisconnected must not fire.
                old.SuppressDisconnectedEvent = true;
                old.Close();
            }
            session.Registered = true;
            _sessions[sessionKey] = session;
        }
        try { PeerConnected?.Invoke(session.Peer); }
        catch (Exception ex) { Log?.Invoke($"PeerConnected handler failed: {ex.Message}"); }
        if (session.Peer.IsTrusted)
        {
            try { _trusted.Touch(session.Peer.DeviceId); } catch { }
            _ = session.SendStatusAsync();
        }
        else
        {
            _ = RunPairingApprovalAsync(session);
        }
        _ = session.ReadLoopAsync();
        _ = session.KeepAliveLoopAsync();
        return true;
    }

    private async Task RunPairingApprovalAsync(Session session)
    {
        string cooldownKey = session.Peer.RemoteAddress + "|" + session.Peer.Fingerprint;
        lock (_lock)
        {
            if (_pairingCooldownUntil.TryGetValue(cooldownKey, out var until) &&
                DateTimeOffset.Now < until)
            {
                try
                {
                    _ = session.SendJsonAsync(new JsonObject
                    {
                        ["type"] = "pair_result", ["accepted"] = false,
                        ["reason"] = "cooldown",
                    });
                }
                catch { }
                session.Close();
                return;
            }
        }
        if (Interlocked.Increment(ref _pairingApprovalsInFlight) > 1)
        {
            Interlocked.Decrement(ref _pairingApprovalsInFlight);
            try
            {
                await session.SendJsonAsync(new JsonObject
                {
                    ["type"] = "pair_result", ["accepted"] = false,
                    ["reason"] = "busy_retry",
                }).ConfigureAwait(false);
            }
            catch { }
            session.Close();
            return;
        }
        try
        {
        bool approved;
        string? failure = null;
        try
        {
            // Bounded wait: a pairing dialog nobody answers must end with
            // a visible timeout result, not a phone button that does
            // nothing forever.
            approved = await _approvals.ApprovePairingAsync(
                new PairingRequest(session.Peer, session.Peer.Sas), session.Token)
                .WaitAsync(TimeSpan.FromSeconds(60), session.Token)
                .ConfigureAwait(false);
        }
        catch (TimeoutException)
        {
            approved = false;
            failure = "timeout";
        }
        catch (Exception ex)
        {
            approved = false;
            failure = "rejected";
            Log?.Invoke($"Pairing approval for {session.Peer.Name} failed: {ex.Message}");
        }
        if (!session.Peer.IsConnected) return;
        if (!approved)
        {
            string reason = failure ?? "rejected";
            try
            {
                await session.SendJsonAsync(new JsonObject
                {
                    ["type"] = "pair_result", ["accepted"] = false,
                    ["reason"] = reason,
                }).ConfigureAwait(false);
            }
            catch { }
            lock (_lock)
                _pairingCooldownUntil[cooldownKey] =
                    DateTimeOffset.Now.AddMinutes(2);
            PairingCompleted?.Invoke(session.Peer, false, reason);
            session.Close();
            return;
        }
        session.LocalApproved = true;
        session.LocalApprovedAt = DateTimeOffset.Now;
        Log?.Invoke($"Pairing approved locally for {session.Peer.Name}; " +
                    $"remote confirmed={session.RemoteConfirmed}");
        // ALWAYS tell the phone we confirmed, whichever side opened the
        // TCP connection. Android only sets peerConfirmed on pair_confirm
        // and ignores a bare pair_result, so gating this on IsClientRole
        // deadlocked every phone-initiated pairing: laptop confirms,
        // phone confirms, PC finalizes and acks, phone ignores the ack
        // and waits forever. (Ziad's v1.0.0 report.)
        await session.SendJsonAsync(new JsonObject
        {
            ["type"] = "pair_confirm", ["sas"] = session.Peer.Sas,
        }).ConfigureAwait(false);
        // Always ack pair_result once both sides confirmed, whichever
        // order confirmations arrived in. The old client-role path
        // stored trust but sent no result, leaving the phone's
        // "code matches, pair" button apparently dead.
        await TryFinalizePairingAsync(session, sendResult: true)
            .ConfigureAwait(false);
        }
        finally { Interlocked.Decrement(ref _pairingApprovalsInFlight); }
    }

    private async Task TryFinalizePairingAsync(Session session, bool sendResult)
    {
        await session.PairingGate.WaitAsync().ConfigureAwait(false);
        try { await TryFinalizePairingCoreAsync(session, sendResult).ConfigureAwait(false); }
        finally { session.PairingGate.Release(); }
    }

    private async Task TryFinalizePairingCoreAsync(Session session, bool sendResult)
    {
        // Confirmations are bound to this session's ephemeral keys and
        // SAS, so they stay valid while the session lives. Expiring one
        // side after 60s stranded the session live-but-untrusted
        // forever when the two people confirmed >60s apart: phone
        // trusted the PC, PC auto-rejected every file as not_paired,
        // security list stayed empty. The approval dialog itself is
        // already time-bounded; once given, it counts.
        if (session.Peer.IsTrusted)
        {
            // Re-pair confirmation for an already-trusted peer: ack it.
            // Returning silently left the phone waiting forever after a
            // phone-side unpair ("connecting works only once").
            if (sendResult && session.RemoteConfirmed)
            {
                await session.SendJsonAsync(new JsonObject
                {
                    ["type"] = "pair_result", ["accepted"] = true,
                }).ConfigureAwait(false);
                PairingCompleted?.Invoke(session.Peer, true, null);
                await session.SendStatusAsync().ConfigureAwait(false);
            }
            // Reset so a later pair_confirm (phone unpaired again) shows
            // SAS approval fresh instead of silently reusing this one.
            session.LocalApproved = false;
            session.RemoteConfirmed = false;
            return;
        }
        // Establishment requires BOTH confirmations: a peer's
        // pair_result/pair_confirm alone (RemoteConfirmed) never trusts,
        // and local approval alone never trusts either.
        if (!session.LocalApproved || !session.RemoteConfirmed) return;
        try
        {
            _trusted.Trust(session.Peer.DeviceId, session.Peer.Name,
                session.Peer.Platform, session.PeerPublicKey);
        }
        catch (Exception ex)
        {
            Log?.Invoke($"Pairing trust save failed for {session.Peer.Name}: {ex.Message}");
            try
            {
                await session.SendJsonAsync(new JsonObject
                {
                    ["type"] = "pair_result", ["accepted"] = false,
                    ["reason"] = "trust_save_failed",
                }).ConfigureAwait(false);
            }
            catch { }
            PairingCompleted?.Invoke(session.Peer, false, "trust_save_failed");
            session.Close();
            return;
        }
        if (!session.Peer.IsLegacySession)
        {
            try { _trusted.MarkForwardSecret(session.Peer.DeviceId,
                session.PeerPublicKey); } catch { }
        }
        session.Peer.IsTrusted = true;
        List<Session> superseded;
        lock (_lock) superseded = _sessions.Values
            .Where(x => x != session &&
                        x.Peer.DeviceId == session.Peer.DeviceId)
            .ToList();
        foreach (var old in superseded)
        {
            old.SuppressDisconnectedEvent = true;
            old.Close();
        }
        if (sendResult && !session.PairResultSent)
        {
            session.PairResultSent = true;
            await session.SendJsonAsync(new JsonObject
            {
                ["type"] = "pair_result", ["accepted"] = true,
            }).ConfigureAwait(false);
        }
        PairingCompleted?.Invoke(session.Peer, true, null);
        await session.SendStatusAsync().ConfigureAwait(false);
        session.LocalApproved = false;
        session.RemoteConfirmed = false;
    }

    public void Disconnect(string deviceId)
    {
        List<Session> matches;
        lock (_lock) matches = _sessions.Values
            .Where(x => x.Peer.DeviceId == TrustedStore.Canon(deviceId))
            .ToList();
        foreach (var s in matches) s.Close();
    }

    /// <summary>Delete trust immediately, tell the phone (so it clears
    /// its side too instead of auto-reconnecting into a fresh pairing
    /// prompt), and drop any live session.</summary>
    public void Unpair(string deviceId)
    {
        _trusted.Unpair(deviceId);
        List<Session> matches;
        lock (_lock) matches = _sessions.Values
            .Where(x => x.Peer.DeviceId == TrustedStore.Canon(deviceId))
            .ToList();
        foreach (var session in matches) _ = SendUnpairThenCloseAsync(session);
    }

    private static async Task SendUnpairThenCloseAsync(Session session)
    {
        try
        {
            await session.SendJsonAsync(new JsonObject { ["type"] = "unpair" })
                .WaitAsync(TimeSpan.FromSeconds(2)).ConfigureAwait(false);
        }
        catch { /* best effort: local trust is already gone */ }
        session.Close();
    }

    /// <summary>
    /// Panic button: unpair every trusted device and drop every live
    /// session immediately. Returns how many trusted
    /// devices were unpaired. The next connection from anyone is a fresh
    /// pairing with SAS confirmation.
    /// </summary>
    public int PanicDisconnectAll()
    {
        WebcamGate.ResetAll();
        var trusted = _trusted.Devices;
        foreach (var device in trusted) _trusted.Unpair(device.DeviceId);
        List<Session> sessions;
        lock (_lock) { sessions = _sessions.Values.ToList(); _sessions.Clear(); }
        foreach (var session in sessions) _ = SendUnpairThenCloseAsync(session);
        Log?.Invoke($"Panic: unpaired {trusted.Count} device(s), dropped {sessions.Count} session(s)");
        return trusted.Count;
    }

    // ---------------------------------------------------------------- sending

    private List<Session> TargetSessions(string? deviceId, bool trustedOnly = true)
    {
        lock (_lock)
            return _sessions.Values
                .Where(s => s.Peer.IsConnected)
                .Where(s => deviceId is null || s.Peer.DeviceId == deviceId)
                .Where(s => !trustedOnly || s.Peer.IsTrusted)
                .ToList();
    }

    private async Task<int> SendToAsync(string? deviceId, JsonObject msg)
    {
        int sent = 0;
        foreach (var s in TargetSessions(deviceId))
        {
            await s.SendJsonAsync(msg).ConfigureAwait(false);
            sent++;
        }
        return sent;
    }

    /// <summary>User-initiated sends must never succeed silently into
    /// the void: zero trusted targets is an error the UI shows, and
    /// the send box keeps its text.</summary>
    private async Task SendToRequiredAsync(string? deviceId, JsonObject msg)
    {
        if (await SendToAsync(deviceId, msg).ConfigureAwait(false) == 0)
            throw new InvalidOperationException(
                "No trusted device is connected right now");
    }

    public Task SendTextAsync(string body, string? deviceId = null) =>
        SendToRequiredAsync(deviceId, new JsonObject { ["type"] = "text", ["body"] = body });

    /// <summary>«افتح كرابط هناك»: the phone opens the link DIRECTLY in
    /// its browser. The old "link" type only landed in clipboard history
    /// + a notification on Android, which read as a dead button; the
    /// dedicated "link_open" type is the explicit open-now instruction,
    /// sent only to trusted connected phones and never silently.</summary>
    public Task SendLinkAsync(string url, string? deviceId = null)
    {
        string? normalized = NormalizeLink(url);
        if (normalized is null)
            throw new ArgumentException("Only http/https links can be sent", nameof(url));
        return SendToRequiredAsync(deviceId,
            new JsonObject { ["type"] = "link_open", ["url"] = normalized });
    }

    public Task SendClipboardAsync(string body, string? deviceId = null) =>
        SendToRequiredAsync(deviceId, new JsonObject { ["type"] = "clipboard", ["body"] = body });

    /// <summary>Ask the phone to publish its current media state now
    /// (tab opened / just connected), instead of waiting for the next
    /// track change. Old phones ignore the unknown type.</summary>
    public Task SendMediaRequestAsync(string? deviceId = null) =>
        SendToAsync(deviceId, new JsonObject { ["type"] = "media_request" });

    public Task SendRingAsync(string deviceId) =>
        SendToAsync(deviceId, new JsonObject { ["type"] = "ring" });

    public Task SendStatusAsync(int battery = -1, bool charging = false, string? deviceId = null) =>
        SendToAsync(deviceId, new JsonObject
        {
            ["type"] = "status", ["name"] = _identity.Name,
            ["battery"] = battery, ["charging"] = charging,
        });

    // ------------------------------------------------------------ v0.2 sends

    public Task SendNotificationReplyAsync(string deviceId, string notificationId, string text) =>
        SendToAsync(deviceId, new JsonObject
        {
            ["type"] = "notification_reply", ["id"] = notificationId, ["text"] = text,
        });

    public Task SendNotificationDismissAsync(string deviceId, string notificationId) =>
        SendToAsync(deviceId, new JsonObject
        {
            ["type"] = "notification_dismiss", ["id"] = notificationId,
        });

    public Task SendMediaControlAsync(string deviceId, string action)
    {
        if (action is not ("play_pause" or "next" or "previous" or
            "volume_up" or "volume_down" or "mute"))
            throw new ArgumentException("Unknown media action", nameof(action));
        return SendToAsync(deviceId, new JsonObject
        {
            ["type"] = "media_control", ["action"] = action,
        });
    }

    public Task SendMediaStateAsync(MediaState state, string? deviceId = null) =>
        SendToAsync(deviceId, new JsonObject
        {
            ["type"] = "media_state", ["title"] = state.Title, ["artist"] = state.Artist,
            ["app"] = state.App, ["playing"] = state.Playing,
            ["positionMs"] = state.PositionMs, ["durationMs"] = state.DurationMs,
        });

    // ------------------------------------------------ laptop camera -> phone

    /// <summary>Begin a laptop-camera stream to a trusted phone. The gate
    /// dedupes: a phone request and a PC-UI click racing each other start
    /// capture exactly once. Returns false when already starting/streaming
    /// to that device (caller should just re-send the started ack).</summary>
    public bool TryBeginPcWebcam(string deviceId, bool force = false) =>
        WebcamGate.TryBeginStart(deviceId, DateTimeOffset.Now, force,
            WebcamDirection.Pc);

    /// <summary>Announce (PC-initiated start) that the laptop camera is
    /// about to stream, so the phone can open its preview before the
    /// started ack and first frame arrive.</summary>
    public Task SendPcWebcamAnnounceAsync(string deviceId,
        int width = 1280, int height = 720, int fps = 15) =>
        SendToAsync(deviceId, new JsonObject
        {
            ["type"] = "webcam_start",
            ["direction"] = WebcamDirection.Pc.ToWire(),
            ["width"] = Math.Clamp(width, 160, 1280),
            ["height"] = Math.Clamp(height, 120, 720),
            ["fps"] = Math.Clamp(fps, 1, 15),
        });

    /// <summary>webcam_started ack from the camera-owning side (us, the
    /// laptop camera). The phone-camera direction was removed.</summary>
    public async Task SendWebcamStartedAsync(string deviceId,
        WebcamDirection direction, int width, int height, int fps)
    {
        if (direction != WebcamDirection.Pc)
            throw new ArgumentException(
                "Phone-camera streaming was removed", nameof(direction));
        WebcamGate.MarkStreaming(deviceId, direction, width, height);
        await SendToAsync(deviceId, new JsonObject
        {
            ["type"] = "webcam_started",
            ["direction"] = direction.ToWire(),
            ["width"] = width,
            ["height"] = height,
            ["fps"] = Math.Clamp(fps, 1, 15),
        }).ConfigureAwait(false);
    }

    /// <summary>webcam_stopped ack. Also marks the gate idle so a later
    /// start is never blocked by a stale streaming state.</summary>
    public async Task SendWebcamStoppedAsync(string deviceId,
        WebcamDirection direction, string? reason = null)
    {
        if (direction != WebcamDirection.Pc)
            throw new ArgumentException(
                "Phone-camera streaming was removed", nameof(direction));
        WebcamGate.MarkStopped(deviceId, direction);
        var msg = new JsonObject
        {
            ["type"] = "webcam_stopped",
            ["direction"] = direction.ToWire(),
        };
        if (!string.IsNullOrWhiteSpace(reason)) msg["reason"] = reason;
        await SendToAsync(deviceId, msg).ConfigureAwait(false);
    }

    /// <summary>Stop announcement for a PC-initiated stream (the phone
    /// closes its preview on either webcam_stop or the stopped ack).</summary>
    public Task SendPcWebcamStopAnnounceAsync(string deviceId) =>
        SendToAsync(deviceId, new JsonObject
        {
            ["type"] = "webcam_stop",
            ["direction"] = WebcamDirection.Pc.ToWire(),
        });

    /// <summary>
    /// Send one laptop-camera JPEG as a kind V frame. Droppable by design:
    /// if the session send lock is busy (file chunk, control message) the
    /// frame is shed and counted instead of queueing stale video behind
    /// it — a late frame is worthless, and blocking here is how the old
    /// stream wedged. Returns true only when written to the socket.
    /// </summary>
    public async Task<bool> SendWebcamFrameAsync(string deviceId, byte[] jpeg,
        int width = 0, int height = 0)
    {
        var session = TargetSessions(deviceId).FirstOrDefault();
        if (session is null)
        {
            WebcamGate.MarkDropped(WebcamDirection.Pc);
            return false;
        }
        var normalized = JpegFrame.Normalize(jpeg);
        if (normalized is null || normalized.Length + 1 > Protocol.MaxFrameBytes - 64)
        {
            WebcamGate.MarkDropped(WebcamDirection.Pc);
            return false;
        }
        bool sent = await session.TrySendVideoFrameAsync(normalized)
            .ConfigureAwait(false);
        if (sent)
            WebcamGate.MarkFrameSent(DateTimeOffset.Now, normalized.Length,
                width, height);
        else
            WebcamGate.MarkDropped(WebcamDirection.Pc);
        return sent;
    }

    public static bool IsHttpUrl(string? url) =>
        url is { Length: > 0 and <= 8192 } &&
        Uri.TryCreate(url, UriKind.Absolute, out var uri) &&
        (uri.Scheme == Uri.UriSchemeHttp || uri.Scheme == Uri.UriSchemeHttps) &&
        uri.UserInfo.Length == 0 && uri.Host.Length > 0;

    /// <summary>Turn what a person actually pastes into a sendable link:
    /// bare domains (youtube.com, www.…) get https://, the first URL is
    /// extracted from surrounding text, and IDN hosts become punycode
    /// (the phone rejects non-ASCII hosts). Null = not a link.</summary>
    public static string? NormalizeLink(string? input)
    {
        if (string.IsNullOrWhiteSpace(input)) return null;
        foreach (string token in input.Split(
                     new[] { ' ', '\t', '\r', '\n' },
                     StringSplitOptions.RemoveEmptyEntries))
        {
            string candidate = token.Trim().Trim('<', '>', '"', '\'', '(', ')', '[', ']');
            if (candidate.Length == 0 || candidate.Length > 8192) continue;
            if (!candidate.Contains("://", StringComparison.Ordinal))
            {
                // Bare domain only: must look like host.tld[/path] with
                // no @ (that would be an email / userinfo trick).
                string hostPart = candidate.Split('/')[0];
                if (hostPart.Contains('@') || !hostPart.Contains('.') ||
                    hostPart.StartsWith('.') || hostPart.EndsWith('.'))
                    continue;
                candidate = "https://" + candidate;
            }
            if (!Uri.TryCreate(candidate, UriKind.Absolute, out var uri)) continue;
            if (uri.Scheme != Uri.UriSchemeHttp && uri.Scheme != Uri.UriSchemeHttps) continue;
            if (uri.UserInfo.Length > 0 || uri.Host.Length == 0) continue;
            if (!uri.Host.Contains('.') && !uri.IsLoopback) continue;
            var builder = new UriBuilder(uri) { Host = uri.IdnHost };
            string normalized = builder.Uri.AbsoluteUri;
            return normalized.Length <= 8192 ? normalized : null;
        }
        return null;
    }

    internal static string CleanPeerText(string? value, int max) =>
        new string((value ?? "").Where(c => !char.IsControl(c) &&
            c is not ('\u200B' or '\u200C' or '\u200D' or '\u200E' or '\u200F' or
                      '\u202A' or '\u202B' or '\u202C' or '\u202D' or '\u202E' or
                      '\u2066' or '\u2067' or '\u2068' or '\u2069' or '\uFEFF'))
            .Take(max).ToArray()).Trim();

    internal static string CapPeerText(string? value, int max)
    {
        // Strip bidi-override/zero-width spoofing + controls (keep \n\t)
        // from every peer-supplied display string, then cap.
        string text = new string((value ?? "").Where(c =>
            (!char.IsControl(c) || c is '\n' or '\t') &&
            c is not ('\u200B' or '\u200C' or '\u200D' or '\u200E' or
                      '\u200F' or '\u202A' or '\u202B' or '\u202C' or
                      '\u202D' or '\u202E' or '\u2066' or '\u2067' or
                      '\u2068' or '\u2069' or '\uFEFF' or '\u061C' or
                      '\u2060' or '\u180E')).ToArray());
        return text.Length <= max ? text : text[..max];
    }

    /// <summary>Send a file to one trusted peer. Resumes from the offset the
    /// receiver already holds. Returns the transferId. Cancellable via
    /// <see cref="CancelTransferAsync"/> or the token: cancellation sends
    /// transfer_cancel and stops between chunks immediately.</summary>
    public async Task<string> SendFileAsync(string deviceId, string path,
        string kind = "file", CancellationToken ct = default,
        string? transferId = null)
    {
        if (kind is not ("file" or "photo" or "clipboard_image" or "sync" or "scan"))
            throw new ArgumentException("Unknown file kind", nameof(kind));
        if (transferId is not null && !Guid.TryParse(transferId, out _))
            throw new ArgumentException("Transfer id must be a UUID", nameof(transferId));
        var session = TargetSessions(deviceId).FirstOrDefault()
            ?? throw new InvalidOperationException("Device is not connected and trusted");
        if (session.Pending.Count >= 4)
            throw new InvalidOperationException("Too many outgoing transfers already active");
        var info = new FileInfo(path);
        if (!info.Exists) throw new FileNotFoundException("File not found", path);
        if (info.Length > _options.SizeCapBytes)
            throw new InvalidOperationException("File exceeds the configured size cap");
        string sha = await FileNames.Sha256HexAsync(path, ct).ConfigureAwait(false);
        transferId ??= Guid.NewGuid().ToString();
        if (session.Pending.ContainsKey(transferId))
            throw new InvalidOperationException("Transfer id already active");
        var pending = new PendingOutgoing(info.Name, kind);
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(
            ct, pending.Cancel.Token);
        session.Pending[transferId] = pending;
        // Queued/waiting state is visible (and cancellable) from the start,
        // not only once chunks flow.
        TransferProgressChanged?.Invoke(new TransferProgress(
            transferId, info.Name, 0, info.Length, false, session.Peer.Name,
            kind, deviceId));
        try
        {
            await session.SendJsonAsync(new JsonObject
            {
                ["type"] = "file_offer", ["transferId"] = transferId,
                ["name"] = info.Name, ["size"] = info.Length,
                ["sha256"] = sha, ["kind"] = kind,
            }).ConfigureAwait(false);

            long offset = await pending.Accept.Task
                .WaitAsync(TimeSpan.FromMinutes(3), linked.Token)
                .ConfigureAwait(false);
            if (offset < 0 || offset > info.Length)
                throw new IOException($"Receiver asked for invalid resume offset {offset}");

            await using var fs = File.OpenRead(path);
            fs.Seek(offset, SeekOrigin.Begin);
            long sent = offset;
            var buffer = new byte[Protocol.MaxChunkBytes];
            int n;
            while (sent < info.Length &&
                   (n = await fs.ReadAsync(buffer.AsMemory(0,
                       (int)Math.Min(buffer.Length, info.Length - sent)),
                       linked.Token).ConfigureAwait(false)) > 0)
            {
                linked.Token.ThrowIfCancellationRequested();
                await session.SendChunkAsync(transferId, sent, buffer.AsMemory(0, n))
                    .ConfigureAwait(false);
                sent += n;
                TransferProgressChanged?.Invoke(new TransferProgress(
                    transferId, info.Name, sent, info.Length, false,
                    session.Peer.Name, kind, deviceId));
            }
            linked.Token.ThrowIfCancellationRequested();
            if (sent != info.Length)
                throw new IOException("File changed size while sending");
            await session.SendJsonAsync(new JsonObject
            {
                ["type"] = "file_done", ["transferId"] = transferId,
            }).ConfigureAwait(false);
            bool ok = await pending.Ack.Task
                .WaitAsync(TimeSpan.FromMinutes(3), linked.Token)
                .ConfigureAwait(false);
            if (!ok) throw new IOException("Receiver reported a verification failure");
            return transferId;
        }
        catch (OperationCanceledException)
        {
            // Tell the receiver to discard its partial; calm notice, no
            // TransferFailed. If the peer cancelled us, they already know.
            if (!pending.CancelledByPeer)
                await TrySendTransferCancelAsync(session, transferId)
                    .ConfigureAwait(false);
            TransferCancelled?.Invoke(new TransferCancelledInfo(
                transferId, info.Name, false, session.Peer.Name,
                pending.CancelledByPeer, kind));
            throw;
        }
        catch (Exception ex)
        {
            TransferFailed?.Invoke(transferId, ex.Message);
            throw;
        }
        finally
        {
            session.Pending.TryRemove(transferId, out _);
        }
    }

    private static async Task TrySendTransferCancelAsync(Session session,
        string transferId)
    {
        try
        {
            await session.SendJsonAsync(new JsonObject
            {
                ["type"] = "transfer_cancel", ["transferId"] = transferId,
            }).ConfigureAwait(false);
        }
        catch { /* peer may already be gone; local cancel still stands */ }
    }

    /// <summary>
    /// Cancel one active transfer in either direction. Receive: partial
    /// .part + sidecar are deleted and the phone is told via
    /// transfer_cancel. Send: stops between chunks and tells the phone.
    /// Returns false when no such active transfer exists.
    /// </summary>
    public async Task<bool> CancelTransferAsync(string transferId)
    {
        List<Session> sessions;
        lock (_lock) sessions = _sessions.Values.ToList();
        foreach (var session in sessions)
        {
            if (session.Incoming.TryRemove(transferId, out var incoming))
            {
                DiscardIncoming(incoming);
                await TrySendTransferCancelAsync(session, transferId)
                    .ConfigureAwait(false);
                TransferCancelled?.Invoke(new TransferCancelledInfo(
                    transferId, incoming.Offer.Name, true, session.Peer.Name,
                    false, incoming.Offer.Kind));
                return true;
            }
            if (session.Pending.TryGetValue(transferId, out var pending))
            {
                pending.Cancel.Cancel();
                await TrySendTransferCancelAsync(session, transferId)
                    .ConfigureAwait(false);
                return true; // SendFileAsync raises TransferCancelled
            }
        }
        return false;
    }

    /// <summary>Cancel every active send/receive. When a sync/backup batch
    /// is among them, further sync offers from that device are refused
    /// until <see cref="ResumeSync"/> — otherwise the phone would just
    /// offer the next photo and "cancel all" would be theatre.</summary>
    public async Task<int> CancelAllTransfersAsync()
    {
        List<Session> sessions;
        lock (_lock) sessions = _sessions.Values.ToList();
        int cancelled = 0;
        foreach (var session in sessions)
        {
            foreach (string id in session.Incoming.Keys.ToList())
            {
                if (session.Incoming.TryRemove(id, out var incoming))
                {
                    if (incoming.Offer.Kind == "sync")
                        lock (_lock) _syncSuppressed.Add(session.Peer.DeviceId);
                    DiscardIncoming(incoming);
                    await TrySendTransferCancelAsync(session, id)
                        .ConfigureAwait(false);
                    TransferCancelled?.Invoke(new TransferCancelledInfo(
                        id, incoming.Offer.Name, true, session.Peer.Name,
                        false, incoming.Offer.Kind));
                    cancelled++;
                }
            }
            foreach (var (id, pending) in session.Pending.ToList())
            {
                pending.Cancel.Cancel();
                await TrySendTransferCancelAsync(session, id)
                    .ConfigureAwait(false);
                cancelled++;
            }
        }
        return cancelled;
    }

    /// <summary>Stop a sync/backup batch from one device: cancel its
    /// active sync receives and refuse further sync offers until resumed.</summary>
    public async Task<int> CancelSyncBatchAsync(string deviceId)
    {
        lock (_lock) _syncSuppressed.Add(deviceId);
        List<Session> sessions;
        lock (_lock) sessions = _sessions.Values.ToList();
        int cancelled = 0;
        foreach (var session in sessions.Where(
                     s => s.Peer.DeviceId == deviceId))
        {
            foreach (string id in session.Incoming.Keys.ToList())
            {
                if (session.Incoming.TryGetValue(id, out var peek) &&
                    peek.Offer.Kind == "sync" &&
                    session.Incoming.TryRemove(id, out var incoming))
                {
                    DiscardIncoming(incoming);
                    await TrySendTransferCancelAsync(session, id)
                        .ConfigureAwait(false);
                    TransferCancelled?.Invoke(new TransferCancelledInfo(
                        id, incoming.Offer.Name, true, session.Peer.Name,
                        false, incoming.Offer.Kind));
                    cancelled++;
                }
            }
        }
        return cancelled;
    }

    public bool IsSyncSuppressed(string deviceId)
    {
        lock (_lock) return _syncSuppressed.Contains(deviceId);
    }

    public void ResumeSync(string deviceId)
    {
        lock (_lock) _syncSuppressed.Remove(deviceId);
    }

    private static void DiscardIncoming(IncomingTransfer incoming)
    {
        lock (incoming)
        {
            try { incoming.Stream.Dispose(); } catch { }
        }
        try { File.Delete(incoming.PartPath); } catch { }
        try { File.Delete(incoming.SidecarPath); } catch { }
    }

    /// <summary>Incoming transfer_cancel: peer cancelled a send to us
    /// (discard partial) or cancelled receiving our send (stop sending).
    /// Clean and quiet: no error, no cancel echo back.</summary>
    private void HandleTransferCancel(Session session, string transferId)
    {
        if (session.Incoming.TryRemove(transferId, out var incoming))
        {
            DiscardIncoming(incoming);
            TransferCancelled?.Invoke(new TransferCancelledInfo(
                transferId, incoming.Offer.Name, true, session.Peer.Name,
                true, incoming.Offer.Kind));
            return;
        }
        if (session.Pending.TryGetValue(transferId, out var pending))
        {
            pending.CancelledByPeer = true;
            pending.Cancel.Cancel();
        }
    }

    // --------------------------------------------------------------- dispatch

    /// <summary>Per-session, per-type flood limits. Remote input has its
    /// own 120/s gate; everything else is human-scale traffic and gets a
    /// generous but finite budget so a hostile/compromised peer cannot
    /// flood UI, dialogs, or disk.</summary>
    private static bool AllowMessage(Session session, string type)
    {
        (int Limit, TimeSpan Window) budget = type switch
        {
            "ping" or "pong" => (120, TimeSpan.FromMinutes(1)),
            "remote_input" => (0, TimeSpan.Zero), // RemoteInputGate owns it
            "file_offer" => (240, TimeSpan.FromMinutes(1)),
            "sync_manifest" => (12, TimeSpan.FromMinutes(1)),
            "webcam_start" or "webcam_stop" or "webcam_started" or "webcam_stopped"
                => (60, TimeSpan.FromMinutes(1)),
            "pair_confirm" or "pair_result" => (20, TimeSpan.FromMinutes(1)),
            "notification_posted" or "notification_removed" => (300, TimeSpan.FromMinutes(1)),
            "status" or "media_state" => (300, TimeSpan.FromMinutes(1)),
            "media_control" => (30, TimeSpan.FromMinutes(1)),
            _ => (180, TimeSpan.FromMinutes(1)),
        };
        if (budget.Limit == 0) return true;
        string bucket = type switch
        {
            "ping" or "pong" or "remote_input" or "file_offer" or "sync_manifest" or
            "webcam_start" or "webcam_stop" or "webcam_started" or "webcam_stopped" or
            "pair_confirm" or "pair_result" or "notification_posted" or
            "notification_removed" or "status" or "media_state" or
            "text" or "link" or "link_open" or "clipboard" or "ring" or
            "file_accept" or "file_reject" or "file_done" or "file_ack" or
            "transfer_cancel" or "notification_reply" or
            "notification_dismiss" or "media_control" => type,
            _ => "__unknown__",
        };
        var now = DateTimeOffset.Now;
        lock (session.MessageWindows)
        {
            if (!session.MessageWindows.TryGetValue(bucket, out var queue))
                session.MessageWindows[bucket] = queue = new Queue<DateTimeOffset>();
            while (queue.Count > 0 && now - queue.Peek() >= budget.Window)
                queue.Dequeue();
            if (queue.Count >= budget.Limit) return false;
            queue.Enqueue(now);
            return true;
        }
    }

    internal async Task DispatchJsonAsync(Session session, JsonObject msg)
    {
        var peer = session.Peer;
        peer.LastSeenAt = DateTimeOffset.Now;
        string type = CapPeerText(SafeStr(msg, "type"), 64);
        if (!AllowMessage(session, type)) return;

        // Removed features (shared tray, DND sync, call banner, storage
        // browsing, recent-photos pull): deny/ignore from old peers,
        // never acted on, whoever sends them.
        if (type is "tray" or "dnd_state" or "call_state" or
            "recent_photos" or "recent_photos_request" or "photo_request" or
            "storage_list" or "storage_list_request" or "storage_download")
        {
            if (DateTimeOffset.Now - session.LastUnknownLogAt > TimeSpan.FromSeconds(10))
            {
                session.LastUnknownLogAt = DateTimeOffset.Now;
                Log?.Invoke($"Dropped removed message '{type}' from {peer.Name}");
            }
            return;
        }
        // Gating: unpaired devices may only pair. Everything else is
        // dropped, never acted on.
        if (!peer.IsTrusted &&
            type is not ("ping" or "pong" or "pair_confirm" or "pair_result" or "file_offer"))
        {
            if (DateTimeOffset.Now - session.LastUnknownLogAt > TimeSpan.FromSeconds(10))
            {
                session.LastUnknownLogAt = DateTimeOffset.Now;
                Log?.Invoke($"Dropped unpaired message '{type}' from {peer.Name}");
            }
            return;
        }

        switch (type)
        {
            case "ping":
                await session.SendJsonAsync(new JsonObject { ["type"] = "pong" }).ConfigureAwait(false);
                break;
            case "pong":
                break;
            case "pair_confirm":
            {
                string sas = SafeSas(msg);
                Log?.Invoke($"pair_confirm from {peer.Name}: " +
                            $"sas match={sas == peer.Sas}, trusted={peer.IsTrusted}");
                if (sas == peer.Sas)
                {
                    session.RemoteConfirmed = true;
                    session.RemoteConfirmedAt = DateTimeOffset.Now;
                    if (peer.IsTrusted && !session.LocalApproved)
                    {
                        // Already trusted here but the phone is asking to
                        // pair again (it unpaired locally): fresh pairing
                        // with SAS shown again, not a silent dead wait.
                        bool approved;
                        if (Interlocked.Increment(ref _pairingApprovalsInFlight) > 1)
                        {
                            Interlocked.Decrement(ref _pairingApprovalsInFlight);
                            approved = false;
                        }
                        else
                        {
                            try
                            {
                                approved = await _approvals.ApprovePairingAsync(
                                    new PairingRequest(peer, peer.Sas), session.Token)
                                    .WaitAsync(TimeSpan.FromMinutes(2), session.Token)
                                    .ConfigureAwait(false);
                            }
                            catch { approved = false; }
                            finally { Interlocked.Decrement(ref _pairingApprovalsInFlight); }
                        }
                        if (!approved)
                        {
                            await session.SendJsonAsync(new JsonObject
                            {
                                ["type"] = "pair_result", ["accepted"] = false,
                                ["reason"] = "rejected",
                            }).ConfigureAwait(false);
                            PairingCompleted?.Invoke(peer, false, "rejected");
                            session.Close();
                            break;
                        }
                        session.LocalApproved = true;
                        session.LocalApprovedAt = DateTimeOffset.Now;
                        // Same rule as RunPairingApprovalAsync: the phone
                        // needs our pair_confirm before the pair_result
                        // ack, or it ignores the ack and hangs.
                        await session.SendJsonAsync(new JsonObject
                        {
                            ["type"] = "pair_confirm", ["sas"] = peer.Sas,
                        }).ConfigureAwait(false);
                    }
                    await TryFinalizePairingAsync(session, sendResult: true).ConfigureAwait(false);
                }
                else
                {
                    Log?.Invoke($"Pairing SAS mismatch from {peer.Name}");
                    await session.SendJsonAsync(new JsonObject
                    {
                        ["type"] = "pair_result", ["accepted"] = false, ["reason"] = "sas_mismatch",
                    }).ConfigureAwait(false);
                    session.Close();
                }
                break;
            }
            case "pair_result":
            {
                bool accepted = SafeBool(msg, "accepted");
                if (accepted)
                {
                    session.RemoteConfirmed = true;
                    session.RemoteConfirmedAt = DateTimeOffset.Now;
                    await TryFinalizePairingAsync(session, sendResult: true).ConfigureAwait(false);
                }
                else
                {
                    PairingCompleted?.Invoke(peer, false,
                        SafeStr(msg, "reason") is { Length: > 0 } r ? r : "rejected");
                    session.Close();
                }
                break;
            }
            case "unpair":
                // Phone unpaired us: mirror it — delete local trust so
                // the security list and auto-connect agree with reality.
                _trusted.Unpair(peer.DeviceId);
                peer.IsTrusted = false;
                Log?.Invoke($"{peer.Name} unpaired this PC");
                UnpairReceived?.Invoke(peer);
                session.Close();
                break;
            case "status":
                peer.Battery = (int)Math.Clamp(SafeLong(msg, "battery"), -1, 100);
                peer.Charging = SafeBool(msg, "charging");
                StatusChanged?.Invoke(peer);
                break;
            case "text":
            {
                string body = CapPeerText(SafeStr(msg, "body"), 64 * 1024);
                TextReceived?.Invoke(peer, body);
                break;
            }
            case "link":
            {
                string url = SafeStr(msg, "url");
                if (IsHttpUrl(url)) LinkReceived?.Invoke(peer, url);
                else Log?.Invoke($"Dropped non-http link from {peer.Name}");
                break;
            }
            case "clipboard":
                ClipboardReceived?.Invoke(peer, CapPeerText(SafeStr(msg, "body"), 256 * 1024));
                break;
            case "ring":
                RingReceived?.Invoke(peer);
                break;
            case "notification_posted":
            {
                long timeMs = SafeLong(msg, "time");
                NotificationPosted?.Invoke(peer, new PhoneNotification(
                    CapPeerText(SafeStr(msg, "id"), 256), CapPeerText(SafeStr(msg, "package"), 256), CleanPeerText(SafeStr(msg, "appName"), 128),
                    CapPeerText(SafeStr(msg, "title"), 512), CapPeerText(SafeStr(msg, "body"), 4096),
                    SafeBool(msg, "canReply"),
                    timeMs > 100_000_000_000 ? DateTimeOffset.FromUnixTimeMilliseconds(timeMs)
                    : timeMs > 0 ? DateTimeOffset.FromUnixTimeSeconds(timeMs)
                    : DateTimeOffset.Now));
                break;
            }
            case "notification_removed":
                NotificationRemoved?.Invoke(peer, CapPeerText(SafeStr(msg, "id"), 256));
                break;
            case "media_state":
                MediaStateReceived?.Invoke(peer, new MediaState(
                    CapPeerText(SafeStr(msg, "title"), 512), CapPeerText(SafeStr(msg, "artist"), 512), CapPeerText(SafeStr(msg, "app"), 256),
                    SafeBool(msg, "playing"), SafeLong(msg, "positionMs"),
                    SafeLong(msg, "durationMs"),
                    // Older phones send no available/reason: a state with
                    // any content counts as available.
                    msg["available"] is null
                        ? SafeStr(msg, "title").Length + SafeStr(msg, "artist").Length +
                          SafeStr(msg, "app").Length > 0
                        : SafeBool(msg, "available"),
                    CapPeerText(SafeStr(msg, "reason"), 64)));
                break;
            case "media_control":
            {
                string action = SafeStr(msg, "action");
                if (action is "play_pause" or "next" or "previous" or
                    "volume_up" or "volume_down" or "mute")
                    MediaControlReceived?.Invoke(peer, action);
                break;
            }
            case "remote_input":
            {
                if (peer.IsLegacySession) break; // legacy: no remote control
                if (!_options.RemoteInputEnabled)
                {
                    if (!session.RemoteDisabledLogged)
                    {
                        session.RemoteDisabledLogged = true;
                        Log?.Invoke($"Remote input from {peer.Name} dropped: feature is disabled in the security center");
                    }
                    break;
                }
                // Trusted-only is already enforced by the gating above
                // (unpaired never reach here); validate + rate-limit.
                var input = session.RemoteGate.TryAccept(
                    SafeStr(msg, "kind"), SafeLong(msg, "dx"), SafeLong(msg, "dy"),
                    SafeStr(msg, "button"), SafeStr(msg, "key"), SafeStr(msg, "body"),
                    DateTimeOffset.Now);
                if (input is not null) RemoteInputReceived?.Invoke(peer, input);
                break;
            }
            case "sync_manifest":
                _ = GuardAsync(() => HandleSyncManifestAsync(session, msg), "sync_manifest");
                break;
            case "webcam_start":
            {
                // Trusted-only: unpaired gating above already drops this
                // type, so only a paired phone can ask for the laptop
                // camera (consent is the app's PcWebcamStartRequested
                // handler). direction:"phone" (and a missing direction,
                // the legacy phone camera) is ignored: phone->PC webcam
                // was removed.
                var direction = WebcamDirectionWire.Parse(SafeStr(msg, "direction"));
                if (direction == WebcamDirection.Pc && !peer.IsLegacySession)
                {
                    int w = Math.Clamp(SafeInt(msg, "width", 1280), 160, 1280);
                    int h = Math.Clamp(SafeInt(msg, "height", 720), 120, 720);
                    int fps = Math.Clamp(SafeInt(msg, "fps", 15), 1, 15);
                    PcWebcamStartRequested?.Invoke(peer, w, h, fps);
                }
                break;
            }
            case "webcam_stop":
            {
                // Explicit direction wins. A legacy stop with no direction
                // while the laptop camera is streaming to this phone can
                // only mean "stop showing me your camera". A
                // phone-direction stop is ignored (direction removed).
                string? wire = SafeStr(msg, "direction");
                bool pcDirection = wire.Length > 0
                    ? WebcamDirectionWire.Parse(wire) == WebcamDirection.Pc
                    : WebcamGate.IsActive(peer.DeviceId, WebcamDirection.Pc);
                if (pcDirection && !peer.IsLegacySession &&
                    WebcamGate.IsActive(peer.DeviceId, WebcamDirection.Pc))
                    PcWebcamStopRequested?.Invoke(peer);
                break;
            }
            case "webcam_started":
                // Started acks only ever described the phone camera
                // streaming to us; that direction was removed, so this
                // is ignored from old peers.
                break;
            case "webcam_stopped":
            {
                // Phone closing its preview of our camera. A
                // phone-direction stopped ack is ignored (removed).
                string? wire = SafeStr(msg, "direction");
                bool pcDirection = wire.Length > 0
                    ? WebcamDirectionWire.Parse(wire) == WebcamDirection.Pc
                    : WebcamGate.IsActive(peer.DeviceId, WebcamDirection.Pc);
                if (pcDirection && !peer.IsLegacySession &&
                    WebcamGate.IsActive(peer.DeviceId, WebcamDirection.Pc))
                {
                    PcWebcamStopRequested?.Invoke(peer);
                    WebcamDirectionStateChanged?.Invoke(
                        peer, WebcamDirection.Pc, false);
                }
                break;
            }
            case "file_offer":
                _ = GuardAsync(() => HandleFileOfferAsync(session, msg), "file_offer");
                break;
            case "file_accept":
                if (session.Pending.TryGetValue(SafeStr(msg, "transferId"), out var pa))
                    pa.Accept.TrySetResult(SafeLong(msg, "offset"));
                break;
            case "file_reject":
                if (session.Pending.TryGetValue(SafeStr(msg, "transferId"), out var pr))
                    pr.Accept.TrySetException(new IOException(
                        "Receiver rejected the file: " + (SafeStr(msg, "reason") is { Length: > 0 } r ? r : "rejected")));
                break;
            case "transfer_cancel":
                HandleTransferCancel(session, SafeStr(msg, "transferId"));
                break;
            case "file_done":
                _ = GuardAsync(() => HandleFileDoneAsync(session, SafeStr(msg, "transferId")), "file_done");
                break;
            case "file_ack":
                if (session.Pending.TryGetValue(SafeStr(msg, "transferId"), out var pk))
                    pk.Ack.TrySetResult(SafeBool(msg, "ok"));
                break;
            default:
                if (DateTimeOffset.Now - session.LastUnknownLogAt > TimeSpan.FromSeconds(10))
                {
                    session.LastUnknownLogAt = DateTimeOffset.Now;
                    Log?.Invoke($"Unknown message '{type}' from {peer.Name}");
                }
                break;
        }
    }

    /// <summary>Received files get the same Zone.Identifier a browser
    /// download would, so SmartScreen / Office Protected View still warn
    /// before a peer-sent executable or macro document runs.</summary>
    public static bool StampMarkOfTheWeb(string path)
    {
        if (!OperatingSystem.IsWindows()) return true;
        try
        {
            File.WriteAllText(path + ":Zone.Identifier",
                "[ZoneTransfer]\r\nZoneId=3\r\n");
            return true;
        }
        catch { return false; } // non-NTFS volume: caller logs it
    }

    /// <summary>Exact-ciphertext replay guard. Session keys derive from
    /// long-lived identity keys, so a captured encrypted frame would
    /// otherwise decrypt again in a later session. TCP never legitimately
    /// retransmits an identical encrypted frame (random nonce per send),
    /// so an exact repeat is a replay and is dropped.</summary>
    internal bool IsReplay(byte[] payload)
    {
        string hash = Convert.ToHexString(SHA256.HashData(payload));
        lock (_replayLock)
        {
            if (!_seenFrameHashes.Add(hash)) return true;
            _seenFrameOrder.Enqueue(hash);
            while (_seenFrameOrder.Count > 10_000)
                _seenFrameHashes.Remove(_seenFrameOrder.Dequeue());
            return false;
        }
    }

    /// <summary>Record our own outgoing ciphertext so a reflected frame
    /// sent back to us is dropped as replay (same session key both ways).</summary>
    internal void RememberOutgoingFrame(byte[] payload) => _ = IsReplay(payload);

    private static bool HasFreeSpace(string folder, long size)
    {
        try
        {
            string root = Path.GetPathRoot(Path.GetFullPath(folder)) ?? "";
            if (root.Length == 0) return true;
            var drive = new DriveInfo(root);
            long floor = Math.Max(1024L * 1024 * 1024,
                drive.TotalSize / 20);
            return !drive.IsReady ||
                   drive.AvailableFreeSpace > size + floor;
        }
        catch { return true; }
    }

    private async Task GuardAsync(Func<Task> body, string what)
    {
        try { await body().ConfigureAwait(false); }
        catch (Exception ex) { Log?.Invoke($"Dropped {what} handler error: {ex.Message}"); }
    }

    private static string SafeStr(JsonObject msg, string key)
    {
        try { return msg[key]?.GetValue<string>() ?? ""; } catch { return ""; }
    }
    private static bool SafeBool(JsonObject msg, string key)
    {
        try { return msg[key]?.GetValue<bool>() ?? false; } catch { return false; }
    }
    /// <summary>SAS as string or number (123456 / "012345" both match).</summary>
    private static string SafeSas(JsonObject msg)
    {
        string text = SafeStr(msg, "sas").Trim();
        if (text.Length > 0)
            return text.All(char.IsDigit) ? text.PadLeft(6, '0') : text;
        long number = SafeLong(msg, "sas");
        return number > 0 ? number.ToString("D6") : "";
    }

    private static int SafeInt(JsonObject msg, string key, int fallback = 0)
    {
        long value = SafeLong(msg, key);
        return value == 0 ? fallback : (int)Math.Clamp(value, int.MinValue, int.MaxValue);
    }

    private static long SafeLong(JsonObject msg, string key)
    {
        try { return msg[key]?.GetValue<long>() ?? 0; } catch { return 0; }
    }

    /// <summary>
    /// Manual folder sync / backup receive: diff the sender's manifest
    /// against the local sync folder and reply sync_want with only
    /// missing/changed files. The sync offers that follow still ask
    /// through approvals; nothing is auto-accepted. Unpaired never
    /// reach here (gating above).
    /// </summary>
    private async Task HandleSyncManifestAsync(Session session, JsonObject msg)
    {
        if (!await session.SyncGate.WaitAsync(0).ConfigureAwait(false))
        {
            Log?.Invoke($"Dropped concurrent sync_manifest from {session.Peer.Name}");
            return;
        }
        try
        {
        var peer = session.Peer;
        string folderId = CapPeerText(SafeStr(msg, "folderId"), 128);
        var entries = new List<SyncEntry>();
        if (msg["entries"] is JsonArray arr)
            foreach (var node in arr.OfType<JsonObject>().Take(SyncEngine.MaxManifestEntries))
                entries.Add(new SyncEntry(
                    SafeStr(node, "path"), SafeLong(node, "size"),
                    SafeLong(node, "modified"),
                    SafeStr(node, "sha256") is { Length: > 0 } sha ? sha : null));
        try
        {
            Directory.CreateDirectory(_options.SyncFolder);
            var diff = await SyncEngine.DiffAsync(_options.SyncFolder, entries, session.Token)
                .ConfigureAwait(false);
            var paths = new JsonArray();
            // Cap reply well under the 1 MiB frame limit; remaining files
            // are requested on the next manifest round.
            int wantChars = 0;
            foreach (var path in diff.WantPaths)
            {
                wantChars += path.Length + 4;
                if (paths.Count >= 4000 || wantChars > 600_000) break;
                paths.Add(path);
            }
            // Bind future sync offers to this want-list (device+path+
            // size+sha, 10-minute TTL): a trusted peer cannot silently
            // overwrite arbitrary sync-tree files outside a manifest.
            lock (_lock)
            {
                var wanted = paths.Select(n => n!.GetValue<string>()).ToHashSet();
                foreach (var entry in entries)
                {
                    string? rel = SyncEngine.NormalizeRelativePath(entry.Path);
                    if (rel is not null && wanted.Contains(rel))
                        _syncWants[peer.DeviceId + "|" + rel] =
                            (entry.Size, entry.Sha256?.ToLowerInvariant(),
                             DateTimeOffset.Now.AddMinutes(10));
                }
            }
            await session.SendJsonAsync(new JsonObject
            {
                ["type"] = "sync_want", ["folderId"] = folderId, ["paths"] = paths,
            }).ConfigureAwait(false);
            Log?.Invoke($"Sync manifest from {peer.Name}: {diff.TotalEntries} files, " +
                        $"want {diff.WantPaths.Count}, skipped {diff.SkippedIdentical} identical" +
                        (diff.RejectedPaths > 0 ? $", rejected {diff.RejectedPaths} bad paths" : ""));
            SyncManifestHandled?.Invoke(peer, new SyncManifestResult(folderId, diff));
        }
        catch (Exception ex)
        {
            Log?.Invoke($"Sync manifest from {peer.Name} failed: {ex.Message}");
        }
        }
        finally { session.SyncGate.Release(); }
    }

    private async Task HandleFileOfferAsync(Session session, JsonObject msg)
    {
        var peer = session.Peer;
        string transferId = SafeStr(msg, "transferId") is { Length: > 0 } tid &&
            Guid.TryParse(tid, out var tidGuid)
            ? tidGuid.ToString() : Guid.NewGuid().ToString();
        string rawName = SafeStr(msg, "name") is { Length: > 0 } rn ? rn : "file";
        long size = msg["size"] is null ? -1 : SafeLong(msg, "size");
        string sha = SafeStr(msg, "sha256").ToLowerInvariant();
        string kind = SafeStr(msg, "kind") is { Length: > 0 } k ? k : "file";
        if (kind is not ("file" or "photo" or "clipboard_image" or "sync" or
                         "sensitive" or "scan"))
            kind = "file";
        // Sensitive transfers were removed; expiresSeconds stays in the
        // offer record for compatibility and is always 0 now.
        int expiresSeconds = 0;
        // Sync offers carry the relative path in "name" (e.g. "DCIM/a.jpg");
        // it must normalize + confine, or the offer is refused outright.
        string relativePath = "";
        string name;
        if (kind == "sync")
        {
            // Android sends name=basename, path=relative path. Reading
            // only name made every subfolder sync file not_wanted.
            string pathField = SafeStr(msg, "path");
            relativePath = SyncEngine.NormalizeRelativePath(
                pathField.Length > 0 ? pathField : rawName) ?? "";
            name = relativePath.Length > 0
                ? FileNames.Sanitize(relativePath.Split('/')[^1]) : FileNames.Sanitize(rawName);
        }
        else
        {
            name = FileNames.Sanitize(rawName);
        }

        async Task Reject(string reason)
        {
            await session.SendJsonAsync(new JsonObject
            {
                ["type"] = "file_reject", ["transferId"] = transferId, ["reason"] = reason,
            }).ConfigureAwait(false);
            TransferFailed?.Invoke(transferId, reason);
        }

        if (kind == "sensitive") { await Reject("kind_removed"); return; }
        if (!peer.IsTrusted) { await Reject("not_paired"); return; }
        if (kind == "sync" && IsSyncSuppressed(peer.DeviceId))
        { await Reject("cancelled"); return; }
        if (kind == "sync" && relativePath.Length == 0)
        { await Reject("bad_path"); return; }
        if (!Guid.TryParse(transferId, out _) || rawName.Length > 1024 ||
            size < 0 || sha.Length != 64 || sha.Any(c => !Uri.IsHexDigit(c)))
        { await Reject("bad_offer"); return; }
        long kindCap = kind switch
        {
            "photo" or "scan" or "clipboard_image" => 64L * 1024 * 1024,
            _ => _options.SizeCapBytes,
        };
        if (size > Math.Min(_options.SizeCapBytes, kindCap))
        { await Reject("too_large"); return; }
        // Kind allowlists: photo/scan/clipboard must be images; sync
        // must be manifest-wanted and non-executable. Every offer then
        // asks through approvals (no auto-accept).
        if (kind is ("photo" or "scan" or "clipboard_image") &&
            !FileNames.IsAutoAcceptableImage(name))
        { await Reject("dangerous_type"); return; }
        if (kind == "sync" && FileNames.IsDangerousForSync(name))
        { await Reject("dangerous_type"); return; }
        if (kind == "sync")
        {
            bool wanted;
            lock (_lock)
            {
                string key = peer.DeviceId + "|" + relativePath;
                wanted = _syncWants.TryGetValue(key, out var want) &&
                         DateTimeOffset.Now < want.Expiry &&
                         want.Size == size &&
                         (want.Sha is null || want.Sha == sha);
                if (wanted) _syncWants.Remove(key);
            }
            if (!wanted) { await Reject("not_wanted"); return; }
        }
        // Prune stale incoming transfers first: an abandoned partial
        // must not make every new offer auto-reject as "busy" forever.
        foreach (var staleSession in _sessions.Values)
            foreach (string staleId in staleSession.Incoming.Keys.ToList())
                if (staleSession.Incoming.TryGetValue(staleId, out var stale) &&
                    DateTimeOffset.Now - stale.LastProgressAt > TimeSpan.FromMinutes(5) &&
                    staleSession.Incoming.TryRemove(staleId, out var removed))
                    DiscardIncoming(removed);
        if (session.Incoming.ContainsKey(transferId) ||
            session.Incoming.Count >= 4)
        { await Reject("busy"); return; }
        lock (_lock)
        {
            int globalIncoming = _sessions.Values.Sum(s => s.Incoming.Count);
            if (globalIncoming >= 8)
            {
                _ = Reject("busy");
                return;
            }
        }

        // Reserve approval slots BEFORE the up-to-3-minute approval wait:
        // checking counts only before approval let hundreds of concurrent
        // prompts/tasks through (approval fatigue + unbounded streams).
        lock (_lock)
        {
            if (session.PendingOffers >= 2 || _pendingOffers >= 4)
            {
                _ = Reject("busy");
                return;
            }
            session.PendingOffers++;
            _pendingOffers++;
        }
        var offer = new FileOfferInfo(peer, transferId, name, size, sha, kind,
            expiresSeconds, relativePath);
        bool approved;
        try
        {
            approved = await _approvals.ApproveFileOfferAsync(offer, session.Token)
                .WaitAsync(TimeSpan.FromMinutes(3), session.Token)
                .ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            // A dialog failure must not look like the user said no.
            approved = false;
            Log?.Invoke($"File approval for {name} from {peer.Name} failed: {ex.Message}");
            await Reject("approval_error");
            return;
        }
        finally
        {
            lock (_lock) { session.PendingOffers--; _pendingOffers--; }
        }
        if (!approved) { await Reject("rejected"); return; }
        // Re-validate after approval (state may have changed meanwhile).
        if (session.Incoming.ContainsKey(transferId) ||
            session.Incoming.Count >= 4)
        { await Reject("busy"); return; }

        // v0.5: photos/scans land in their own visible subfolders of the
        // Desktop receive folder; plain files in its root.
        string destFolder = kind switch
        {
            "sync" => _options.SyncFolder,
            "photo" or "clipboard_image" => StoragePaths.PhotosFolder(_options.ReceiveFolder),
            "scan" => StoragePaths.ScansFolder(_options.ReceiveFolder),
            _ => _options.ReceiveFolder,
        };
        if (StoragePaths.IsReparsePoint(destFolder))
        { await Reject("bad_path"); return; }
        Directory.CreateDirectory(destFolder);
        if (!HasFreeSpace(destFolder, size))
        { await Reject("disk_full"); return; }
        string finalPath;
        string partPath;
        if (kind == "sync")
        {
            finalPath = SyncEngine.ConfinedPath(destFolder, relativePath)!;
            if (StoragePaths.HasReparsePointBelow(destFolder, finalPath))
            { await Reject("bad_path"); return; }
            Directory.CreateDirectory(Path.GetDirectoryName(finalPath)!);
            if (StoragePaths.HasReparsePointBelow(destFolder, finalPath))
            { await Reject("bad_path"); return; }
            partPath = finalPath + "." + peer.Fingerprint[..8] + ".part";
        }
        else
        {
            finalPath = FileNames.UniquePath(destFolder, name);
            partPath = Path.Combine(destFolder,
                name + "." + peer.Fingerprint[..8] + ".part");
        }
        string sidecarPath = partPath + ".json";
        lock (_lock)
        {
            bool partBusy = _sessions.Values
                .SelectMany(s => s.Incoming.Values)
                .Any(i => string.Equals(i.PartPath, partPath,
                    StringComparison.OrdinalIgnoreCase));
            if (partBusy)
            {
                _ = Reject("busy");
                return;
            }
        }
        long offset = 0;
        try
        {
            if (File.Exists(partPath) && File.Exists(sidecarPath))
            {
                var side = JsonNode.Parse(await File.ReadAllTextAsync(sidecarPath).ConfigureAwait(false))
                    as JsonObject;
                if (side?["sha256"]?.GetValue<string>() == sha &&
                    side["size"]?.GetValue<long>() == size &&
                    side["deviceId"]?.GetValue<string>() == peer.DeviceId &&
                    side["kind"]?.GetValue<string>() == kind)
                {
                    offset = Math.Min(new FileInfo(partPath).Length, size);
                }
                else
                {
                    File.Delete(partPath);
                }
            }
            else if (File.Exists(partPath))
            {
                File.Delete(partPath); // unknown partial: never trust it
            }
            await File.WriteAllTextAsync(sidecarPath, new JsonObject
            {
                ["sha256"] = sha, ["size"] = size, ["kind"] = kind, ["name"] = name,
                ["deviceId"] = peer.DeviceId,
                ["relativePath"] = relativePath, ["expiresSeconds"] = expiresSeconds,
            }.ToJsonString()).ConfigureAwait(false);

            var fs = new FileStream(partPath, FileMode.OpenOrCreate, FileAccess.Write, FileShare.Read);
            if (fs.Length > size) fs.SetLength(size);
            fs.Seek(offset, SeekOrigin.Begin);
            session.Incoming[transferId] = new IncomingTransfer(
                offer, partPath, sidecarPath, fs, offset, finalPath, destFolder);
        }
        catch (Exception ex)
        {
            await Reject("io_error: " + ex.Message);
            return;
        }
        await session.SendJsonAsync(new JsonObject
        {
            ["type"] = "file_accept", ["transferId"] = transferId, ["offset"] = offset,
        }).ConfigureAwait(false);
        TransferProgressChanged?.Invoke(new TransferProgress(
            transferId, name, offset, size, true, peer.Name, kind, peer.DeviceId));
    }

    internal void HandleChunk(Session session, string transferId, long offset, ReadOnlySpan<byte> data)
    {
        if (!session.Incoming.TryGetValue(transferId, out var incoming)) return;
        if (data.Length > Protocol.MaxChunkBytes) return;
        try
        {
            lock (incoming)
            {
                if (offset < 0 || offset > incoming.ReceivedEnd ||
                    offset + data.Length > incoming.Offer.Size) return;
                long overlap = incoming.ReceivedEnd - offset;
                if (overlap >= data.Length) return; // retransmit of held bytes
                var fresh = overlap > 0 ? data[(int)overlap..] : data;
                incoming.Stream.Seek(incoming.ReceivedEnd, SeekOrigin.Begin);
                incoming.Stream.Write(fresh);
                // No Flush per chunk: flushing 256 KiB chunks to disk on the
                // read loop back-pressures the whole session. HandleFileDone
                // flushes before verification; .part resume uses file length.
                incoming.ReceivedEnd += fresh.Length;
                incoming.LastProgressAt = DateTimeOffset.Now;
            }
        }
        catch (Exception ex)
        {
            if (session.Incoming.TryRemove(transferId, out var failed))
                DiscardIncoming(failed);
            TransferFailed?.Invoke(transferId, ex.Message);
            _ = TrySendTransferCancelAsync(session, transferId);
            return;
        }
        TransferProgressChanged?.Invoke(new TransferProgress(
            transferId, incoming.Offer.Name, incoming.ReceivedEnd,
            incoming.Offer.Size, true, session.Peer.Name,
            incoming.Offer.Kind, session.Peer.DeviceId));
    }

    private async Task HandleFileDoneAsync(Session session, string transferId)
    {
        if (!session.Incoming.TryRemove(transferId, out var incoming)) return;
        var offer = incoming.Offer;
        string? error = null;
        string? finalPath = null;
        try
        {
            lock (incoming) { incoming.Stream.Flush(); incoming.Stream.Dispose(); }
            var partInfo = new FileInfo(incoming.PartPath);
            if (!partInfo.Exists || partInfo.Length != offer.Size)
            {
                error = $"size mismatch: got {(partInfo.Exists ? partInfo.Length : 0)} of {offer.Size}";
            }
            else
            {
                string actual = await FileNames.Sha256HexAsync(incoming.PartPath).ConfigureAwait(false);
                if (actual != offer.Sha256)
                {
                    error = "sha256 mismatch";
                    File.Delete(incoming.PartPath); // corrupt: do not resume from it
                    File.Delete(incoming.SidecarPath);
                }
                else
                {
                    // Sync overwrites the changed file in place; everything
                    // else lands under a unique name chosen at offer time
                    // (re-checked in case a same-named file arrived since).
                    finalPath = offer.Kind == "sync"
                        ? incoming.FinalPath
                        : FileNames.UniquePath(incoming.DestFolder,
                            Path.GetFileName(incoming.FinalPath));
                    Directory.CreateDirectory(Path.GetDirectoryName(finalPath)!);
                    if (StoragePaths.IsReparsePoint(finalPath) ||
                        (offer.Kind == "sync" &&
                         StoragePaths.HasReparsePointBelow(incoming.DestFolder, finalPath)))
                        throw new IOException("Refusing to write through a link/junction");
                    // Stamp the .part first so the file is never visible
                    // at its final name without MOTW; stamp again after
                    // the move in case a cross-volume move dropped the ADS.
                    StampMarkOfTheWeb(incoming.PartPath);
                    File.Move(incoming.PartPath, finalPath, overwrite: offer.Kind == "sync");
                    File.Delete(incoming.SidecarPath);
                    if (!StampMarkOfTheWeb(finalPath))
                        Log?.Invoke($"⚠️ MOTW stamp failed (non-NTFS?): {Path.GetFileName(finalPath)}");
                }
            }
        }
        catch (Exception ex) { error = ex.Message; }

        await session.SendJsonAsync(new JsonObject
        {
            ["type"] = "file_ack", ["transferId"] = transferId,
            ["ok"] = error is null, ["error"] = error,
        }).ConfigureAwait(false);
        if (error is null && finalPath is not null)
            FileReceived?.Invoke(new ReceivedFile(session.Peer, finalPath, offer.Name,
                offer.Size, offer.Kind, offer.ExpiresSeconds, offer.RelativePath));
        else
            TransferFailed?.Invoke(transferId, error ?? "unknown error");
    }

    internal void OnSessionClosed(Session session)
    {
        bool wasCurrent = false;
        lock (_lock)
        {
            if (_sessions.TryGetValue(SessionKeyOf(session), out var current) && current == session)
            {
                _sessions.Remove(SessionKeyOf(session));
                wasCurrent = true;
            }
        }
        // A rejected duplicate never ran: it must not look like the live
        // session disconnected (that flap is what users saw as random drops).
        if (wasCurrent && session.Registered && !session.SuppressDisconnectedEvent)
        {
            bool otherLive;
            lock (_lock) otherLive = _sessions.Values.Any(
                x => x.Peer.DeviceId == session.Peer.DeviceId &&
                     x.Peer.IsConnected);
            if (!otherLive)
                WebcamGate.MarkDisconnected(session.Peer.DeviceId);
            PeerDisconnected?.Invoke(session.Peer);
        }
    }

    internal sealed class PendingOutgoing
    {
        public PendingOutgoing(string name = "", string kind = "file")
        {
            Name = name;
            Kind = kind;
        }
        public string Name { get; }
        public string Kind { get; }
        public CancellationTokenSource Cancel { get; } = new();
        public bool CancelledByPeer { get; set; }
        public TaskCompletionSource<long> Accept { get; } =
            new(TaskCreationOptions.RunContinuationsAsynchronously);
        public TaskCompletionSource<bool> Ack { get; } =
            new(TaskCreationOptions.RunContinuationsAsynchronously);
    }

    internal sealed class IncomingTransfer
    {
        public IncomingTransfer(FileOfferInfo offer, string partPath, string sidecarPath,
            FileStream stream, long receivedEnd, string finalPath, string destFolder)
        {
            Offer = offer; PartPath = partPath; SidecarPath = sidecarPath;
            Stream = stream; ReceivedEnd = receivedEnd;
            FinalPath = finalPath; DestFolder = destFolder;
        }
        public FileOfferInfo Offer { get; }
        public string PartPath { get; }
        public string SidecarPath { get; }
        public string FinalPath { get; }
        public string DestFolder { get; }
        public FileStream Stream { get; }
        public long ReceivedEnd { get; set; }
        public DateTimeOffset LastProgressAt { get; set; } = DateTimeOffset.Now;
    }

    internal sealed class Session
    {
        private readonly LinkHost _host;
        private readonly TcpClient _client;
        private readonly NetworkStream _stream;
        private readonly byte[] _key;
        private readonly byte[] _sendKey;
        private readonly byte[] _recvKey;
        private readonly byte _sendDirection;
        private readonly byte _recvDirection;
        private readonly bool _legacy;
        private ulong _sendSeq;
        private readonly FrameSequence _recvSeq = new();
        private readonly SemaphoreSlim _sendLock = new(1, 1);
        private readonly CancellationTokenSource _cts = new();
        private int _closed;
        private DateTimeOffset _lastKeepAlivePingAt = DateTimeOffset.MinValue;

        public PeerInfo Peer { get; }
        public byte[] PeerPublicKey { get; }
        public bool IsClientRole { get; }
        public NetworkStream Stream => _stream;
        public Queue<byte[]> InitialPlainFrames { get; } = new();
        public bool LocalApproved { get; set; }
        public DateTimeOffset LocalApprovedAt { get; set; }
        public bool RemoteConfirmed { get; set; }
        public DateTimeOffset RemoteConfirmedAt { get; set; }
        public SemaphoreSlim PairingGate { get; } = new(1, 1);
        public bool PairResultSent { get; set; }
        public bool Registered { get; set; }
        public bool SuppressDisconnectedEvent { get; set; }
        public bool RemoteDisabledLogged { get; set; }
        public CancellationToken Token => _cts.Token;
        public RemoteInputGate RemoteGate { get; } = new();
        public Dictionary<string, Queue<DateTimeOffset>> MessageWindows { get; } = new();
        public SemaphoreSlim SyncGate { get; } = new(1, 1);
        public int PendingOffers;
        public int ReplayAttempts;
        public DateTimeOffset LastBadFrameLogAt { get; set; } = DateTimeOffset.MinValue;
        public DateTimeOffset LastUnknownLogAt { get; set; } = DateTimeOffset.MinValue;
        public System.Collections.Concurrent.ConcurrentDictionary<string, PendingOutgoing> Pending { get; } = new();
        public System.Collections.Concurrent.ConcurrentDictionary<string, IncomingTransfer> Incoming { get; } = new();

        public Session(LinkHost host, TcpClient client, NetworkStream stream, byte[] key,
            PeerInfo peer, byte[] peerPublicKey, bool isClientRole,
            bool legacy = false, bool v6 = false)
        {
            _host = host; _client = client; _stream = stream; _key = key;
            Peer = peer; PeerPublicKey = peerPublicKey; IsClientRole = isClientRole;
            _legacy = legacy;
            // Direction-separated keys. Initiator (TCP opener, client
            // role) sends kI2R and receives kR2I; responder the reverse.
            // v6 sessions derive them with the DJNLINK1-DIR-* domains;
            // direct trusted eph (v5) sessions keep the old DirectionKey
            // derivation; legacy no-eph trusted sessions keep the old
            // single-key format (flagged IsLegacySession, UI warns).
            // Frame wire format is unchanged in every case.
            _sendDirection = isClientRole
                ? LinkCrypto.DirectionInitiatorToResponder
                : LinkCrypto.DirectionResponderToInitiator;
            _recvDirection = isClientRole
                ? LinkCrypto.DirectionResponderToInitiator
                : LinkCrypto.DirectionInitiatorToResponder;
            _sendKey = legacy ? key
                : v6 ? LinkCrypto.DirectionKeyV6(key, _sendDirection)
                : LinkCrypto.DirectionKey(key, _sendDirection);
            _recvKey = legacy ? key
                : v6 ? LinkCrypto.DirectionKeyV6(key, _recvDirection)
                : LinkCrypto.DirectionKey(key, _recvDirection);
        }

        /// <summary>Encrypt one outgoing frame. Caller must hold _sendLock
        /// so wire order matches seq order.</summary>
        private byte[] EncryptOutgoing(byte[] plaintext) => _legacy
            ? LinkCrypto.EncryptFrame(_key, plaintext)
            : LinkCrypto.EncryptFrameV1(_sendKey, _sendDirection,
                _sendSeq++, plaintext);

        /// <summary>Decrypt + authenticate one incoming frame. v1: GCM/AAD
        /// verification first, then the seq watermark advances only for an
        /// authenticated fresh seq (replay/old/reflected frames throw).</summary>
        public byte[] DecryptIncoming(byte[] payload)
        {
            if (_legacy) return LinkCrypto.DecryptFrame(_key, payload);
            var plain = LinkCrypto.DecryptFrameV1(
                _recvKey, _recvDirection, payload, out ulong seq);
            if (!_recvSeq.TryAccept(seq))
            {
                // 10 CONSECUTIVE replay attempts kill the session; a
                // cumulative counter would let a LAN injector DoS a live
                // session with 10 captured frames spread over time.
                if (++ReplayAttempts >= 10) Close();
                throw new CryptographicException(
                    $"Replayed or out-of-order frame seq {seq}");
            }
            ReplayAttempts = 0;
            return plain;
        }

        public async Task SendJsonAsync(JsonObject msg)
        {
            var plain = Encoding.UTF8.GetBytes("J" + msg.ToJsonString());
            await SendEncryptedAsync(plain).ConfigureAwait(false);
        }

        public Task SendStatusAsync() => SendJsonAsync(new JsonObject
        {
            ["type"] = "status", ["name"] = _host._identity.Name,
            ["battery"] = -1, ["charging"] = false,
        });

        public async Task SendChunkAsync(string transferId, long offset, ReadOnlyMemory<byte> data)
        {
            var header = Encoding.UTF8.GetBytes(new JsonObject
            {
                ["transferId"] = transferId, ["offset"] = offset,
            }.ToJsonString());
            var plain = new byte[1 + 2 + header.Length + data.Length];
            plain[0] = (byte)'C';
            BinaryPrimitives.WriteUInt16BigEndian(plain.AsSpan(1, 2), (ushort)header.Length);
            header.CopyTo(plain, 3);
            data.CopyTo(plain.AsMemory(3 + header.Length));
            await SendEncryptedAsync(plain).ConfigureAwait(false);
        }

        /// <summary>Droppable kind V send: never queues behind a busy
        /// session. Returns false when shed (lock busy / closing).</summary>
        public async Task<bool> TrySendVideoFrameAsync(byte[] jpeg)
        {
            if (_cts.IsCancellationRequested) return false;
            var plain = new byte[1 + jpeg.Length];
            plain[0] = (byte)'V';
            jpeg.CopyTo(plain, 1);
            if (!await _sendLock.WaitAsync(0).ConfigureAwait(false))
                return false; // busy: shed this frame, keep control flow fast
            try
            {
                var frame = EncryptOutgoing(plain);
                if (_legacy) _host.RememberOutgoingFrame(frame);
                using var timeout = CancellationTokenSource
                    .CreateLinkedTokenSource(_cts.Token);
                timeout.CancelAfter(TimeSpan.FromSeconds(5));
                await Framing.WriteFrameAsync(_stream, frame, timeout.Token)
                    .ConfigureAwait(false);
                return true;
            }
            catch (OperationCanceledException) when (!_cts.IsCancellationRequested)
            {
                // Mid-frame timeout: stream can no longer resync.
                _host.Log?.Invoke(
                    $"Video frame to {Peer.Name} timed out mid-frame; closing for reconnect");
                Close();
                return false;
            }
            catch
            {
                Close(); // possible partial write: stream cannot resync
                return false;
            }
            finally { _sendLock.Release(); }
        }

        private async Task SendEncryptedAsync(byte[] plaintext)
        {
            if (plaintext.Length > Protocol.MaxFrameBytes - 64)
                throw new IOException("Outgoing frame exceeds protocol limit");
            // Bounded backpressure: a peer that stops reading (flooded UI,
            // dead Wi-Fi) must not wedge keepalive/pong behind one write
            // forever. On timeout the write is abandoned and logged; the
            // read loop / reconnect logic decides the session's fate.
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(_cts.Token);
            timeout.CancelAfter(TimeSpan.FromSeconds(10));
            bool locked = false;
            try
            {
                await _sendLock.WaitAsync(timeout.Token).ConfigureAwait(false);
                locked = true;
                var frame = EncryptOutgoing(plaintext);
                if (_legacy) _host.RememberOutgoingFrame(frame);
                await Framing.WriteFrameAsync(_stream, frame, timeout.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (!_cts.IsCancellationRequested)
            {
                if (locked)
                {
                    // A write may be half-finished: the byte stream can no
                    // longer resync, so close cleanly and let auto-connect
                    // re-establish instead of corrupting the session.
                    _host.Log?.Invoke($"Send to {Peer.Name} timed out mid-frame; closing for reconnect");
                    Close();
                }
                else
                {
                    _host.Log?.Invoke($"Send to {Peer.Name} timed out waiting (backpressure); frame dropped");
                }
                throw new IOException("Send timed out");
            }
            catch (Exception) when (locked && !_cts.IsCancellationRequested)
            {
                Close();
                throw;
            }
            finally { if (locked) _sendLock.Release(); }
        }

        public async Task ReadLoopAsync()
        {
            int consecutiveBadFrames = 0;
            try
            {
                while (!_cts.IsCancellationRequested)
                {
                    byte[]? initialPlain = InitialPlainFrames.Count > 0
                        ? InitialPlainFrames.Dequeue() : null;
                    byte[]? payload = null;
                    if (initialPlain is null)
                    {
                        try
                        {
                            payload = await Framing.ReadFrameAsync(_stream, Protocol.MaxFrameBytes, _cts.Token)
                                .ConfigureAwait(false);
                        }
                        catch (Exception ex) when (!_cts.IsCancellationRequested)
                        {
                            _host.Log?.Invoke($"Session with {Peer.Name} ended: {ex.Message}");
                            break;
                        }
                        if (payload is null) break;
                        if (_legacy && _host.IsReplay(payload)) continue;
                    }

                    try
                    {
                        var plain = initialPlain ?? DecryptIncoming(payload!);
                        consecutiveBadFrames = 0;
                        if (plain.Length == 0) continue;
                        Peer.LastSeenAt = DateTimeOffset.Now;
                        if (plain[0] == (byte)'J')
                        {
                            var msg = JsonNode.Parse(Encoding.UTF8.GetString(plain, 1, plain.Length - 1))
                                as JsonObject;
                            if (msg is null)
                            {
                                _host.Log?.Invoke($"Dropped non-object JSON from {Peer.Name}");
                                continue;
                            }
                            try
                            {
                                await _host.DispatchJsonAsync(this, msg).ConfigureAwait(false);
                            }
                            catch (Exception ex) when (!_cts.IsCancellationRequested)
                            {
                                // App/handler failure is not a bad frame and
                                // must not disconnect an otherwise valid peer.
                                _host.Log?.Invoke(
                                    $"Handler error for {Peer.Name}: {ex.Message}");
                            }
                        }
                        else if (plain[0] == (byte)'V')
                        {
                            // Phone->PC webcam was removed: incoming
                            // video frames are dropped safely, never
                            // surfaced. (We still SEND kind V for the
                            // laptop camera.)
                            _host.WebcamGate.MarkDropped();
                        }
                        else if (plain[0] == (byte)'C')
                        {
                            if (plain.Length < 3) continue;
                            int headerLen = BinaryPrimitives.ReadUInt16BigEndian(plain.AsSpan(1, 2));
                            if (headerLen > 1024 || 3 + headerLen > plain.Length) continue;
                            var header = JsonNode.Parse(Encoding.UTF8.GetString(plain, 3, headerLen))
                                as JsonObject;
                            if (header is null) continue;
                            if (!Peer.IsTrusted) continue;
                            _host.HandleChunk(this,
                                SafeStr(header, "transferId"),
                                header["offset"] is null ? -1 : SafeLong(header, "offset"),
                                plain.AsSpan(3 + headerLen));
                        }
                        else if (DateTimeOffset.Now - LastUnknownLogAt > TimeSpan.FromSeconds(10))
                        {
                            LastUnknownLogAt = DateTimeOffset.Now;
                            _host.Log?.Invoke($"Dropped unknown frame kind from {Peer.Name}");
                        }
                    }
                    catch (Exception ex) when (!_cts.IsCancellationRequested)
                    {
                        consecutiveBadFrames++;
                        if (DateTimeOffset.Now - LastBadFrameLogAt > TimeSpan.FromSeconds(10))
                        {
                            LastBadFrameLogAt = DateTimeOffset.Now;
                            _host.Log?.Invoke(
                                $"Dropped bad message from {Peer.Name} ({consecutiveBadFrames} in a row): {ex.Message}");
                        }
                        // A long run of undecryptable frames means the keys
                        // no longer agree; only then is the session hopeless.
                        if (consecutiveBadFrames >= 200)
                        {
                            _host.Log?.Invoke($"Session with {Peer.Name} ended: too many bad frames");
                            break;
                        }
                    }
                }
            }
            catch (Exception ex)
            {
                if (!_cts.IsCancellationRequested)
                    _host.Log?.Invoke($"Session with {Peer.Name} ended: {ex.Message}");
            }
            finally { Close(); }
        }

        public async Task KeepAliveLoopAsync()
        {
            while (!_cts.IsCancellationRequested)
            {
                try
                {
                    await Task.Delay(TimeSpan.FromSeconds(5), _cts.Token).ConfigureAwait(false);
                    if (DateTimeOffset.Now - _lastKeepAlivePingAt < TimeSpan.FromSeconds(25))
                        continue;
                    _lastKeepAlivePingAt = DateTimeOffset.Now;
                    // No pong deadline: under a remote_input flood the peer
                    // may answer late, and killing a busy-but-alive session
                    // is exactly the reported disconnect. A truly dead peer
                    // surfaces as a transport error in the read loop, and
                    // duplicate-session handling treats >40s silence as stale.
                    await SendJsonAsync(new JsonObject { ["type"] = "ping" }).ConfigureAwait(false);
                }
                catch (OperationCanceledException) { return; }
                catch (Exception ex)
                {
                    _host.Log?.Invoke($"Keepalive to {Peer.Name} failed (continuing): {ex.Message}");
                }
            }
        }

        public void Close()
        {
            if (Interlocked.Exchange(ref _closed, 1) == 1) return;
            Peer.IsConnected = false;
            try { _cts.Cancel(); } catch { }
            foreach (var p in Pending.Values)
            {
                p.Accept.TrySetException(new IOException("Connection closed"));
                p.Ack.TrySetResult(false);
            }
            foreach (var incoming in Incoming.Values)
            {
                // Keep .part + sidecar on disk so a later offer can resume.
                try { lock (incoming) incoming.Stream.Dispose(); } catch { }
            }
            Incoming.Clear();
            CryptographicOperations.ZeroMemory(_key);
            if (!ReferenceEquals(_sendKey, _key))
                CryptographicOperations.ZeroMemory(_sendKey);
            if (!ReferenceEquals(_recvKey, _key))
                CryptographicOperations.ZeroMemory(_recvKey);
            try { _client.Dispose(); } catch { }
            _host.OnSessionClosed(this);
        }
    }
}
