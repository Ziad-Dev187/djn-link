using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using DjnLink.Core;

// DjnLink protocol test harness.
// The "Android client" below is an INDEPENDENT implementation of PROTOCOL.md
// (its own v6 commitment/transcript/session/SAS/direction derivations, ECDH,
// AES-GCM and framing code) so a bug shared by copying core code cannot hide.
// Default mode is the v6 commitment handshake (commit -> hello); a legacy
// direct-hello mode is kept only for the exact-trusted legacy tests.

var results = new List<(string Name, bool Ok, string Detail)>();
async Task Test(string name, Func<Task> body)
{
    try { await body(); results.Add((name, true, "")); Console.WriteLine($"PASS {name}"); }
    catch (Exception ex)
    {
        results.Add((name, false, ex.Message));
        Console.WriteLine($"FAIL {name}: {ex.Message}");
    }
}
static void Assert(bool cond, string msg)
{
    if (!cond) throw new Exception("assert: " + msg);
}
static async Task WaitUntil(Func<bool> cond, string what, int ms = 6000)
{
    var deadline = DateTime.UtcNow.AddMilliseconds(ms);
    while (DateTime.UtcNow < deadline)
    {
        if (cond()) return;
        await Task.Delay(25);
    }
    throw new Exception("timeout waiting for " + what);
}

static byte[] Jpeg(int width = 640, int height = 480) => new byte[]
{
    0xFF, 0xD8,
    0xFF, 0xC0, 0, 11, 8,
    (byte)(height >> 8), (byte)height, (byte)(width >> 8), (byte)width,
    1, 1, 0x11, 0,
    0xFF, 0xD9,
};

// ------------------------------------------------------------ host fixture
string root = Path.Combine(Path.GetTempPath(), "djnlink-tests-" + Guid.NewGuid().ToString("N")[..8]);
Directory.CreateDirectory(root);
string receiveDir = Path.Combine(root, "received");
string syncDir = Path.Combine(root, "sync");
int port;
using (var probe = new TcpListener(IPAddress.Loopback, 0))
{
    probe.Start();
    port = ((IPEndPoint)probe.LocalEndpoint).Port;
}

var identityStore = new FileIdentityStore(Path.Combine(root, "identity.json"));
var identity = identityStore.LoadOrCreate("Test PC");
var trusted = new TrustedStore(Path.Combine(root, "trusted.json"));
var approvals = new StubApprovals();
var options = new LinkHostOptions
{
    TcpPort = port,
    EnableDiscovery = false,
    ReceiveFolder = receiveDir,
    SyncFolder = syncDir,
};
using var host = new LinkHost(identity, trusted, options, approvals);

var texts = new List<string>();
var clipboards = new List<string>();
var receivedFiles = new List<ReceivedFile>();
host.TextReceived += (_, body) => { lock (texts) texts.Add(body); };
host.ClipboardReceived += (_, body) => { lock (clipboards) clipboards.Add(body); };
host.FileReceived += f => { lock (receivedFiles) receivedFiles.Add(f); };
var notifications = new List<PhoneNotification>();
var notifRemoved = new List<string>();
var mediaStates = new List<MediaState>();
var remoteInputs = new List<RemoteInput>();
host.NotificationPosted += (_, n) => { lock (notifications) notifications.Add(n); };
host.NotificationRemoved += (_, id) => { lock (notifRemoved) notifRemoved.Add(id); };
host.MediaStateReceived += (_, m) => { lock (mediaStates) mediaStates.Add(m); };
host.RemoteInputReceived += (_, r) => { lock (remoteInputs) remoteInputs.Add(r); };
var syncResults = new List<SyncManifestResult>();
host.SyncManifestHandled += (_, r) => { lock (syncResults) syncResults.Add(r); };
host.Log += m => Console.WriteLine("  [host] " + m);
host.Start();
Console.WriteLine($"Host {identity.DeviceId} on port {port}, data in {root}");

var phone = new RawClient("Redmi Test");
TaskCompletionSource<bool>? pairingGate = null;
string? capturedSas = null;
approvals.OnPairing = req =>
{
    capturedSas = req.Sas;
    pairingGate = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
    return pairingGate.Task;
};

await Test("v6 handshake: commit round + hello v6 + SAS match", async () =>
{
    await phone.ConnectAsync(port);
    await WaitUntil(() => capturedSas is not null, "pairing request");
    Assert(phone.MyCommit.Length == 32 && phone.ServerCommit.Length == 32,
        "both sides sent 32-byte commitments before hello");
    Assert(phone.ServerCommitVerified,
        "responder hello matches its earlier commitment (client-side verify)");
    Assert(capturedSas == phone.Sas, $"host SAS {capturedSas} != client SAS {phone.Sas}");
    Assert(phone.Sas.Length == 6, "SAS is 6 digits");
    Assert(phone.Sas == V6.Sas(phone.TranscriptBytes),
        "SAS is the transcript-bound v6 SAS");
    Assert(phone.ServerHelloVersion == 6, "host hello is version 6");
    await WaitUntil(() => host.Peers.Any(p => p.DeviceId == phone.DeviceId &&
        p.ProtocolVersion == 6), "peer protocol version 6 recorded");
});

await Test("pairing accept stores trust (laptop confirms first)", async () =>
{
    pairingGate!.SetResult(true);              // user confirms on Windows
    // Regression (Ziad, v1.0.0): phone-initiated pairing deadlocked
    // because the responder-role PC never sent pair_confirm, and
    // Android ignores a bare pair_result without it. The laptop's
    // confirmation must reach the phone BEFORE the phone confirms.
    var confirm = await phone.WaitForAsync("pair_confirm",
        m => m["sas"]!.GetValue<string>() == phone.Sas);
    Assert(confirm is not null, "laptop pair_confirm reaches phone first");
    await phone.SendJsonAsync(new JsonObject { ["type"] = "pair_confirm", ["sas"] = phone.Sas });
    var result = await phone.WaitForAsync("pair_result");
    Assert(result["accepted"]!.GetValue<bool>(), "pair_result accepted");
    await WaitUntil(() => trusted.IsTrusted(phone.DeviceId, phone.PublicKey), "trust stored");
    Assert(host.Peers.Any(p => p.DeviceId == phone.DeviceId && p.IsTrusted), "peer marked trusted");
});

await Test("encrypted text + clipboard round-trip", async () =>
{
    await phone.SendJsonAsync(new JsonObject { ["type"] = "text", ["body"] = "سلام من الموبايل" });
    await phone.SendJsonAsync(new JsonObject { ["type"] = "clipboard", ["body"] = "clip-123" });
    await WaitUntil(() => { lock (texts) return texts.Contains("سلام من الموبايل"); }, "text event");
    await WaitUntil(() => { lock (clipboards) return clipboards.Contains("clip-123"); }, "clipboard event");
    await host.SendTextAsync("رد من الكمبيوتر", phone.DeviceId);
    var msg = await phone.WaitForAsync("text", m => m["body"]!.GetValue<string>() == "رد من الكمبيوتر");
    Assert(msg is not null, "host->phone text");
    await host.SendClipboardAsync("pc-clip", phone.DeviceId);
    await phone.WaitForAsync("clipboard", m => m["body"]!.GetValue<string>() == "pc-clip");
    // «افتح كرابط هناك» must arrive as link_open (phone opens it
    // directly), never the old clipboard-history "link" type.
    await host.SendLinkAsync("youtube.com/watch?v=1", phone.DeviceId);
    var linkOpen = await phone.WaitForAsync("link_open",
        m => m["url"]!.GetValue<string>() == "https://youtube.com/watch?v=1");
    Assert(linkOpen is not null, "host->phone link_open normalized");
});

byte[] fileData = RandomNumberGenerator.GetBytes(300_000);
await Test("file transfer with SHA-256 verify", async () =>
{
    string sha = Convert.ToHexString(SHA256.HashData(fileData)).ToLowerInvariant();
    string tid = Guid.NewGuid().ToString();
    await phone.SendJsonAsync(new JsonObject
    {
        ["type"] = "file_offer", ["transferId"] = tid, ["name"] = "photo.bin",
        ["size"] = fileData.Length, ["sha256"] = sha, ["kind"] = "file",
    });
    var accept = await phone.WaitForAsync("file_accept", m => m["transferId"]!.GetValue<string>() == tid);
    Assert(accept["offset"]!.GetValue<long>() == 0, "fresh offset 0");
    await phone.SendChunksAsync(tid, fileData, 0);
    await phone.SendJsonAsync(new JsonObject { ["type"] = "file_done", ["transferId"] = tid });
    var ack = await phone.WaitForAsync("file_ack", m => m["transferId"]!.GetValue<string>() == tid);
    Assert(ack["ok"]!.GetValue<bool>(), "ack ok");
    var path = Path.Combine(receiveDir, "photo.bin");
    Assert(File.Exists(path), "file landed in receive folder");
    Assert((await File.ReadAllBytesAsync(path)).SequenceEqual(fileData), "bytes identical");
});

await Test("resume from partial .part offset", async () =>
{
    byte[] data = RandomNumberGenerator.GetBytes(400_000);
    string sha = Convert.ToHexString(SHA256.HashData(data)).ToLowerInvariant();
    string tid1 = Guid.NewGuid().ToString();
    await phone.SendJsonAsync(new JsonObject
    {
        ["type"] = "file_offer", ["transferId"] = tid1, ["name"] = "big.bin",
        ["size"] = data.Length, ["sha256"] = sha, ["kind"] = "file",
    });
    await phone.WaitForAsync("file_accept", m => m["transferId"]!.GetValue<string>() == tid1);
    const int partial = 150_000;
    await phone.SendChunksAsync(tid1, data[..partial], 0);
    await Task.Delay(300); // let host flush chunks
    phone.Disconnect();
    await WaitUntil(() => host.Peers.All(p => p.DeviceId != phone.DeviceId), "host sees disconnect");
    Assert(Directory.GetFiles(receiveDir, "big.bin.*.part").Length == 1, ".part kept for resume (peer-namespaced)");

    await phone.ConnectAsync(port); // same identity: already trusted, no pairing
    string tid2 = Guid.NewGuid().ToString();
    await phone.SendJsonAsync(new JsonObject
    {
        ["type"] = "file_offer", ["transferId"] = tid2, ["name"] = "big.bin",
        ["size"] = data.Length, ["sha256"] = sha, ["kind"] = "file",
    });
    var accept = await phone.WaitForAsync("file_accept", m => m["transferId"]!.GetValue<string>() == tid2);
    long offset = accept["offset"]!.GetValue<long>();
    Assert(offset == partial, $"resume offset {offset} == {partial}");
    await phone.SendChunksAsync(tid2, data[(int)offset..], offset);
    await phone.SendJsonAsync(new JsonObject { ["type"] = "file_done", ["transferId"] = tid2 });
    var ack = await phone.WaitForAsync("file_ack", m => m["transferId"]!.GetValue<string>() == tid2);
    Assert(ack["ok"]!.GetValue<bool>(), "ack ok after resume");
    Assert((await File.ReadAllBytesAsync(Path.Combine(receiveDir, "big.bin"))).SequenceEqual(data),
        "resumed file identical");
});

await Test("untrusted device rejected before pairing", async () =>
{
    var stranger = new RawClient("Stranger");
    var gate = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
    approvals.OnPairing = _ => gate.Task; // user has not decided yet
    await stranger.ConnectAsync(port);
    await Task.Delay(200);
    string tid = Guid.NewGuid().ToString();
    await stranger.SendJsonAsync(new JsonObject
    {
        ["type"] = "file_offer", ["transferId"] = tid, ["name"] = "evil.bin",
        ["size"] = 10, ["sha256"] = new string('a', 64), ["kind"] = "file",
    });
    var reject = await stranger.WaitForAsync("file_reject", m => m["transferId"]!.GetValue<string>() == tid);
    Assert(reject["reason"]!.GetValue<string>() == "not_paired", "reject reason not_paired");
    int clipsBefore;
    lock (clipboards) clipsBefore = clipboards.Count;
    await stranger.SendJsonAsync(new JsonObject { ["type"] = "clipboard", ["body"] = "stranger-clip" });
    await Task.Delay(400);
    lock (clipboards) Assert(clipboards.Count == clipsBefore, "unpaired clipboard dropped");
    stranger.Disconnect();
    gate.TrySetResult(false);
});

await Test("guest:true rejected (v6 commit and legacy direct hello)", async () =>
{
    // Guest send was removed: a hello claiming guest:true is refused
    // even when its commitment is internally consistent, and even on
    // the legacy direct-hello path with a code attached.
    approvals.OnPairing = _ => Task.FromResult(true);
    foreach (var guest in new[]
    {
        new RawClient("Guest V6") { GuestHello = true },
        new RawClient("Guest Legacy") { GuestHello = true, UseLegacyHello = true },
        new RawClient("Guest Flip")
        {
            HelloMutator = h => { h["guest"] = true; return h; },
        },
        new RawClient("Guest Code Field")
        {
            HelloMutator = h => { h["guestCode"] = "123456"; return h; },
        },
    })
    {
        bool rejected = false;
        try { await guest.ConnectAsync(port); }
        catch { rejected = true; }
        await Task.Delay(300);
        Assert(rejected || host.Peers.All(p => p.DeviceId != guest.DeviceId),
            "guest hello never registers a session");
        Assert(!trusted.IsTrusted(guest.DeviceId, guest.PublicKey),
            "guest never becomes trusted");
        guest.Disconnect();
    }
    // The trusted phone session is untouched by guest attempts.
    await phone.SendJsonAsync(new JsonObject { ["type"] = "ping" });
    await phone.WaitForAsync("pong");
});

await Test("bad filename sanitization", async () =>
{
    Assert(FileNames.Sanitize("../../evil.txt") == "evil.txt", "unix traversal");
    Assert(FileNames.Sanitize("..\\..\\evil2.txt") == "evil2.txt", "windows traversal");
    Assert(FileNames.Sanitize("C:\\Windows\\System32\\x.dll") == "x.dll", "drive path");
    Assert(FileNames.Sanitize("..") == "file", "dotdot");
    Assert(FileNames.Sanitize("CON.txt") == "_CON.txt", "reserved name");
    Assert(FileNames.Sanitize("a/b:c*d?.txt") == "b_c_d_.txt", "invalid chars");

    byte[] data = Encoding.UTF8.GetBytes("traversal attempt");
    string sha = Convert.ToHexString(SHA256.HashData(data)).ToLowerInvariant();
    string tid = Guid.NewGuid().ToString();
    await phone.SendJsonAsync(new JsonObject
    {
        ["type"] = "file_offer", ["transferId"] = tid, ["name"] = "../../evil.txt",
        ["size"] = data.Length, ["sha256"] = sha, ["kind"] = "file",
    });
    await phone.WaitForAsync("file_accept", m => m["transferId"]!.GetValue<string>() == tid);
    await phone.SendChunksAsync(tid, data, 0);
    await phone.SendJsonAsync(new JsonObject { ["type"] = "file_done", ["transferId"] = tid });
    var ack = await phone.WaitForAsync("file_ack", m => m["transferId"]!.GetValue<string>() == tid);
    Assert(ack["ok"]!.GetValue<bool>(), "ack ok");
    Assert(File.Exists(Path.Combine(receiveDir, "evil.txt")), "landed sanitized inside receive folder");
    Assert(!File.Exists(Path.Combine(root, "evil.txt")), "did not escape receive folder");
});

await Test("size cap rejects oversized offer before bytes move", async () =>
{
    options.SizeCapBytes = 1024;
    try
    {
        string tid = Guid.NewGuid().ToString();
        await phone.SendJsonAsync(new JsonObject
        {
            ["type"] = "file_offer", ["transferId"] = tid, ["name"] = "huge.bin",
            ["size"] = 2048, ["sha256"] = new string('b', 64), ["kind"] = "file",
        });
        var reject = await phone.WaitForAsync("file_reject", m => m["transferId"]!.GetValue<string>() == tid);
        Assert(reject["reason"]!.GetValue<string>() == "too_large", "reason too_large");
    }
    finally { options.SizeCapBytes = Protocol.DefaultSizeCapBytes; }
});

await Test("host sends file to phone (outgoing + resume offset honored)", async () =>
{
    // Phone side: auto-accept offers asking to resume from 1000 bytes.
    phone.AutoAcceptOffset = 1000;
    string src = Path.Combine(root, "outgoing.bin");
    byte[] data = RandomNumberGenerator.GetBytes(50_000);
    await File.WriteAllBytesAsync(src, data);
    string tid = await host.SendFileAsync(phone.DeviceId, src);
    Assert(phone.ReceivedChunks.TryGetValue(tid, out var got), "phone got chunks");
    Assert(got!.Count > 0 && got[0].Offset == 1000, "sender resumed at requested offset");
    var assembled = new byte[data.Length];
    Array.Copy(data, assembled, 1000); // bytes phone already held
    foreach (var (off, bytes) in got) Array.Copy(bytes, 0, assembled, off, bytes.Length);
    Assert(assembled.SequenceEqual(data), "outgoing bytes identical");
    phone.AutoAcceptOffset = null;
});

await Test("discovery announcement parse (UDP send blocked in this sandbox)", async () =>
{
    // NOTE: this sandbox returns EPERM on UDP send, so a live broadcast
    // cannot be exercised here; the exact parse path the listener uses is
    // tested instead. Live discovery needs Ziad's laptop + phone on one LAN.
    string name64 = Convert.ToBase64String(Encoding.UTF8.GetBytes("ريدمي زياد"));
    string discoveredId = Guid.NewGuid().ToString();
    string wire = $"DJNLINK1 {discoveredId} 47232 {name64} android";
    Assert(Discovery.TryParseAnnouncement(wire, "192.168.1.50", "my-id", out var dev),
        "valid announcement parses");
    Assert(dev!.DeviceId == discoveredId && dev.Name == "ريدمي زياد" &&
           dev.Platform == "android" && dev.TcpPort == 47232 && dev.IpAddress == "192.168.1.50",
        "fields correct");
    Assert(!Discovery.TryParseAnnouncement(wire, "192.168.1.50", discoveredId, out _),
        "own announcement ignored");
    Assert(!Discovery.TryParseAnnouncement("DJNLINK1 x notaport !!! android", "1.2.3.4", "me", out _),
        "malformed rejected");
    Assert(!Discovery.TryParseAnnouncement("OTHER x 47232 " + name64 + " android", "1.2.3.4", "me", out _),
        "wrong magic rejected");
    Assert(!Discovery.TryParseAnnouncement(
        $"DJNLINK1 not-a-uuid 47232 {name64} android", "1.2.3.4", "me", out _),
        "non-UUID discovery id rejected");
    Assert(!Discovery.TryParseAnnouncement(
        $"DJNLINK1 {Guid.NewGuid()} 47232 {Convert.ToBase64String(new byte[600])} android",
        "1.2.3.4", "me", out _), "oversized discovery name rejected");
    Assert(Discovery.TryParseAnnouncement(
        $"DJNLINK1 {Guid.NewGuid()} 47232 {name64} evilplatform",
        "1.2.3.4", "me", out var odd) && odd!.Platform == "unknown",
        "unknown discovery platform normalized");
    await Task.CompletedTask;
});

await Test("v0.2 notification round-trip + reply + dismiss + removed", async () =>
{
    await phone.SendJsonAsync(new JsonObject
    {
        ["type"] = "notification_posted", ["id"] = "n1", ["package"] = "com.whatsapp",
        ["appName"] = "واتساب", ["title"] = "سلمى", ["body"] = "وصلت؟",
        ["canReply"] = true, ["time"] = DateTimeOffset.Now.ToUnixTimeMilliseconds(),
    });
    await WaitUntil(() => { lock (notifications) return notifications.Any(n => n.Id == "n1"); },
        "notification event");
    lock (notifications)
    {
        var n = notifications.First(x => x.Id == "n1");
        Assert(n.AppName == "واتساب" && n.Title == "سلمى" && n.CanReply, "fields parsed");
    }
    await host.SendNotificationReplyAsync(phone.DeviceId, "n1", "أيوه وصلت");
    var reply = await phone.WaitForAsync("notification_reply",
        m => m["id"]!.GetValue<string>() == "n1");
    Assert(reply["text"]!.GetValue<string>() == "أيوه وصلت", "reply text");
    await host.SendNotificationDismissAsync(phone.DeviceId, "n1");
    await phone.WaitForAsync("notification_dismiss", m => m["id"]!.GetValue<string>() == "n1");
    await phone.SendJsonAsync(new JsonObject { ["type"] = "notification_removed", ["id"] = "n1" });
    await WaitUntil(() => { lock (notifRemoved) return notifRemoved.Contains("n1"); }, "removed event");
});

await Test("media_state/control both ways; call_state + dnd_state removed (ignored)", async () =>
{
    await phone.SendJsonAsync(new JsonObject
    {
        ["type"] = "media_state", ["title"] = "أغنية", ["artist"] = "فنان",
        ["app"] = "Spotify", ["playing"] = true, ["positionMs"] = 5000, ["durationMs"] = 200000,
    });
    // Removed in v1: call banner + DND sync. An old peer sending them
    // is ignored/denied, never fatal, and nothing is echoed back.
    phone.ClearMessages();
    await phone.SendJsonAsync(new JsonObject
    {
        ["type"] = "call_state", ["state"] = "ringing", ["name"] = "أمي",
    });
    await phone.SendJsonAsync(new JsonObject { ["type"] = "dnd_state", ["enabled"] = true });
    await WaitUntil(() => { lock (mediaStates) return mediaStates.Any(m => m.Title == "أغنية" && m.Playing); }, "media event");
    await Task.Delay(400);
    Assert(!phone.HasMessage("call_state") && !phone.HasMessage("dnd_state"),
        "removed call/dnd types are not echoed or answered");
    await host.SendMediaControlAsync(phone.DeviceId, "play_pause");
    var ctrl = await phone.WaitForAsync("media_control");
    Assert(ctrl["action"]!.GetValue<string>() == "play_pause", "media control action");
    await host.SendMediaStateAsync(new MediaState("PC song", "PC artist", "PC", false, 0, 1000), phone.DeviceId);
    var ms = await phone.WaitForAsync("media_state");
    Assert(ms["title"]!.GetValue<string>() == "PC song", "pc media state sent");
    await phone.SendJsonAsync(new JsonObject { ["type"] = "ping" });
    await phone.WaitForAsync("pong");
});

await Test("v1.0.2 media artist-only + reason + media_request", async () =>
{
    await phone.SendJsonAsync(new JsonObject
    {
        ["type"] = "media_state", ["title"] = "", ["artist"] = "فنان بس",
        ["app"] = "Spotify", ["playing"] = true,
        ["available"] = true, ["reason"] = "",
    });
    await WaitUntil(() => { lock (mediaStates)
        return mediaStates.Any(m => m.Artist == "فنان بس" && m.Available); },
        "artist-only media event");
    await phone.SendJsonAsync(new JsonObject
    {
        ["type"] = "media_state", ["title"] = "", ["artist"] = "",
        ["app"] = "", ["playing"] = false,
        ["available"] = false, ["reason"] = "no_permission",
    });
    await WaitUntil(() => { lock (mediaStates)
        return mediaStates.Any(m => !m.Available && m.Reason == "no_permission"); },
        "media reason event");
    phone.ClearMessages();
    await host.SendMediaRequestAsync(phone.DeviceId);
    await phone.WaitForAsync("media_request");
});



await Test("v1.0.2 approval dialog failure rejects as approval_error, logged", async () =>
{
    approvals.OnFileOffer = _ => throw new InvalidOperationException("dialog boom");
    try
    {
        string tid = Guid.NewGuid().ToString();
        byte[] data = Encoding.UTF8.GetBytes("approval error file");
        string sha = Convert.ToHexString(SHA256.HashData(data)).ToLowerInvariant();
        await phone.SendJsonAsync(new JsonObject
        {
            ["type"] = "file_offer", ["transferId"] = tid, ["name"] = "a.txt",
            ["size"] = data.Length, ["sha256"] = sha, ["kind"] = "file",
        });
        var reject = await phone.WaitForAsync("file_reject",
            m => m["transferId"]!.GetValue<string>() == tid);
        Assert(reject["reason"]!.GetValue<string>() == "approval_error",
            "distinct approval_error reason, not a fake user rejection");
    }
    finally { approvals.OnFileOffer = _ => Task.FromResult(true); }
});

await Test("v0.2 remote_input validation + rate limit", async () =>
{
    // Gate unit checks
    var gate = new RemoteInputGate();
    var now = DateTimeOffset.Now;
    Assert(gate.TryAccept("move", 99999, -99999, "", "", "", now) is { Dx: 2000, Dy: -2000 },
        "deltas clamped");
    Assert(gate.TryAccept("teleport", 0, 0, "", "", "", now) is null, "unknown kind rejected");
    Assert(gate.TryAccept("click", 0, 0, "side", "", "", now) is null, "bad button rejected");
    Assert(gate.TryAccept("key", 0, 0, "", "ctrl+alt+del;rm", "", now) is null, "bad key rejected");
    Assert(gate.TryAccept("text", 0, 0, "", "", new string('x', 2000), now) is null, "long text rejected");
    var gate2 = new RemoteInputGate();
    int accepted = 0;
    for (int i = 0; i < 300; i++)
        if (gate2.TryAccept("move", 1, 1, "", "", "", now) is not null) accepted++;
    Assert(accepted == RemoteInputGate.MaxEventsPerSecond, $"rate limit {accepted}");
    Assert(gate2.TryAccept("move", 1, 1, "", "", "", now.AddSeconds(2)) is not null,
        "window slides");

    // Wire: valid input arrives, invalid is dropped
    int before; lock (remoteInputs) before = remoteInputs.Count;
    await phone.SendJsonAsync(new JsonObject
    {
        ["type"] = "remote_input", ["kind"] = "move", ["dx"] = 10, ["dy"] = -5,
    });
    await phone.SendJsonAsync(new JsonObject
    {
        ["type"] = "remote_input", ["kind"] = "click", ["button"] = "left",
    });
    await phone.SendJsonAsync(new JsonObject
    {
        ["type"] = "remote_input", ["kind"] = "nonsense",
    });
    await WaitUntil(() => { lock (remoteInputs) return remoteInputs.Count == before + 2; },
        "two valid remote inputs");
    lock (remoteInputs)
    {
        Assert(remoteInputs[before].Kind == "move" && remoteInputs[before].Dx == 10, "move parsed");
        Assert(remoteInputs[before + 1].Kind == "click" && remoteInputs[before + 1].Button == "left",
            "click parsed");
    }
});

await Test("storage browsing removed: storage_* from old peer ignored/denied", async () =>
{
    // Storage browsing was removed (standing data exposure). Every
    // storage_* type from an old peer must be ignored: no listing is
    // served, no download is started, no file lands, session survives.
    phone.ClearMessages();
    await phone.SendJsonAsync(new JsonObject
    {
        ["type"] = "storage_list_request", ["requestId"] = "r1", ["path"] = "/",
    });
    await phone.SendJsonAsync(new JsonObject
    {
        ["type"] = "storage_download", ["path"] = "/notes.txt",
    });
    await phone.SendJsonAsync(new JsonObject
    {
        ["type"] = "storage_list", ["requestId"] = "r1", ["path"] = "/",
        ["entries"] = new JsonArray
        {
            new JsonObject { ["name"] = "notes.txt", ["isDir"] = false, ["size"] = 12, ["modified"] = 2 },
        },
    });
    await Task.Delay(500);
    Assert(!phone.HasMessage("storage_list") &&
           !phone.HasMessage("storage_list_request") &&
           !phone.HasMessage("storage_download") &&
           !phone.HasMessage("file_offer"),
        "no storage reply or download offer is produced");
    await phone.SendJsonAsync(new JsonObject { ["type"] = "ping" });
    await phone.WaitForAsync("pong");
});

await Test("removed types ignored: tray/recent_photos/photo_request + unknown", async () =>
{
    // Shared tray, recent-photos pull and photo_request were removed.
    // An old (even trusted) peer sending them gets no reply, no file
    // offer, and the session stays alive.
    phone.ClearMessages();
    int textsBefore, clipsBefore, notifBefore;
    lock (texts) textsBefore = texts.Count;
    lock (clipboards) clipsBefore = clipboards.Count;
    lock (notifications) notifBefore = notifications.Count;
    await phone.SendJsonAsync(new JsonObject
    {
        ["type"] = "tray", ["id"] = "t1", ["kind"] = "text",
        ["body"] = "tray-body", ["createdAt"] = 0,
    });
    await phone.SendJsonAsync(new JsonObject
    {
        ["type"] = "recent_photos",
        ["items"] = new JsonArray
        {
            new JsonObject { ["id"] = "p1", ["name"] = "a.jpg", ["thumbBase64"] = "" },
        },
    });
    await phone.SendJsonAsync(new JsonObject { ["type"] = "photo_request", ["id"] = "p1" });
    await phone.SendJsonAsync(new JsonObject { ["type"] = "totally_unknown_v9", ["foo"] = 1 });
    await Task.Delay(500);
    Assert(!phone.HasMessage("tray") && !phone.HasMessage("recent_photos") &&
           !phone.HasMessage("photo_request") && !phone.HasMessage("file_offer"),
        "removed tray/recent/photo types produce no reply or offer");
    lock (texts) Assert(texts.Count == textsBefore, "tray body not delivered as text");
    lock (clipboards) Assert(clipboards.Count == clipsBefore, "removed types not delivered as clipboard");
    lock (notifications) Assert(notifications.Count == notifBefore, "removed types not delivered as notification");
    await phone.SendJsonAsync(new JsonObject { ["type"] = "ping" });
    await phone.WaitForAsync("pong");
});

await Test("v0.3 sync manifest diff/want + confined paths + sync receive", async () =>
{
    // Path confinement units
    Assert(SyncEngine.NormalizeRelativePath("DCIM\\a.jpg") == "DCIM/a.jpg", "backslash normalized");
    Assert(SyncEngine.NormalizeRelativePath("../escape.txt") is null, "traversal rejected");
    Assert(SyncEngine.NormalizeRelativePath("DCIM/../../escape.txt") is null, "nested traversal rejected");
    Assert(SyncEngine.NormalizeRelativePath("/etc/passwd") is null, "absolute rejected");
    Assert(SyncEngine.NormalizeRelativePath("C:\\Windows\\x.dll") is null, "drive rejected");
    Assert(SyncEngine.ConfinedPath(syncDir, "DCIM/a.jpg") is not null, "confined ok");

    // Local state: old.jpg identical, changed.jpg stale, notes.txt same
    // size+mtime (no hash), new.jpg missing.
    Directory.CreateDirectory(Path.Combine(syncDir, "DCIM"));
    byte[] oldData = Encoding.UTF8.GetBytes("already backed up");
    byte[] changedOld = Encoding.UTF8.GetBytes("version one");
    byte[] changedNew = Encoding.UTF8.GetBytes("version two");
    byte[] newData = Encoding.UTF8.GetBytes("brand new photo");
    byte[] notesData = Encoding.UTF8.GetBytes("same notes");
    await File.WriteAllBytesAsync(Path.Combine(syncDir, "DCIM", "old.jpg"), oldData);
    await File.WriteAllBytesAsync(Path.Combine(syncDir, "DCIM", "changed.jpg"), changedOld);
    string notesPath = Path.Combine(syncDir, "notes.txt");
    await File.WriteAllBytesAsync(notesPath, notesData);
    long notesMtime = new DateTimeOffset(new FileInfo(notesPath).LastWriteTimeUtc).ToUnixTimeSeconds();
    string Sha(byte[] b) => Convert.ToHexString(SHA256.HashData(b)).ToLowerInvariant();

    await phone.SendJsonAsync(new JsonObject
    {
        ["type"] = "sync_manifest", ["folderId"] = "photos",
        ["entries"] = new JsonArray
        {
            new JsonObject { ["path"] = "DCIM/old.jpg", ["size"] = oldData.Length, ["modified"] = 1, ["sha256"] = Sha(oldData) },
            new JsonObject { ["path"] = "DCIM/changed.jpg", ["size"] = changedNew.Length, ["modified"] = 2, ["sha256"] = Sha(changedNew) },
            new JsonObject { ["path"] = "DCIM/new.jpg", ["size"] = newData.Length, ["modified"] = 3, ["sha256"] = Sha(newData) },
            new JsonObject { ["path"] = "notes.txt", ["size"] = notesData.Length, ["modified"] = notesMtime },
            new JsonObject { ["path"] = "../escape.txt", ["size"] = 5, ["modified"] = 4 },
            new JsonObject { ["path"] = "/etc/passwd", ["size"] = 5, ["modified"] = 5 },
        },
    });
    var want = await phone.WaitForAsync("sync_want",
        m => m["folderId"]!.GetValue<string>() == "photos");
    var wantPaths = (want["paths"] as JsonArray)!.Select(n => n!.GetValue<string>()).ToList();
    Assert(wantPaths.Count == 2 &&
           wantPaths.Contains("DCIM/changed.jpg") && wantPaths.Contains("DCIM/new.jpg"),
        "want only missing/changed: " + string.Join(",", wantPaths));
    await WaitUntil(() => { lock (syncResults) return syncResults.Count > 0; }, "sync result event");
    lock (syncResults)
    {
        var diff = syncResults[^1].Diff;
        Assert(diff.SkippedIdentical == 2, $"skipped identical {diff.SkippedIdentical}");
        Assert(diff.RejectedPaths == 2, $"rejected paths {diff.RejectedPaths}");
        Assert(diff.WantBytes == changedNew.Length + newData.Length, "want bytes");
    }

    // Wanted files arrive as kind=sync the Android way:
    // name=basename, path=relative path (subfolders included).
    foreach (var (rel, data) in new[] { ("DCIM/changed.jpg", changedNew), ("DCIM/new.jpg", newData) })
    {
        string tid = Guid.NewGuid().ToString();
        await phone.SendJsonAsync(new JsonObject
        {
            ["type"] = "file_offer", ["transferId"] = tid,
            ["name"] = rel.Split('/')[^1], ["path"] = rel,
            ["size"] = data.Length, ["sha256"] = Sha(data), ["kind"] = "sync",
        });
        await phone.WaitForAsync("file_accept", m => m["transferId"]!.GetValue<string>() == tid);
        await phone.SendChunksAsync(tid, data, 0);
        await phone.SendJsonAsync(new JsonObject { ["type"] = "file_done", ["transferId"] = tid });
        var ack = await phone.WaitForAsync("file_ack", m => m["transferId"]!.GetValue<string>() == tid);
        Assert(ack["ok"]!.GetValue<bool>(), "sync ack ok " + rel);
    }
    Assert((await File.ReadAllBytesAsync(Path.Combine(syncDir, "DCIM", "changed.jpg")))
        .SequenceEqual(changedNew), "changed file overwritten in place");
    Assert((await File.ReadAllBytesAsync(Path.Combine(syncDir, "DCIM", "new.jpg")))
        .SequenceEqual(newData), "new file in confined subfolder");
    Assert(!File.Exists(Path.Combine(root, "escape.txt")), "nothing escaped sync folder");

    // Traversal sync offer is refused outright.
    string badTid = Guid.NewGuid().ToString();
    await phone.SendJsonAsync(new JsonObject
    {
        ["type"] = "file_offer", ["transferId"] = badTid, ["name"] = "../../escape.txt",
        ["size"] = 5, ["sha256"] = new string('c', 64), ["kind"] = "sync",
    });
    var badReject = await phone.WaitForAsync("file_reject",
        m => m["transferId"]!.GetValue<string>() == badTid);
    Assert(badReject["reason"]!.GetValue<string>() == "bad_path", "traversal sync offer rejected");
});

await Test("sensitive kind removed: offer rejected, nothing lands", async () =>
{
    // Sensitive send/receive was removed (false assurance). The kind
    // is rejected outright even from the trusted phone, before bytes.
    byte[] data = Encoding.UTF8.GetBytes("secret document");
    string sha = Convert.ToHexString(SHA256.HashData(data)).ToLowerInvariant();
    string tid = Guid.NewGuid().ToString();
    await phone.SendJsonAsync(new JsonObject
    {
        ["type"] = "file_offer", ["transferId"] = tid, ["name"] = "secret.txt",
        ["size"] = data.Length, ["sha256"] = sha, ["kind"] = "sensitive",
        ["expiresSeconds"] = 120,
    });
    var reject = await phone.WaitForAsync("file_reject",
        m => m["transferId"]!.GetValue<string>() == tid);
    Assert(reject["reason"] is not null, "sensitive offer rejected with a reason");
    await Task.Delay(300);
    Assert(!File.Exists(Path.Combine(receiveDir, "secret.txt")),
        "sensitive file never lands in receive folder");
    lock (receivedFiles)
        Assert(!receivedFiles.Any(f => f.Kind == "sensitive"),
            "no sensitive received event");
    await phone.SendJsonAsync(new JsonObject { ["type"] = "ping" });
    await phone.WaitForAsync("pong");
});

await Test("file approval asked for trusted offers; denial rejects (no auto-accept)", async () =>
{
    // Trusted-auto file accept was removed: every incoming offer asks
    // the approvals callback, and a denial rejects before bytes move.
    byte[] data = Encoding.UTF8.GetBytes("needs approval");
    string sha = Convert.ToHexString(SHA256.HashData(data)).ToLowerInvariant();
    int askedBefore = approvals.FileOffersAsked;
    approvals.OnFileOffer = _ => Task.FromResult(false);
    try
    {
        string tid = Guid.NewGuid().ToString();
        await phone.SendJsonAsync(new JsonObject
        {
            ["type"] = "file_offer", ["transferId"] = tid, ["name"] = "denied.txt",
            ["size"] = data.Length, ["sha256"] = sha, ["kind"] = "file",
        });
        var reject = await phone.WaitForAsync("file_reject",
            m => m["transferId"]!.GetValue<string>() == tid);
        Assert(reject["reason"] is not null, "denied offer rejected");
        Assert(approvals.FileOffersAsked == askedBefore + 1,
            "approval was asked even though the peer is trusted");
        Assert(!File.Exists(Path.Combine(receiveDir, "denied.txt")),
            "denied file never lands");
    }
    finally { approvals.OnFileOffer = _ => Task.FromResult(true); }
    // Approved again: the same kind of offer now asks and is accepted.
    string tid2 = Guid.NewGuid().ToString();
    await phone.SendJsonAsync(new JsonObject
    {
        ["type"] = "file_offer", ["transferId"] = tid2, ["name"] = "approved.txt",
        ["size"] = data.Length, ["sha256"] = sha, ["kind"] = "file",
    });
    await phone.WaitForAsync("file_accept",
        m => m["transferId"]!.GetValue<string>() == tid2);
    Assert(approvals.FileOffersAsked == askedBefore + 2,
        "approval asked again for the accepted offer");
    await phone.SendChunksAsync(tid2, data, 0);
    await phone.SendJsonAsync(new JsonObject { ["type"] = "file_done", ["transferId"] = tid2 });
    var ack = await phone.WaitForAsync("file_ack",
        m => m["transferId"]!.GetValue<string>() == tid2);
    Assert(ack["ok"]!.GetValue<bool>(), "approved file ack ok");
});

await Test("v0.3 scan offer lands as kind=scan", async () =>
{
    byte[] data = new byte[] { 0xFF, 0xD8, 0xFF, 0xE0, 1, 2, 3, 0xFF, 0xD9 };
    string sha = Convert.ToHexString(SHA256.HashData(data)).ToLowerInvariant();
    string tid = Guid.NewGuid().ToString();
    await phone.SendJsonAsync(new JsonObject
    {
        ["type"] = "file_offer", ["transferId"] = tid, ["name"] = "document.jpg",
        ["size"] = data.Length, ["sha256"] = sha, ["kind"] = "scan",
    });
    await phone.WaitForAsync("file_accept", m => m["transferId"]!.GetValue<string>() == tid);
    await phone.SendChunksAsync(tid, data, 0);
    await phone.SendJsonAsync(new JsonObject { ["type"] = "file_done", ["transferId"] = tid });
    var ack = await phone.WaitForAsync("file_ack", m => m["transferId"]!.GetValue<string>() == tid);
    Assert(ack["ok"]!.GetValue<bool>(), "scan ack ok");
    await WaitUntil(() =>
    {
        lock (receivedFiles) return receivedFiles.Any(f => f.Kind == "scan");
    }, "scan received event");
});

await Test("phone webcam removed: webcam_start phone + V frames ignored", async () =>
{
    // Phone-camera streaming to the PC was removed. An old peer
    // announcing/starting it, or pushing V frames, is ignored; the
    // PC-camera direction is covered by the v0.5 pc webcam test.
    phone.ClearMessages();
    await phone.SendJsonAsync(new JsonObject
    {
        ["type"] = "webcam_start", ["direction"] = "phone",
        ["width"] = 1280, ["height"] = 720, ["fps"] = 15,
    });
    await phone.SendJsonAsync(new JsonObject
    {
        ["type"] = "webcam_started", ["direction"] = "phone",
        ["width"] = 1280, ["height"] = 720, ["fps"] = 15,
    });
    await phone.SendVideoFrameAsync(Jpeg());
    await phone.SendVideoFrameAsync(new byte[] { 1, 2, 3, 4 });
    await phone.SendJsonAsync(new JsonObject
    {
        ["type"] = "webcam_stop", ["direction"] = "phone",
    });
    await Task.Delay(500);
    Assert(!phone.HasMessage("webcam_start") &&
           !phone.HasMessage("webcam_started") &&
           !phone.HasMessage("webcam_stop"),
        "phone-webcam messages are not answered");
    await phone.SendJsonAsync(new JsonObject { ["type"] = "ping" });
    await phone.WaitForAsync("pong");
});

await Test("JPEG/EXIF parsing for pc-camera frames", async () =>
{
    // Synthetic portrait JPEG: EXIF orientation 6 + SOF 720x1280 + trailing
    // Camera2-style padding after EOI.
    var bytes = new List<byte> { 0xFF, 0xD8 };
    var exif = new List<byte>();
    exif.AddRange("Exif\0\0"u8.ToArray());
    exif.AddRange(new byte[] { (byte)'I', (byte)'I', 42, 0, 8, 0, 0, 0 }); // TIFF LE, IFD at 8
    exif.AddRange(new byte[] { 1, 0 });                                    // 1 entry
    exif.AddRange(new byte[] { 0x12, 0x01, 3, 0, 1, 0, 0, 0, 6, 0, 0, 0 }); // orientation=6
    exif.AddRange(new byte[] { 0, 0, 0, 0 });
    bytes.AddRange(new byte[] { 0xFF, 0xE1, 0, (byte)(exif.Count + 2) });
    bytes.AddRange(exif);
    bytes.AddRange(new byte[]
    {
        0xFF, 0xC0, 0, 11, 8, 0x05, 0x00, 0x02, 0xD0, 1, 1, 0x11, 0,
        0xFF, 0xD9, 0, 0, 0, 0, // EOI + padding
    });
    var normalized = JpegFrame.Normalize(bytes.ToArray());
    Assert(normalized is not null && normalized[^2] == 0xFF && normalized[^1] == 0xD9,
        "trailing padding trimmed to EOI");
    Assert(JpegFrame.TryReadInfo(normalized!, out int w, out int h, out int orientation) &&
           w == 720 && h == 1280 && orientation == 6,
        "portrait dimensions + EXIF orientation parsed");
    Assert(JpegFrame.Normalize(new byte[] { 1, 2, 3 }) is null,
        "non-JPEG rejected");
    await Task.CompletedTask;
});

await Test("phone V-frame flood ignored, session survives", async () =>
{
    // Unsolicited phone-camera frames (removed feature) must not be
    // dispatched anywhere and must not kill or starve the session.
    byte[] jpeg = Jpeg();
    for (int i = 0; i < 120; i++)
        await phone.SendVideoFrameAsync(jpeg);
    await phone.SendVideoFrameAsync(new byte[] { 9, 9, 9 }); // invalid
    await Task.Delay(500);
    Assert(host.Peers.Any(p => p.DeviceId == phone.DeviceId && p.IsConnected),
        "session survives V-frame flood");
    await phone.SendJsonAsync(new JsonObject { ["type"] = "ping" });
    await phone.WaitForAsync("pong");
});

await Test("sync offers ask approval (no receive auto-accept)", async () =>
{
    // Incoming sync/backup offers ask like every other kind; the
    // manifest flow itself is covered above.
    byte[] data = Encoding.UTF8.GetBytes("sync needs approval");
    string sha = Convert.ToHexString(SHA256.HashData(data)).ToLowerInvariant();
    // Sync offers must be manifest-wanted first; then they still ask.
    await phone.SendJsonAsync(new JsonObject
    {
        ["type"] = "sync_manifest", ["folderId"] = "ask-first",
        ["entries"] = new JsonArray
        {
            new JsonObject
            {
                ["path"] = "DCIM/ask-first.jpg", ["size"] = data.Length,
                ["modified"] = 1, ["sha256"] = sha,
            },
        },
    });
    var want = await phone.WaitForAsync("sync_want",
        m => m["folderId"]!.GetValue<string>() == "ask-first");
    Assert((want["paths"] as JsonArray)!.Any(n =>
        n!.GetValue<string>() == "DCIM/ask-first.jpg"),
        "manifest want includes the sync file");
    int askedBefore = approvals.FileOffersAsked;
    approvals.OnFileOffer = offer =>
        Task.FromResult(offer.Kind != "sync");
    try
    {
        string tid = Guid.NewGuid().ToString();
        await phone.SendJsonAsync(new JsonObject
        {
            ["type"] = "file_offer", ["transferId"] = tid,
            ["name"] = "DCIM/ask-first.jpg", ["size"] = data.Length,
            ["sha256"] = sha, ["kind"] = "sync",
        });
        var reject = await phone.WaitForAsync("file_reject",
            m => m["transferId"]!.GetValue<string>() == tid);
        Assert(reject["reason"] is not null, "denied sync offer rejected");
        Assert(approvals.FileOffersAsked > askedBefore,
            "sync offer asked approval instead of auto-accepting");
    }
    finally { approvals.OnFileOffer = _ => Task.FromResult(true); }
});

await Test("removed kinds/types from a fresh untrusted peer never dispatch", async () =>
{
    // Even before pairing, removed-feature messages must not reach
    // any handler or produce replies.
    var pairingGate2 = new TaskCompletionSource<bool>(
        TaskCreationOptions.RunContinuationsAsynchronously);
    approvals.OnPairing = _ => pairingGate2.Task;
    var stranger = new RawClient("Removed Types Stranger");
    await stranger.ConnectAsync(port);
    await Task.Delay(200);
    stranger.ClearMessages();
    await stranger.SendJsonAsync(new JsonObject { ["type"] = "tray", ["id"] = "x", ["kind"] = "text", ["body"] = "x", ["createdAt"] = 0 });
    await stranger.SendJsonAsync(new JsonObject { ["type"] = "dnd_state", ["enabled"] = true });
    await stranger.SendJsonAsync(new JsonObject { ["type"] = "call_state", ["state"] = "ringing", ["name"] = "x" });
    await stranger.SendJsonAsync(new JsonObject { ["type"] = "storage_download", ["path"] = "/x" });
    await stranger.SendJsonAsync(new JsonObject { ["type"] = "recent_photos", ["items"] = new JsonArray() });
    await stranger.SendJsonAsync(new JsonObject { ["type"] = "photo_request", ["id"] = "x" });
    string tid = Guid.NewGuid().ToString();
    await stranger.SendJsonAsync(new JsonObject
    {
        ["type"] = "file_offer", ["transferId"] = tid, ["name"] = "a.txt",
        ["size"] = 1, ["sha256"] = new string('d', 64), ["kind"] = "sensitive",
        ["expiresSeconds"] = 60,
    });
    var reject = await stranger.WaitForAsync("file_reject",
        m => m["transferId"]!.GetValue<string>() == tid);
    Assert(reject["reason"] is not null, "untrusted sensitive offer rejected");
    await Task.Delay(400);
    Assert(!stranger.HasMessage("tray") && !stranger.HasMessage("dnd_state") &&
           !stranger.HasMessage("call_state") && !stranger.HasMessage("file_offer"),
        "removed types produce no replies for untrusted peer");
    stranger.Disconnect();
    pairingGate2.TrySetResult(false);
    approvals.OnPairing = _ => Task.FromResult(true);
});

await Test("v0.3 panic unpairs all and drops sessions", async () =>
{
    Assert(trusted.Devices.Count >= 1, "phone trusted before panic");
    int unpaired = host.PanicDisconnectAll();
    Assert(unpaired >= 1, "panic reports unpaired count");
    Assert(trusted.Devices.Count == 0, "trust store empty after panic");
    await WaitUntil(() => host.Peers.Count == 0, "all sessions dropped");
});


await Test("v6 strictness: hello version must be strict int 6 after commit", async () =>
{
    host.Start();
    approvals.OnPairing = _ => Task.FromResult(true);
    // Version tampered after commitment, future version, and
    // type-confused versions are all refused: new pairing is v6-only.
    var probes = new[]
    {
        new RawClient("Future Phone") { HelloVersion = 99 },
        new RawClient("V5 After Commit")
        {
            HelloMutator = h => { h["version"] = 5; return h; },
        },
        new RawClient("String Version")
        {
            HelloMutator = h => { h["version"] = "6"; return h; },
        },
        new RawClient("Float Version")
        {
            HelloRawTransform = json =>
                json.Replace("\"version\":6", "\"version\":6.0"),
        },
        new RawClient("Direct V6 No Commit")
        {
            UseLegacyHello = true,
            HelloMutator = h => { h["version"] = 6; return h; },
        },
    };
    foreach (var probe in probes)
    {
        bool rejected = false;
        try { await probe.ConnectAsync(port); }
        catch { rejected = true; }
        await Task.Delay(250);
        Assert(rejected || host.Peers.All(p => p.DeviceId != probe.DeviceId),
            $"{probe.DeviceId} non-v6/commitless hello refused");
        Assert(!trusted.IsTrusted(probe.DeviceId, probe.PublicKey),
            "refused hello never becomes trusted");
        probe.Disconnect();
    }
});

await Test("v6 commitment mismatch + transcript tamper rejected", async () =>
{
    approvals.OnPairing = _ => Task.FromResult(true);
    var other = new RawClient("Other Keys");
    string otherId = Guid.NewGuid().ToString();
    var probes = new (string What, RawClient Client)[]
    {
        ("random commitment", new RawClient("Bad Commit")
            { CommitOverride = RandomNumberGenerator.GetBytes(32) }),
        ("name changed after commit", new RawClient("Tamper Name")
            { HelloMutator = h => { h["name"] = "Mallory"; return h; } }),
        ("deviceId changed after commit", new RawClient("Tamper Id")
            { HelloMutator = h => { h["deviceId"] = otherId; return h; } }),
        ("platform changed after commit", new RawClient("Tamper Platform")
            { HelloMutator = h => { h["platform"] = "windows"; return h; } }),
        ("identity key swapped after commit", new RawClient("Tamper Pub")
            { HelloMutator = h => { h["pubKey"] = Convert.ToBase64String(other.PublicKey); return h; } }),
        ("ephemeral swapped after commit (SAS grinding)", new RawClient("Tamper Eph")
            { HelloMutator = h => { h["eph"] = Convert.ToBase64String(other.PublicKey); return h; } }),
        ("nonce changed after commit", new RawClient("Tamper Nonce")
            { HelloMutator = h => { h["nonce"] = Convert.ToBase64String(RandomNumberGenerator.GetBytes(16)); return h; } }),
        ("guest flipped after commit", new RawClient("Tamper Guest")
            { HelloMutator = h => { h["guest"] = true; return h; } }),
    };
    foreach (var (what, probe) in probes)
    {
        bool rejected = false;
        try { await probe.ConnectAsync(port); }
        catch { rejected = true; }
        await Task.Delay(250);
        Assert(rejected || host.Peers.All(p => p.DeviceId != probe.DeviceId),
            $"{what}: session refused");
        Assert(!trusted.IsTrusted(probe.DeviceId, probe.PublicKey),
            $"{what}: never trusted");
        probe.Disconnect();
    }
});

await Test("v6 SAS grinding resistance properties (independent vectors)", async () =>
{
    byte[] idPub = new byte[65]; idPub[0] = 0x04;
    byte[] eph1 = new byte[65]; eph1[0] = 0x04; eph1[1] = 1;
    byte[] eph2 = new byte[65]; eph2[0] = 0x04; eph2[1] = 2;
    byte[] nonce = Enumerable.Range(0, 16).Select(i => (byte)i).ToArray();
    string deviceId = "11111111-2222-3333-4444-555555555555";
    byte[] commit1 = V6.Commitment(6, deviceId, "Redmi Test", "android",
        idPub, eph1, nonce);
    // Changing the ephemeral key after committing changes the
    // commitment: a MITM cannot grind ephemeral keys against a target
    // SAS after seeing the other leg, because it must commit first.
    byte[] commit2 = V6.Commitment(6, deviceId, "Redmi Test", "android",
        idPub, eph2, nonce);
    Assert(!commit1.SequenceEqual(commit2),
        "commitment binds the ephemeral key before reveal");
    // Every bound field matters, including version and guest byte.
    Assert(!commit1.SequenceEqual(V6.Commitment(5, deviceId, "Redmi Test",
        "android", idPub, eph1, nonce)), "commitment binds version");
    Assert(!commit1.SequenceEqual(V6.Commitment(6, deviceId, "Redmi Test",
        "android", idPub, eph1, nonce, guest: true)),
        "commitment binds guest flag");
    Assert(!commit1.SequenceEqual(V6.Commitment(6, deviceId, "Other",
        "android", idPub, eph1, nonce)), "commitment binds name");
    // Length prefixes: field boundaries cannot be shifted.
    Assert(!V6.Commitment(6, "ab", "c", "android", idPub, eph1, nonce)
        .SequenceEqual(V6.Commitment(6, "a", "bc", "android", idPub, eph1, nonce)),
        "length-prefixed fields cannot be boundary-shifted");
    // Transcript order and content bind the SAS and session secret.
    byte[] a = Enumerable.Range(0, 32).Select(i => (byte)i).ToArray();
    byte[] b = Enumerable.Range(32, 32).Select(i => (byte)i).ToArray();
    byte[] c = Enumerable.Range(64, 32).Select(i => (byte)i).ToArray();
    byte[] transcriptAb = V6.Transcript(a, b);
    Assert(V6.Sas(transcriptAb) == "718255", "v6 SAS vector (transcript a,b)");
    Assert(V6.Sas(V6.Transcript(a, c)) == "581233",
        "SAS differs when the transcript differs");
    Assert(V6.Sas(V6.Transcript(b, a)) == "212951",
        "transcript order (initiator/responder) binds the SAS");
    byte[] staticSecret = Enumerable.Range(0, 32).Select(i => (byte)(i + 7)).ToArray();
    byte[] ephemeralSecret = Enumerable.Range(0, 32).Select(i => (byte)(i + 99)).ToArray();
    byte[] secretAb = V6.SessionSecret(staticSecret, ephemeralSecret, transcriptAb);
    Assert(!secretAb.SequenceEqual(V6.SessionSecret(staticSecret,
        ephemeralSecret, V6.Transcript(a, c))),
        "session secret differs when the transcript differs");
    Assert(!V6.DirectionKey(secretAb, 0x01)
        .SequenceEqual(V6.DirectionKey(secretAb, 0x02)),
        "v6 direction keys differ");
    Assert(!V6.DirectionKey(secretAb, 0x01).SequenceEqual(
        SHA256.HashData(secretAb.Concat(new byte[] { 0x01 }).ToArray())),
        "v6 direction key is domain-separated from the legacy derivation");
    // Cross-check Core's public v6 methods against the independent
    // spec implementation above (exact names from the Core track).
    Assert(LinkCrypto.Commitment(6, deviceId, "Redmi Test", "android",
        idPub, eph1, nonce).SequenceEqual(commit1),
        "LinkCrypto.Commitment matches independent vector");
    Assert(LinkCrypto.Transcript(a, b).SequenceEqual(transcriptAb),
        "LinkCrypto.Transcript matches independent vector");
    Assert(LinkCrypto.SessionSecretV6(staticSecret, ephemeralSecret,
        transcriptAb).SequenceEqual(secretAb),
        "LinkCrypto.SessionSecretV6 matches independent vector");
    Assert(LinkCrypto.SasV6(transcriptAb) == V6.Sas(transcriptAb),
        "LinkCrypto.SasV6 matches independent vector");
    Assert(LinkCrypto.DirectionKeyV6(secretAb, 0x01)
        .SequenceEqual(V6.DirectionKey(secretAb, 0x01)) &&
        LinkCrypto.DirectionKeyV6(secretAb, 0x02)
        .SequenceEqual(V6.DirectionKey(secretAb, 0x02)),
        "LinkCrypto.DirectionKeyV6 matches independent vectors");
    await Task.CompletedTask;
});

await Test("activation checklist (removed features gone) + auto-connect backoff", async () =>
{
    var none = new ActivationSnapshot(false, false, false, false, false,
        false, false, false, false, false);
    var items = ActivationChecklist.Compute(none);
    Assert(items.Count == 10, "10 checklist rows");
    Assert(ActivationChecklist.Progress(items) == (0, 10), "0/10 when all off");
    Assert(!items.Any(i => i.Id is "guest" or "automation_starters" or
        "storage" or "tray" or "dnd" or "call"),
        "no checklist rows for removed features");
    var all = new ActivationSnapshot(true, true, true, true, true,
        true, true, true, true, true);
    Assert(ActivationChecklist.IsComplete(all), "complete when all on");
    Assert(ActivationChecklist.Progress(ActivationChecklist.Compute(all)) == (10, 10), "10/10");

    Assert(AutoConnectPolicy.DelayAfterFailure(1) == TimeSpan.FromSeconds(5), "backoff 5s");
    Assert(AutoConnectPolicy.DelayAfterFailure(2) == TimeSpan.FromSeconds(10), "backoff 10s");
    Assert(AutoConnectPolicy.DelayAfterFailure(99) == TimeSpan.FromSeconds(60), "backoff capped 60s");
    var now = DateTimeOffset.Now;
    Assert(AutoConnectPolicy.ShouldAttempt(true, false, false, false, now, now), "attempt trusted due");
    Assert(!AutoConnectPolicy.ShouldAttempt(true, true, false, false, now, now), "no attempt when connected");
    Assert(!AutoConnectPolicy.ShouldAttempt(true, false, false, true, now, now), "manual disconnect respected");
    Assert(!AutoConnectPolicy.ShouldAttempt(false, false, false, false, now, now), "untrusted never auto-connects");
    await Task.CompletedTask;
});

await Test("v0.4 touchpad flood + bad messages never disconnect the session", async () =>
{
    approvals.OnPairing = _ => Task.FromResult(true);
    var floodPhone = new RawClient("Flood Phone");
    await floodPhone.ConnectAsync(port);
    await floodPhone.SendJsonAsync(new JsonObject
        { ["type"] = "pair_confirm", ["sas"] = floodPhone.Sas });
    await floodPhone.WaitForAsync("pair_result");
    await WaitUntil(() => host.Peers.Any(p => p.DeviceId == floodPhone.DeviceId && p.IsTrusted),
        "flood phone trusted");

    int remoteBefore, textsBefore, clipsBefore;
    lock (remoteInputs) remoteBefore = remoteInputs.Count;
    lock (texts) textsBefore = texts.Count;
    lock (clipboards) clipsBefore = clipboards.Count;

    // 100 remote_input/s for 3 seconds, with concurrent text/clipboard,
    // unknown types, wrong-typed fields, invalid JSON and an unknown
    // frame kind mixed in. None of it may kill the session.
    var flood = Task.Run(async () =>
    {
        for (int i = 0; i < 300; i++)
        {
            await floodPhone.SendJsonAsync(new JsonObject
            {
                ["type"] = "remote_input", ["kind"] = "move",
                ["dx"] = 3, ["dy"] = -2, ["button"] = "", ["key"] = "", ["body"] = "",
            });
            if (i % 30 == 0)
            {
                await floodPhone.SendJsonAsync(new JsonObject
                    { ["type"] = "text", ["body"] = "flood-text-" + i });
                await floodPhone.SendJsonAsync(new JsonObject
                    { ["type"] = "clipboard", ["body"] = "flood-clip-" + i });
                await floodPhone.SendJsonAsync(new JsonObject
                    { ["type"] = "totally_unknown_v99", ["x"] = 1 });
                await floodPhone.SendJsonAsync(new JsonObject
                    { ["type"] = "status", ["battery"] = "not-a-number", ["charging"] = "yes" });
                await floodPhone.SendRawPlainAsync(
                    System.Text.Encoding.UTF8.GetBytes("J{not json"));
                await floodPhone.SendRawPlainAsync(new byte[] { (byte)'Z', 1, 2, 3 });
            }
            await Task.Delay(10);
        }
    });
    await flood;
    await Task.Delay(500);

    Assert(host.Peers.Any(p => p.DeviceId == floodPhone.DeviceId && p.IsConnected),
        "session still connected after flood");
    int remoteAfter, textsAfter, clipsAfter;
    lock (remoteInputs) remoteAfter = remoteInputs.Count;
    lock (texts) textsAfter = texts.Count;
    lock (clipboards) clipsAfter = clipboards.Count;
    Assert(remoteAfter - remoteBefore >= 200,
        $"most remote inputs delivered ({remoteAfter - remoteBefore}/300)");
    Assert(textsAfter - textsBefore >= 10, "concurrent texts delivered");
    Assert(clipsAfter - clipsBefore >= 10, "concurrent clipboards delivered");

    // Responsive afterwards in both directions.
    await floodPhone.SendJsonAsync(new JsonObject { ["type"] = "ping" });
    await floodPhone.WaitForAsync("pong");
    await host.SendTextAsync("after-flood", floodPhone.DeviceId);
    var echoed = await floodPhone.WaitForAsync("text",
        m => m["body"]?.GetValue<string>() == "after-flood");
    Assert(echoed is not null, "host can still send after flood");

    // A duplicate connection (new key, same deviceId) must not flap or
    // evict the live trusted session; it may only sit as an unpaired
    // pairing attempt, and rejection removes it.
    approvals.OnPairing = _ => Task.FromResult(false);
    var duplicate = new RawClient("Duplicate") { DeviceId = floodPhone.DeviceId };
    try { await duplicate.ConnectAsync(port); } catch { /* rejected duplicate is fine */ }
    await Task.Delay(800);
    Assert(host.Peers.Count(p => p.DeviceId == floodPhone.DeviceId &&
                                 p.IsTrusted) == 1,
        "exactly one trusted session for the device");
    Assert(host.Peers.Any(p => p.DeviceId == floodPhone.DeviceId &&
                               p.IsTrusted && p.IsConnected),
        "live trusted session untouched by duplicate");
    approvals.OnPairing = _ => Task.FromResult(true);
    Assert(host.Peers.Any(p => p.DeviceId == floodPhone.DeviceId && p.IsConnected),
        "live session survived duplicate attempt");
    await floodPhone.SendJsonAsync(new JsonObject { ["type"] = "ping" });
    await floodPhone.WaitForAsync("pong");
    duplicate.Disconnect();
    floodPhone.Disconnect();
});

await Test("pc webcam gate: dedupe, counters, stop/disconnect reset", async () =>
{
    var gate = new WebcamSessionGate();
    var t0 = DateTimeOffset.Now;
    Assert(gate.TryBeginStart("phone", t0, direction: WebcamDirection.Pc),
        "pc start begins");
    Assert(!gate.TryBeginStart("phone", t0, direction: WebcamDirection.Pc),
        "duplicate pc start deduped");
    gate.MarkFrameSent(t0.AddMilliseconds(100), 5000, 1280, 720);
    gate.MarkFrameSent(t0.AddMilliseconds(200), 6000, 1280, 720);
    gate.MarkDropped(WebcamDirection.Pc);
    var pc = gate.Snapshot(t0.AddMilliseconds(200), WebcamDirection.Pc);
    Assert(pc.FramesSent == 2 && pc.BytesSent == 11000 &&
           pc.FramesDropped == 1 && pc.Verified &&
           pc.State == WebcamStreamState.Streaming &&
           pc.Width == 1280 && pc.Height == 720,
        "pc sent counters + verified on first sent frame");
    Assert(gate.TryBeginStop("phone", WebcamDirection.Pc), "pc stop");
    gate.MarkStopped("phone", WebcamDirection.Pc);
    Assert(gate.TryBeginStart("phone", t0, direction: WebcamDirection.Pc),
        "pc restart after stop");
    gate.MarkDisconnected("phone");
    Assert(gate.Snapshot(t0, WebcamDirection.Pc).State ==
           WebcamStreamState.Idle, "disconnect resets pc channel");
    Assert(WebcamDirectionWire.Parse("pc") == WebcamDirection.Pc,
        "pc direction wire parsing");
    await Task.CompletedTask;
});

// The panic test unpaired/disconnected the main phone; re-pair it for
// the v0.5 wire tests.
approvals.OnPairing = _ => Task.FromResult(true);
await phone.ConnectAsync(port);
await phone.SendJsonAsync(new JsonObject
    { ["type"] = "pair_confirm", ["sas"] = phone.Sas });
await WaitUntil(() => host.Peers.Any(p => p.DeviceId == phone.DeviceId &&
    p.IsTrusted && p.IsConnected), "phone re-paired for v0.5 tests");

await Test("v0.5 pc webcam ack flow: phone requests, frames flow, stop", async () =>
{
    var startRequests = new List<(int W, int H, int Fps)>();
    var stopRequests = 0;
    void OnStart(PeerInfo peer, int w, int h, int fps)
    {
        lock (startRequests) startRequests.Add((w, h, fps));
        // Simulate the app: gate + started ack + frames.
        _ = Task.Run(async () =>
        {
            if (!host.TryBeginPcWebcam(peer.DeviceId)) return;
            await host.SendWebcamStartedAsync(peer.DeviceId,
                WebcamDirection.Pc, 1280, 720, 15);
            byte[] jpeg = Jpeg(1280, 720);
            for (int i = 0; i < 5; i++)
                await host.SendWebcamFrameAsync(peer.DeviceId, jpeg, 1280, 720);
        });
    }
    void OnStop(PeerInfo peer)
    {
        Interlocked.Increment(ref stopRequests);
        _ = host.SendWebcamStoppedAsync(peer.DeviceId, WebcamDirection.Pc);
    }
    host.PcWebcamStartRequested += OnStart;
    host.PcWebcamStopRequested += OnStop;
    try
    {
        int framesBefore;
        lock (phone.VideoFrames) framesBefore = phone.VideoFrames.Count;
        var before = host.WebcamGate.Snapshot(DateTimeOffset.Now,
            WebcamDirection.Pc);
        await phone.SendJsonAsync(new JsonObject
        {
            ["type"] = "webcam_start", ["direction"] = "pc",
            ["width"] = 1280, ["height"] = 720, ["fps"] = 15,
        });
        var started = await phone.WaitForAsync("webcam_started",
            m => m["direction"]?.GetValue<string>() == "pc");
        Assert(started["width"]!.GetValue<int>() == 1280, "started ack width");
        await WaitUntil(() =>
        {
            lock (phone.VideoFrames)
                return phone.VideoFrames.Count >= framesBefore + 5;
        }, "5 pc-camera V frames reach phone");
        var after = host.WebcamGate.Snapshot(DateTimeOffset.Now,
            WebcamDirection.Pc);
        Assert(after.FramesSent >= before.FramesSent + 5 && after.Verified,
            "sent counter + verified");
        // Duplicate request while streaming: gate dedupes capture restart.
        await phone.SendJsonAsync(new JsonObject
        {
            ["type"] = "webcam_start", ["direction"] = "pc",
            ["width"] = 1280, ["height"] = 720, ["fps"] = 15,
        });
        await Task.Delay(400);
        var dup = host.WebcamGate.Snapshot(DateTimeOffset.Now,
            WebcamDirection.Pc);
        Assert(dup.FramesSent == after.FramesSent,
            "duplicate pc start did not restart stream");
        await phone.SendJsonAsync(new JsonObject
        {
            ["type"] = "webcam_stop", ["direction"] = "pc",
        });
        await phone.WaitForAsync("webcam_stopped",
            m => m["direction"]?.GetValue<string>() == "pc");
        Assert(stopRequests >= 1, "stop request reached app handler");
        Assert(host.WebcamGate.Snapshot(DateTimeOffset.Now,
            WebcamDirection.Pc).State == WebcamStreamState.Idle,
            "pc gate idle after stop ack");
        // Invalid frame shed + counted, never sent.
        long droppedBefore = host.WebcamGate.Snapshot(DateTimeOffset.Now,
            WebcamDirection.Pc).FramesDropped;
        Assert(!await host.SendWebcamFrameAsync(phone.DeviceId,
            new byte[] { 1, 2, 3 }), "invalid jpeg not sent");
        Assert(host.WebcamGate.Snapshot(DateTimeOffset.Now,
            WebcamDirection.Pc).FramesDropped == droppedBefore + 1,
            "shed frame counted");
    }
    finally
    {
        host.PcWebcamStartRequested -= OnStart;
        host.PcWebcamStopRequested -= OnStop;
    }
});

await Test("v0.5 desktop receive folder defaults + migration", async () =>
{
    string desktopDefault = StoragePaths.DefaultReceiveFolder();
    Assert(desktopDefault.EndsWith(Path.Combine("Desktop", "Djn Link")) ||
           desktopDefault.Contains("Djn Link"),
        "default receive folder is Desktop/Djn Link: " + desktopDefault);
    string legacy = StoragePaths.LegacyDefaultReceiveFolders()[0];
    Assert(StoragePaths.MigrateReceiveFolder(legacy, false, desktopDefault)
           == desktopDefault, "old Downloads default migrates to Desktop");
    Assert(StoragePaths.MigrateReceiveFolder(legacy, true, desktopDefault)
           == legacy, "explicitly customized folder respected");
    string custom = Path.Combine(root, "my-folder");
    Assert(StoragePaths.MigrateReceiveFolder(custom, false, desktopDefault)
           == custom, "non-default stored folder respected");
    Assert(StoragePaths.MigrateSyncFolder(legacy, false, desktopDefault)
           == StoragePaths.DefaultSyncFolder(desktopDefault),
        "sync follows Desktop default");
    Assert(StoragePaths.MigrateSyncFolder(custom, true, desktopDefault)
           == custom, "chosen sync folder respected");
    // Photo/scan subfolder landing is covered by offer flow below.
    await Task.CompletedTask;
});

await Test("v0.5 photo/scan offers land in Photos/Scans subfolders", async () =>
{
    foreach (var (kind, sub) in new[] { ("photo", "Photos"), ("scan", "Scans") })
    {
        byte[] data = RandomNumberGenerator.GetBytes(50_000);
        string sha = Convert.ToHexString(SHA256.HashData(data)).ToLowerInvariant();
        string tid = Guid.NewGuid().ToString();
        string name = $"v05-{kind}.jpg";
        await phone.SendJsonAsync(new JsonObject
        {
            ["type"] = "file_offer", ["transferId"] = tid, ["name"] = name,
            ["size"] = data.Length, ["sha256"] = sha, ["kind"] = kind,
        });
        await phone.WaitForAsync("file_accept",
            m => m["transferId"]!.GetValue<string>() == tid);
        await phone.SendChunksAsync(tid, data, 0);
        await phone.SendJsonAsync(new JsonObject
            { ["type"] = "file_done", ["transferId"] = tid });
        var ack = await phone.WaitForAsync("file_ack",
            m => m["transferId"]!.GetValue<string>() == tid);
        Assert(ack["ok"]!.GetValue<bool>(), kind + " ack ok");
        Assert(File.Exists(Path.Combine(receiveDir, sub, name)),
            kind + " landed in " + sub);
    }
});

await Test("v0.5 cancel receive discards partial + tells phone", async () =>
{
    byte[] data = RandomNumberGenerator.GetBytes(400_000);
    string sha = Convert.ToHexString(SHA256.HashData(data)).ToLowerInvariant();
    string tid = Guid.NewGuid().ToString();
    await phone.SendJsonAsync(new JsonObject
    {
        ["type"] = "file_offer", ["transferId"] = tid, ["name"] = "cancel-me.bin",
        ["size"] = data.Length, ["sha256"] = sha, ["kind"] = "file",
    });
    await phone.WaitForAsync("file_accept",
        m => m["transferId"]!.GetValue<string>() == tid);
    await phone.SendChunksAsync(tid, data[..100_000], 0);
    await Task.Delay(300);
    Assert(Directory.GetFiles(receiveDir, "cancel-me.bin.*.part").Length == 1,
        "partial exists before cancel");
    Assert(await host.CancelTransferAsync(tid), "cancel returns true");
    await phone.WaitForAsync("transfer_cancel",
        m => m["transferId"]!.GetValue<string>() == tid);
    Assert(Directory.GetFiles(receiveDir, "cancel-me.bin.*.part").Length == 0,
        "partial discarded");
    Assert(!File.Exists(Path.Combine(receiveDir, "cancel-me.bin")),
        "no final file");
    // Late chunks/done are dropped cleanly, session stays alive.
    await phone.SendChunksAsync(tid, data[100_000..], 100_000);
    await phone.SendJsonAsync(new JsonObject
        { ["type"] = "file_done", ["transferId"] = tid });
    await phone.SendJsonAsync(new JsonObject { ["type"] = "ping" });
    await phone.WaitForAsync("pong");
    Assert(!File.Exists(Path.Combine(receiveDir, "cancel-me.bin")),
        "late chunks did not resurrect file");
});

await Test("v0.5 incoming transfer_cancel deletes partial quietly", async () =>
{
    byte[] data = RandomNumberGenerator.GetBytes(300_000);
    string sha = Convert.ToHexString(SHA256.HashData(data)).ToLowerInvariant();
    string tid = Guid.NewGuid().ToString();
    var cancelled = new List<TransferCancelledInfo>();
    void OnCancelled(TransferCancelledInfo info)
    {
        lock (cancelled) cancelled.Add(info);
    }
    host.TransferCancelled += OnCancelled;
    try
    {
        await phone.SendJsonAsync(new JsonObject
        {
            ["type"] = "file_offer", ["transferId"] = tid,
            ["name"] = "phone-cancel.bin", ["size"] = data.Length,
            ["sha256"] = sha, ["kind"] = "file",
        });
        await phone.WaitForAsync("file_accept",
            m => m["transferId"]!.GetValue<string>() == tid);
        await phone.SendChunksAsync(tid, data[..80_000], 0);
        await Task.Delay(300);
        await phone.SendJsonAsync(new JsonObject
            { ["type"] = "transfer_cancel", ["transferId"] = tid });
        await WaitUntil(() =>
        {
            lock (cancelled)
                return cancelled.Any(c => c.TransferId == tid && c.ByPeer);
        }, "cancelled event by peer");
        Assert(Directory.GetFiles(receiveDir, "phone-cancel.bin.*.part").Length == 0,
            "partial deleted on peer cancel");
        await phone.SendJsonAsync(new JsonObject { ["type"] = "ping" });
        await phone.WaitForAsync("pong");
    }
    finally { host.TransferCancelled -= OnCancelled; }
});

await Test("v0.5 cancel send stops + sync batch suppression", async () =>
{
    // Outgoing cancel: phone auto-accepts, host cancels mid-send.
    string bigPath = Path.Combine(root, "send-cancel.bin");
    await File.WriteAllBytesAsync(bigPath,
        RandomNumberGenerator.GetBytes(8 * 1024 * 1024));
    phone.AutoAcceptOffset = 0;
    string sendTid = Guid.NewGuid().ToString();
    var sendTask = host.SendFileAsync(phone.DeviceId, bigPath,
        transferId: sendTid);
    await phone.WaitForAsync("file_offer",
        m => m["transferId"]!.GetValue<string>() == sendTid);
    Assert(await host.CancelTransferAsync(sendTid), "send cancel true");
    await phone.WaitForAsync("transfer_cancel",
        m => m["transferId"]!.GetValue<string>() == sendTid);
    bool threwCancel = false;
    try { await sendTask; }
    catch (OperationCanceledException) { threwCancel = true; }
    Assert(threwCancel, "send task cancelled");
    phone.AutoAcceptOffset = null;

    // Sync batch: cancel suppresses further sync offers until resume.
    await host.CancelSyncBatchAsync(phone.DeviceId);
    Assert(host.IsSyncSuppressed(phone.DeviceId), "sync suppressed");
    byte[] data = RandomNumberGenerator.GetBytes(10_000);
    string sha = Convert.ToHexString(SHA256.HashData(data)).ToLowerInvariant();
    string tid = Guid.NewGuid().ToString();
    await phone.SendJsonAsync(new JsonObject
    {
        ["type"] = "file_offer", ["transferId"] = tid,
        ["name"] = "DCIM/surprise.jpg", ["size"] = data.Length,
        ["sha256"] = sha, ["kind"] = "sync",
    });
    var reject = await phone.WaitForAsync("file_reject",
        m => m["transferId"]!.GetValue<string>() == tid);
    Assert(reject["reason"]!.GetValue<string>() == "cancelled",
        "sync offer refused while batch cancelled");
    host.ResumeSync(phone.DeviceId);
    Assert(!host.IsSyncSuppressed(phone.DeviceId), "sync resumed");
});

await Test("v0.5 update semver + release parsing (v1.0.0 > 0.5.0)", async () =>
{
    Assert(UpdateLogic.IsNewer("1.0.0", "0.5.0"), "1.0.0 newer than 0.5.0");
    Assert(UpdateLogic.IsNewer("v1.0.0", "0.5.0"), "v-prefix handled");
    Assert(!UpdateLogic.IsNewer("0.5.0", "0.5.0"), "equal not newer");
    Assert(!UpdateLogic.IsNewer("0.4.1", "0.5.0"), "older not newer");
    Assert(UpdateLogic.IsNewer("0.5.1", "0.5.0"), "patch newer");
    Assert(!UpdateLogic.IsNewer("junk", "0.5.0"), "junk never newer");
    string digest = "sha256:" + new string('a', 64);
    var release = UpdateLogic.ParseRelease($$"""
        {"tag_name":"v1.0.0","assets":[
          {"name":"app-release.apk","size":100,"browser_download_url":"https://example.invalid/a.apk"},
          {"name":"DjnLink.exe","size":123456,"digest":"{{digest}}","browser_download_url":"https://github.com/Ziad-Dev187/djn-link/releases/download/v1.0.0/DjnLink.exe"}]}
        """);
    Assert(release is not null && release.Version == "1.0.0" &&
           release.Size == 123456 && release.Sha256 == new string('a', 64) &&
           release.DownloadUrl.EndsWith("DjnLink.exe"),
        "official exe asset parsed with size + digest");
    Assert(UpdateLogic.ParseRelease("""
        {"tag_name":"v1.0.0","assets":[
          {"name":"DjnLink.exe","size":123456,"browser_download_url":"https://example.invalid/DjnLink.exe"}]}
        """) is null, "unofficial update host rejected");
    Assert(UpdateLogic.ParseRelease("""
        {"tag_name":"v1.0.0","assets":[
          {"name":"DjnLink.exe","size":123456,"browser_download_url":"http://github.com/Ziad-Dev187/djn-link/releases/download/v1.0.0/DjnLink.exe"}]}
        """) is null, "plain-http update rejected");
    Assert(UpdateLogic.ParseRelease("""
        {"tag_name":"v1.0.0","assets":[
          {"name":"DjnLink.exe","size":123456,"browser_download_url":"https://github.com/Ziad-Dev187/djn-link/releases/download/v9.9.9/DjnLink.exe"}]}
        """) is null, "tag/url mismatch rejected");
    Assert(UpdateLogic.ParseRelease($$"""
        {"tag_name":"v1.0.0","assets":[
          {"name":"DjnLink.exe","size":{{UpdateLogic.MaxUpdateBytes + 1}},"browser_download_url":"https://github.com/Ziad-Dev187/djn-link/releases/download/v1.0.0/DjnLink.exe"}]}
        """) is null, "oversized update rejected");
    Assert(UpdateLogic.ParseRelease("""
        {"tag_name":"v1.0.0","assets":[
          {"name":"DjnLink.exe","size":123456,"digest":"sha256:not-hex","browser_download_url":"https://github.com/Ziad-Dev187/djn-link/releases/download/v1.0.0/DjnLink.exe"}]}
        """) is null, "bad update digest rejected");
    Assert(UpdateLogic.ParseRelease("""{"tag_name":"v1.0.0","assets":[]}""")
           is null, "no exe asset -> null, never guessed");
    await Task.CompletedTask;
});



await Test("pairing lifecycle: unpair/re-pair cycles + confirm orders", async () =>
{
    int approvalsSeen = 0;
    string? lastSas = null;
    approvals.OnPairing = req =>
    {
        Interlocked.Increment(ref approvalsSeen);
        lastSas = req.Sas;
        return Task.FromResult(true);
    };

    phone.ClearMessages();
    // Cycle 1: PC-side unpair, then fresh pairing with SAS again.
    host.Unpair(phone.DeviceId);
    await WaitUntil(() => host.Peers.All(p => p.DeviceId != phone.DeviceId),
        "session dropped on unpair");
    Assert(!trusted.IsTrusted(phone.DeviceId, phone.PublicKey),
        "trust cleared on unpair");
    await phone.ConnectAsync(port);
    await WaitUntil(() => lastSas == phone.Sas, "SAS shown again after unpair");
    await phone.SendJsonAsync(new JsonObject
        { ["type"] = "pair_confirm", ["sas"] = phone.Sas });
    var result = await phone.WaitForAsync("pair_result");
    Assert(result["accepted"]!.GetValue<bool>(), "re-pair accepted");
    await WaitUntil(() => trusted.IsTrusted(phone.DeviceId, phone.PublicKey),
        "trust restored after re-pair");

    // Cycle 2: phone-side unpair (PC still trusts): pair_confirm from a
    // trusted peer must prompt SAS approval and ack, not hang.
    int beforeApprovals = approvalsSeen;
    await phone.SendJsonAsync(new JsonObject
        { ["type"] = "pair_confirm", ["sas"] = phone.Sas });
    result = await phone.WaitForAsync("pair_result");
    Assert(result["accepted"]!.GetValue<bool>(),
        "phone-side re-pair acked");
    Assert(approvalsSeen > beforeApprovals,
        "SAS approval shown again for phone-side re-pair");

    // Cycle 3: numeric SAS (no leading-zero string) still matches.
    await phone.SendJsonAsync(new JsonObject
    {
        ["type"] = "pair_confirm",
        ["sas"] = int.Parse(phone.Sas),
    });
    result = await phone.WaitForAsync("pair_result");
    Assert(result["accepted"]!.GetValue<bool>(), "numeric SAS accepted");

    // Cycle 4: new key, same deviceId, old session a zombie (silent
    // >10s after phone-side unpair): fresh pairing replaces it instead
    // of duplicate-drop.
    var zombie = host.Peers.First(p => p.DeviceId == phone.DeviceId);
    typeof(PeerInfo).GetProperty(nameof(PeerInfo.LastSeenAt))!
        .SetValue(zombie, DateTimeOffset.Now.AddSeconds(-30));
    var replacement = new RawClient("Repaired Phone")
        { DeviceId = phone.DeviceId };
    await replacement.ConnectAsync(port);
    await WaitUntil(() => lastSas == replacement.Sas,
        "SAS for new-key pairing");
    await replacement.SendJsonAsync(new JsonObject
        { ["type"] = "pair_confirm", ["sas"] = replacement.Sas });
    result = await replacement.WaitForAsync("pair_result");
    Assert(result["accepted"]!.GetValue<bool>(), "new-key pair accepted");
    Assert(trusted.IsTrusted(phone.DeviceId, replacement.PublicKey),
        "trust updated to new key");
    replacement.Disconnect();
    await WaitUntil(() => host.Peers.All(p => p.DeviceId != phone.DeviceId),
        "replacement session gone");

    // Cycle 5: original phone pairs again (key mismatch vs stored):
    // confirm arrives BEFORE local approval completes is covered by the
    // approval callback being immediate here; order-independence of
    // pair_result-first is asserted via result ack below.
    await phone.ConnectAsync(port);
    await WaitUntil(() => lastSas == phone.Sas, "SAS for cycle 5");
    await phone.SendJsonAsync(new JsonObject
        { ["type"] = "pair_result", ["accepted"] = true });
    result = await phone.WaitForAsync("pair_result");
    Assert(result["accepted"]!.GetValue<bool>(),
        "pair_result-first order acked");
    await WaitUntil(() => trusted.IsTrusted(phone.DeviceId, phone.PublicKey),
        "trust restored cycle 5");
    await WaitUntil(() => host.Peers.Any(p => p.DeviceId == phone.DeviceId &&
        p.IsTrusted && p.IsConnected), "phone trusted+connected at end");
});

await Test("connect never locks: win+l rejected, stale-session replace", async () =>
{
    var t0 = DateTimeOffset.Now;
    // Automation was removed entirely: no rule can lock the PC on
    // connect or disconnect. Remote input cannot inject Win+L.
    var gate = new RemoteInputGate();
    Assert(gate.TryAccept("key", 0, 0, "", "win+l", "", t0) is null,
        "win+l rejected");
    Assert(gate.TryAccept("key", 0, 0, "", "meta+l", "", t0) is null,
        "meta+l rejected");
    Assert(gate.TryAccept("key", 0, 0, "", "ctrl+c", "", t0) is not null,
        "ordinary combo still works");

    // Stale-session replacement (phone taps connect, old socket zombie):
    // must NOT fire PeerDisconnected, which ran lock-on-disconnect.
    var disconnects = new List<string>();
    void OnDisc(PeerInfo peer)
    {
        lock (disconnects) disconnects.Add(peer.DeviceId);
    }
    host.PeerDisconnected += OnDisc;
    try
    {
        var current = host.Peers.First(p => p.DeviceId == phone.DeviceId);
        typeof(PeerInfo).GetProperty(nameof(PeerInfo.LastSeenAt))!
            .SetValue(current, DateTimeOffset.Now.AddMinutes(-5));
        var replacement = new RawClient("Reconnect") { DeviceId = phone.DeviceId };
        await replacement.ConnectAsync(port);
        await Task.Delay(600);
        lock (disconnects)
            Assert(!disconnects.Contains(phone.DeviceId),
                "stale replace fired no disconnect (no lock on connect)");
        replacement.Disconnect();
    }
    finally { host.PeerDisconnected -= OnDisc; }
});


await Test("audit: hello abuse rejected (bad id/key, noisy name/platform)", async () =>
{
    approvals.OnPairing = _ => Task.FromResult(false);
    var badId = new RawClient("Bad Id") { DeviceId = "not-a-uuid" };
    bool rejected = false;
    try { await badId.ConnectAsync(port); }
    catch { rejected = true; }
    Assert(rejected, "non-UUID hello rejected");
    badId.Disconnect();

    var badKey = new RawClient("Bad Key")
        { HelloPubKeyOverride = Convert.ToBase64String(new byte[65]) };
    rejected = false;
    try { await badKey.ConnectAsync(port); }
    catch { rejected = true; }
    Assert(rejected, "invalid public key hello rejected");
    badKey.Disconnect();

    // Commitment binds the RAW name/platform; display values are
    // still sanitized and the platform normalized.
    var noisyGate = new TaskCompletionSource<bool>(
        TaskCreationOptions.RunContinuationsAsynchronously);
    approvals.OnPairing = _ => noisyGate.Task;
    var noisy = new RawClient("Noisy")
    {
        HelloNameOverride = new string('A', 100) + "\u0001\u202Eevil",
        HelloPlatform = "evilplatform",
    };
    await noisy.ConnectAsync(port);
    await WaitUntil(() => host.Peers.Any(p => p.DeviceId == noisy.DeviceId),
        "noisy peer registered safely");
    var peer = host.Peers.First(p => p.DeviceId == noisy.DeviceId);
    Assert(peer.Name.Length <= 80 && !peer.Name.Any(char.IsControl) &&
           !peer.Name.Contains('\u202E') && peer.Platform == "unknown",
        "hello name/platform sanitized");
    noisyGate.TrySetResult(false);
    noisy.Disconnect();
    approvals.OnPairing = _ => Task.FromResult(true);
});

await Test("audit: re-pair phone, replay dropped, fresh frame accepted", async () =>
{
    approvals.OnPairing = _ => Task.FromResult(true);
    phone.Disconnect();
    await WaitUntil(() => host.Peers.All(p => p.DeviceId != phone.DeviceId),
        "old phone session gone", 10000);
    await phone.ConnectAsync(port);
    await phone.SendJsonAsync(new JsonObject
        { ["type"] = "pair_confirm", ["sas"] = phone.Sas });
    var result = await phone.WaitForAsync("pair_result");
    Assert(result["accepted"]!.GetValue<bool>(), "phone re-paired for audit tests");
    await WaitUntil(() => host.Peers.Any(p => p.DeviceId == phone.DeviceId &&
        p.IsTrusted && p.IsConnected), "phone trusted for audit tests");

    string marker = "replay-marker-" + Guid.NewGuid().ToString("N");
    await phone.SendJsonAsync(new JsonObject { ["type"] = "text", ["body"] = marker });
    await WaitUntil(() => { lock (texts) return texts.Count(t => t == marker) == 1; },
        "original text received");
    await phone.ReplayLastFrameAsync();
    await Task.Delay(500);
    lock (texts) Assert(texts.Count(t => t == marker) == 1,
        "exact encrypted replay dropped");
    await phone.SendJsonAsync(new JsonObject { ["type"] = "text", ["body"] = marker });
    await WaitUntil(() => { lock (texts) return texts.Count(t => t == marker) == 2; },
        "same plaintext with fresh nonce accepted");
});

await Test("audit: invalid eph/nonce in v6 hello rejected", async () =>
{
    Assert(phone.ServerSentEph, "host hello carries eph + nonce");
    Assert(phone.ServerHelloVersion == 6 && phone.ServerCommitVerified,
        "host hello v6 matches its commitment");
    var ephIsIdentity = new RawClient("Eph Is Identity");
    ephIsIdentity.HelloEphOverride =
        Convert.ToBase64String(ephIsIdentity.PublicKey);
    foreach (var bad in new[]
    {
        ephIsIdentity,
        new RawClient("Bad Eph") { HelloEphOverride = Convert.ToBase64String(new byte[65]) },
        new RawClient("Bad Eph B64") { HelloEphOverride = "!!!" },
        new RawClient("Bad Nonce") { HelloNonceOverride = Convert.ToBase64String(new byte[15]) },
        new RawClient("Bad Nonce B64") { HelloNonceOverride = "!!!" },

    })
    {
        bool rejected = false;
        try { await bad.ConnectAsync(port); }
        catch { rejected = true; }
        await Task.Delay(200);
        Assert(rejected || host.Peers.All(p => p.DeviceId != bad.DeviceId),
            "invalid eph/nonce hello rejected");
        bad.Disconnect();
    }
});

await Test("legacy direct hello: exact trusted accepted (hello v5), others refused", async () =>
{
    approvals.OnPairing = _ => Task.FromResult(true);

    // Untrusted direct hello (with eph, and no-eph): new pairing
    // requires the v6 commitment handshake.
    foreach (var stranger in new[]
    {
        new RawClient("Legacy Stranger") { UseLegacyHello = true },
        new RawClient("Legacy NoEph Stranger")
            { UseLegacyHello = true, OmitEph = true },
    })
    {
        bool rejected = false;
        try { await stranger.ConnectAsync(port); }
        catch { rejected = true; }
        await Task.Delay(250);
        Assert(rejected || host.Peers.All(p => p.DeviceId != stranger.DeviceId),
            "legacy untrusted peer refused");
        Assert(!trusted.IsTrusted(stranger.DeviceId, stranger.PublicKey),
            "legacy stranger never trusted");
        stranger.Disconnect();
    }

    // Exact trusted deviceId+fingerprint, direct eph hello: accepted
    // with the old derivation and a hello v5 reply.
    var legacyPhone = new RawClient("Legacy Phone") { UseLegacyHello = true };
    trusted.Trust(legacyPhone.DeviceId, "Legacy Phone", "android",
        legacyPhone.PublicKey);
    try
    {
        await legacyPhone.ConnectAsync(port);
        Assert(legacyPhone.ServerHelloVersion == 5,
            "legacy direct hello answered with hello v5");
        await WaitUntil(() => host.Peers.Any(p =>
            p.DeviceId == legacyPhone.DeviceId && p.IsTrusted &&
            !p.IsLegacySession), "legacy eph session trusted");
        await legacyPhone.SendJsonAsync(new JsonObject { ["type"] = "ping" });
        await legacyPhone.WaitForAsync("pong");
        string marker = "legacy-text-" + Guid.NewGuid().ToString("N");
        await legacyPhone.SendJsonAsync(new JsonObject
            { ["type"] = "text", ["body"] = marker });
        await WaitUntil(() => { lock (texts) return texts.Contains(marker); },
            "legacy session text delivered");
        legacyPhone.Disconnect();
        await WaitUntil(() => host.Peers.All(p =>
            p.DeviceId != legacyPhone.DeviceId), "legacy session gone", 10000);

        // Same deviceId, different key (fingerprint mismatch): refused,
        // trust is exact deviceId+fingerprint only.
        var impostor = new RawClient("Legacy Impostor")
        {
            UseLegacyHello = true,
            DeviceId = legacyPhone.DeviceId,
        };
        bool rejected = false;
        try { await impostor.ConnectAsync(port); }
        catch { rejected = true; }
        await Task.Delay(300);
        Assert(rejected || host.Peers.All(p =>
            p.DeviceId != legacyPhone.DeviceId),
            "legacy hello with changed key refused");
        impostor.Disconnect();
    }
    finally
    {
        legacyPhone.Disconnect();
        host.Unpair(legacyPhone.DeviceId);
    }

    // Exact trusted no-eph legacy (never proved forward secrecy):
    // accepted on the old static derivation, hello v5 reply.
    var ancient = new RawClient("Ancient Phone")
        { UseLegacyHello = true, OmitEph = true };
    trusted.Trust(ancient.DeviceId, "Ancient Phone", "android",
        ancient.PublicKey);
    try
    {
        await ancient.ConnectAsync(port);
        Assert(ancient.ServerHelloVersion == 5,
            "no-eph legacy answered with hello v5");
        await WaitUntil(() => host.Peers.Any(p =>
            p.DeviceId == ancient.DeviceId && p.IsTrusted &&
            p.IsLegacySession), "no-eph legacy session trusted");
        await ancient.SendJsonAsync(new JsonObject { ["type"] = "ping" });
        await ancient.WaitForAsync("pong");
    }
    finally
    {
        ancient.Disconnect();
        await WaitUntil(() => host.Peers.All(p =>
            p.DeviceId != ancient.DeviceId), "ancient session gone", 10000);
        host.Unpair(ancient.DeviceId);
    }
});

await Test("audit: v6 reconnect key freshness + cross-session replay + downgrade rules", async () =>
{
    approvals.OnPairing = _ => Task.FromResult(true);
    string marker = "cross-session-replay-" + Guid.NewGuid().ToString("N");
    await phone.SendJsonAsync(new JsonObject { ["type"] = "text", ["body"] = marker });
    await WaitUntil(() => { lock (texts) return texts.Count(t => t == marker) == 1; },
        "marker received before reconnect");
    byte[] captured = phone.LastEncryptedFrame!.ToArray();
    string keyBefore = phone.SessionKeyHex;
    byte[] commitBefore = phone.MyCommit.ToArray();
    phone.Disconnect();
    await WaitUntil(() => host.Peers.All(p => p.DeviceId != phone.DeviceId),
        "phone disconnected for reconnect", 10000);
    await phone.ConnectAsync(port);
    await WaitUntil(() => host.Peers.Any(p => p.DeviceId == phone.DeviceId &&
        p.IsTrusted && !p.IsLegacySession), "v6 reconnect trusted");
    Assert(phone.SessionKeyHex != keyBefore,
        "same identity keys derive a fresh session key on reconnect");
    Assert(!phone.MyCommit.SequenceEqual(commitBefore),
        "fresh commitment (fresh ephemeral) on reconnect");
    await phone.ReplayFrameAsync(captured);
    await Task.Delay(600);
    lock (texts) Assert(texts.Count(t => t == marker) == 1,
        "captured frame cannot replay across sessions");

    // Eph-pinning: this device already proved forward secrecy, so the
    // no-eph legacy form is refused even though it is exact-trusted.
    phone.Disconnect();
    await WaitUntil(() => host.Peers.All(p => p.DeviceId != phone.DeviceId),
        "phone disconnected for legacy downgrade attempt", 10000);
    phone.UseLegacyHello = true;
    phone.OmitEph = true;
    bool downgradeRejected = false;
    try { await phone.ConnectAsync(port); }
    catch { downgradeRejected = true; }
    await Task.Delay(500);
    Assert(downgradeRejected ||
           host.Peers.All(p => p.DeviceId != phone.DeviceId || !p.IsLegacySession),
        "no-eph downgrade after forward-secret proof refused (eph-pinning)");
    phone.Disconnect();
    await WaitUntil(() => host.Peers.All(p => p.DeviceId != phone.DeviceId),
        "legacy attempt gone", 10000);
    phone.UseLegacyHello = false;
    phone.OmitEph = false;
    await phone.ConnectAsync(port);
    await WaitUntil(() => host.Peers.Any(p => p.DeviceId == phone.DeviceId &&
        p.IsTrusted && !p.IsLegacySession), "phone back on v6 session");
});

await Test("audit: dangerous auto kinds, bad offers, duplicate transfer rejected", async () =>
{
    async Task<string> Offer(string name, string kind, long size = 4,
        string? sha = null, string? tid = null)
    {
        tid ??= Guid.NewGuid().ToString();
        await phone.SendJsonAsync(new JsonObject
        {
            ["type"] = "file_offer", ["transferId"] = tid, ["name"] = name,
            ["size"] = size, ["sha256"] = sha ?? new string('a', 64),
            ["kind"] = kind,
        });
        return tid;
    }
    foreach (var (name, kind) in new[]
    {
        ("holiday.jpg.exe", "photo"), ("scan.ps1", "scan"),
        ("DCIM/evil.lnk", "sync"), ("clip.scr", "clipboard_image"),
    })
    {
        string tid = await Offer(name, kind);
        var reject = await phone.WaitForAsync("file_reject",
            m => m["transferId"]!.GetValue<string>() == tid);
        Assert(reject["reason"]!.GetValue<string>() == "dangerous_type",
            $"{kind} dangerous extension rejected");
    }
    string badShaTid = await Offer("ok.txt", "file", sha: "not-hex");
    var badSha = await phone.WaitForAsync("file_reject",
        m => m["transferId"]!.GetValue<string>() == badShaTid);
    Assert(badSha["reason"]!.GetValue<string>() == "bad_offer", "bad sha rejected");
    string hugeTid = await Offer("huge.jpg", "photo", size: 65L * 1024 * 1024);
    var huge = await phone.WaitForAsync("file_reject",
        m => m["transferId"]!.GetValue<string>() == hugeTid);
    Assert(huge["reason"]!.GetValue<string>() == "too_large",
        "oversized photo rejected before bytes");
    Assert(FileNames.IsDangerous("a\u202Etxt.exe") &&
           !FileNames.Sanitize("a\u202Etxt.exe").Contains('\u202E'),
        "bidi override stripped and dangerous type detected");

    byte[] data = Encoding.UTF8.GetBytes("duplicate-transfer-data");
    string sha = Convert.ToHexString(SHA256.HashData(data)).ToLowerInvariant();
    string dupTid = Guid.NewGuid().ToString();
    await Offer("dup-audit.txt", "file", data.Length, sha, dupTid);
    await phone.WaitForAsync("file_accept",
        m => m["transferId"]!.GetValue<string>() == dupTid);
    await Offer("dup-audit.txt", "file", data.Length, sha, dupTid);
    var dupReject = await phone.WaitForAsync("file_reject",
        m => m["transferId"]!.GetValue<string>() == dupTid);
    Assert(dupReject["reason"]!.GetValue<string>() == "busy",
        "duplicate active transfer id rejected");
    await phone.SendJsonAsync(new JsonObject
        { ["type"] = "transfer_cancel", ["transferId"] = dupTid });
    await Task.Delay(200);
});

await Test("audit: chunk hole and oversized chunk cannot complete", async () =>
{
    byte[] data = RandomNumberGenerator.GetBytes(1000);
    string sha = Convert.ToHexString(SHA256.HashData(data)).ToLowerInvariant();
    string tid = Guid.NewGuid().ToString();
    await phone.SendJsonAsync(new JsonObject
    {
        ["type"] = "file_offer", ["transferId"] = tid, ["name"] = "hole-audit.bin",
        ["size"] = data.Length, ["sha256"] = sha, ["kind"] = "file",
    });
    await phone.WaitForAsync("file_accept",
        m => m["transferId"]!.GetValue<string>() == tid);
    await phone.SendChunkRawAsync(tid, 500, data[500..]);
    await phone.SendJsonAsync(new JsonObject
        { ["type"] = "file_done", ["transferId"] = tid });
    var ack = await phone.WaitForAsync("file_ack",
        m => m["transferId"]!.GetValue<string>() == tid);
    Assert(!ack["ok"]!.GetValue<bool>(), "sparse/hole transfer fails verification");
    Assert(!File.Exists(Path.Combine(receiveDir, "hole-audit.bin")),
        "hole transfer never lands as final file");

    string tid2 = Guid.NewGuid().ToString();
    byte[] big = RandomNumberGenerator.GetBytes(300_000);
    string sha2 = Convert.ToHexString(SHA256.HashData(big)).ToLowerInvariant();
    await phone.SendJsonAsync(new JsonObject
    {
        ["type"] = "file_offer", ["transferId"] = tid2, ["name"] = "oversize-chunk.bin",
        ["size"] = big.Length, ["sha256"] = sha2, ["kind"] = "file",
    });
    await phone.WaitForAsync("file_accept",
        m => m["transferId"]!.GetValue<string>() == tid2);
    await phone.SendChunkRawAsync(tid2, 0, big[..270_000]);
    await phone.SendJsonAsync(new JsonObject
        { ["type"] = "file_done", ["transferId"] = tid2 });
    ack = await phone.WaitForAsync("file_ack",
        m => m["transferId"]!.GetValue<string>() == tid2);
    Assert(!ack["ok"]!.GetValue<bool>(), "oversized chunk dropped, transfer incomplete");
});

await Test("audit: unsolicited phone V frames dropped, session survives", async () =>
{
    // Phone-camera streaming was removed: V frames from the phone are
    // never dispatched, whatever their size or content.
    await phone.SendVideoFrameAsync(Jpeg());
    await phone.SendVideoFrameAsync(Jpeg(4000, 4000));
    await phone.SendJsonAsync(new JsonObject
    {
        ["type"] = "webcam_started", ["direction"] = "phone",
        ["width"] = 640, ["height"] = 480, ["fps"] = 15,
    });
    await Task.Delay(500);
    Assert(host.Peers.Any(p => p.DeviceId == phone.DeviceId && p.IsConnected),
        "session survives unsolicited V frames");
    await phone.SendJsonAsync(new JsonObject { ["type"] = "ping" });
    await phone.WaitForAsync("pong");
});

await Test("audit: removed-type spoofing ignored (storage/tray/recent/photo)", async () =>
{
    // Spoofed replies for removed features must not be acted on:
    // no listing, no download, no tray item, no photo pull.
    phone.ClearMessages();
    int filesBefore;
    lock (receivedFiles) filesBefore = receivedFiles.Count;
    await phone.SendJsonAsync(new JsonObject
    {
        ["type"] = "storage_list", ["requestId"] = "spoofed", ["path"] = "/",
        ["entries"] = new JsonArray
        {
            new JsonObject { ["name"] = "../escape.txt", ["isDir"] = false, ["size"] = 1, ["modified"] = 1 },
            new JsonObject { ["name"] = "good.txt", ["isDir"] = false, ["size"] = 2, ["modified"] = 2 },
        },
    });
    await phone.SendJsonAsync(new JsonObject
    {
        ["type"] = "tray", ["id"] = "spoof", ["kind"] = "link",
        ["body"] = "https://example.invalid/", ["createdAt"] = 0,
    });
    await phone.SendJsonAsync(new JsonObject
    {
        ["type"] = "recent_photos",
        ["items"] = new JsonArray
        {
            new JsonObject { ["id"] = "x", ["name"] = "x.jpg", ["thumbBase64"] = "" },
        },
    });
    await phone.SendJsonAsync(new JsonObject { ["type"] = "photo_request", ["id"] = "x" });
    await Task.Delay(500);
    Assert(!phone.HasMessage("storage_list") && !phone.HasMessage("file_offer") &&
           !phone.HasMessage("tray") && !phone.HasMessage("recent_photos"),
        "removed-type spoofs produce no replies or offers");
    lock (receivedFiles) Assert(receivedFiles.Count == filesBefore,
        "removed-type spoofs land no files");
    await phone.SendJsonAsync(new JsonObject { ["type"] = "ping" });
    await phone.WaitForAsync("pong");
});

await Test("audit: message flood rate-limited and remote hardening", async () =>
{
    string prefix = "flood-audit-" + Guid.NewGuid().ToString("N") + "-";
    for (int i = 0; i < 220; i++)
        await phone.SendJsonAsync(new JsonObject
            { ["type"] = "text", ["body"] = prefix + i });
    await Task.Delay(1500);
    int received;
    lock (texts) received = texts.Count(t => t.StartsWith(prefix));
    Assert(received is >= 150 and <= 180,
        $"text flood capped by rate limit (received {received}/220)");
    Assert(host.Peers.Any(p => p.DeviceId == phone.DeviceId && p.IsConnected),
        "session survives flood");

    var gate = new RemoteInputGate();
    var now = DateTimeOffset.Now;
    Assert(gate.TryAccept("key", 0, 0, "", "ctrl+alt+delete", "", now) is null,
        "ctrl+alt+delete rejected");
    Assert(gate.TryAccept("key", 0, 0, "", "a+b+c+d+e", "", now) is null,
        "oversized key combo rejected");
});

await Test("audit: identity and trusted store tamper resistance", async () =>
{
    string idPath = Path.Combine(root, "audit-identity.json");
    var plainStore = new FileIdentityStore(idPath);
    var created = plainStore.LoadOrCreate("Audit PC");
    var protectedStore = new FileIdentityStore(idPath,
        protect: b => b.Reverse().ToArray(),
        unprotect: b => b.Reverse().ToArray());
    Assert(protectedStore.TryLoad() is null,
        "plaintext identity rejected when protection expected");
    created.Dispose();

    string trustPath = Path.Combine(root, "audit-trusted.json");
    var store = new TrustedStore(trustPath);
    store.Trust(phone.DeviceId, phone.DeviceId, "android", phone.PublicKey);
    string json = await File.ReadAllTextAsync(trustPath);
    json = json.Replace(LinkCrypto.Fingerprint(phone.PublicKey), new string('0', 64));
    await File.WriteAllTextAsync(trustPath, json);
    var reloaded = new TrustedStore(trustPath);
    Assert(reloaded.Find(phone.DeviceId) is null,
        "tampered fingerprint trust entry dropped");
    Assert(SyncEngine.NormalizeRelativePath(string.Join("/", Enumerable.Repeat("a", 40))) is null,
        "deep sync path rejected");
});



await Test("audit: copied trusted identity without private key cannot register", async () =>
{
    var connected = new List<string>();
    void OnConn(PeerInfo peer) { lock (connected) connected.Add(peer.DeviceId); }
    host.PeerConnected += OnConn;
    try
    {
        var impostor = new RawClient("Impostor")
        {
            DeviceId = phone.DeviceId,
            HelloPubKeyOverride = Convert.ToBase64String(phone.PublicKey),
        };
        try { await impostor.ConnectAsync(port); } catch { }
        await Task.Delay(700);
        impostor.Disconnect(); // free the pending key-confirmation
        lock (connected)
            Assert(!connected.Contains(phone.DeviceId),
                "impostor fired no PeerConnected");
        Assert(host.Peers.Any(p => p.DeviceId == phone.DeviceId &&
            p.IsTrusted && p.IsAuthenticated),
            "real trusted session untouched by impostor");
        // ping/pong, not text: the preceding flood test legitimately
        // exhausted the text rate budget for this minute.
        await phone.SendJsonAsync(new JsonObject { ["type"] = "ping" });
        await phone.WaitForAsync("pong");
    }
    finally { host.PeerConnected -= OnConn; }
});

await Test("audit: reflected host frame dropped", async () =>
{
    string marker = "reflect-" + Guid.NewGuid().ToString("N");
    await host.SendTextAsync(marker, phone.DeviceId);
    await phone.WaitForAsync("text",
        m => m["body"]?.GetValue<string>() == marker);
    Assert(phone.LastReceivedEncryptedFrame is not null, "captured host frame");
    int before;
    lock (texts) before = texts.Count(t => t == marker);
    await phone.ReplayFrameAsync(phone.LastReceivedEncryptedFrame!);
    await Task.Delay(500);
    lock (texts)
        Assert(texts.Count(t => t == marker) == before,
            "reflected host frame not dispatched as peer text");
    await phone.SendJsonAsync(new JsonObject { ["type"] = "ping" });
    await phone.WaitForAsync("pong");
});

await Test("audit: unknown message types bucketed, session survives flood", async () =>
{
    for (int i = 0; i < 80; i++)
        await phone.SendJsonAsync(new JsonObject
            { ["type"] = "unknown_" + i, ["body"] = "x" });
    await phone.SendJsonAsync(new JsonObject { ["type"] = "ping" });
    await phone.WaitForAsync("pong");
    Assert(host.Peers.Any(p => p.DeviceId == phone.DeviceId && p.IsConnected),
        "session survives unique-type flood");
});


await Test("pair_result alone does not establish trust without local confirmation", async () =>
{
    // Establishment requires BOTH confirmations: the peer claiming
    // pair_result{accepted:true} while the local SAS approval is
    // still pending must not create trust or unlock paired features.
    var gate = new TaskCompletionSource<bool>(
        TaskCreationOptions.RunContinuationsAsynchronously);
    approvals.OnPairing = _ => gate.Task;
    var hopeful = new RawClient("Hopeful Phone");
    await hopeful.ConnectAsync(port);
    await WaitUntil(() => host.Peers.Any(p => p.DeviceId == hopeful.DeviceId),
        "hopeful peer registered for pairing");
    await hopeful.SendJsonAsync(new JsonObject
        { ["type"] = "pair_result", ["accepted"] = true });
    await Task.Delay(600);
    Assert(!trusted.IsTrusted(hopeful.DeviceId, hopeful.PublicKey),
        "pair_result alone stored no trust");
    Assert(host.Peers.Any(p => p.DeviceId == hopeful.DeviceId && !p.IsTrusted),
        "peer remains untrusted without local confirmation");
    string tid = Guid.NewGuid().ToString();
    await hopeful.SendJsonAsync(new JsonObject
    {
        ["type"] = "file_offer", ["transferId"] = tid, ["name"] = "early.bin",
        ["size"] = 4, ["sha256"] = new string('a', 64), ["kind"] = "file",
    });
    var reject = await hopeful.WaitForAsync("file_reject",
        m => m["transferId"]!.GetValue<string>() == tid);
    Assert(reject["reason"]!.GetValue<string>() == "not_paired",
        "paired features stay locked without local confirmation");
    // Local confirmation completes the pair: trust is established and
    // acked, whichever order the confirmations arrived in.
    gate.SetResult(true);
    var result = await hopeful.WaitForAsync("pair_result",
        m => m["accepted"]!.GetValue<bool>());
    Assert(result is not null, "pair_result ack after local confirmation");
    await WaitUntil(() => trusted.IsTrusted(hopeful.DeviceId, hopeful.PublicKey),
        "trust stored after both confirmations");
    hopeful.Disconnect();
    await WaitUntil(() => host.Peers.All(p => p.DeviceId != hopeful.DeviceId),
        "hopeful session gone", 10000);
    host.Unpair(hopeful.DeviceId);
    approvals.OnPairing = _ => Task.FromResult(true);
});

await Test("pairing completes phone-confirms-first (Android semantics)", async () =>
{
    // Mirror Android exactly: it establishes only after BOTH its own
    // confirm and a pair_confirm from the PC; a bare pair_result is
    // ignored. Phone confirms while the laptop dialog is still open,
    // then the laptop confirms — pair_confirm must arrive, then the
    // accepted pair_result, and trust must be stored.
    var gate = new TaskCompletionSource<bool>(
        TaskCreationOptions.RunContinuationsAsynchronously);
    approvals.OnPairing = _ => gate.Task;
    var early = new RawClient("Early Phone");
    await early.ConnectAsync(port);
    await WaitUntil(() => host.Peers.Any(p => p.DeviceId == early.DeviceId),
        "early peer registered for pairing");
    await early.SendJsonAsync(new JsonObject
        { ["type"] = "pair_confirm", ["sas"] = early.Sas });
    await Task.Delay(400);
    Assert(!trusted.IsTrusted(early.DeviceId, early.PublicKey),
        "phone confirm alone stored no trust");
    gate.SetResult(true); // user confirms on the laptop second
    var confirm = await early.WaitForAsync("pair_confirm",
        m => m["sas"]!.GetValue<string>() == early.Sas);
    Assert(confirm is not null, "laptop pair_confirm reaches phone second");
    var result = await early.WaitForAsync("pair_result",
        m => m["accepted"]!.GetValue<bool>());
    Assert(result is not null, "pair_result accepted after both confirm");
    await WaitUntil(() => trusted.IsTrusted(early.DeviceId, early.PublicKey),
        "trust stored phone-first order");
    early.Disconnect();
    await WaitUntil(() => host.Peers.All(p => p.DeviceId != early.DeviceId),
        "early session gone", 10000);
    host.Unpair(early.DeviceId);
    approvals.OnPairing = _ => Task.FromResult(true);
});

await Test("frame hardening units (v6 direction keys, seq/kind AAD)", () =>
{
    byte[] secret = RandomNumberGenerator.GetBytes(32);
    byte[] kI2R = LinkCrypto.DirectionKeyV6(secret, 0x01);
    byte[] kR2I = LinkCrypto.DirectionKeyV6(secret, 0x02);
    Assert(!kI2R.SequenceEqual(kR2I), "direction keys differ");
    Assert(kI2R.SequenceEqual(V6.DirectionKey(secret, 0x01)),
        "kI2R is the domain-separated v6 derivation");
    Assert(!kI2R.SequenceEqual(SHA256.HashData(
        secret.Concat(new byte[] { 0x01 }).ToArray())),
        "kI2R is not the legacy secret||byte derivation");
    byte[] plain = Encoding.UTF8.GetBytes("J{\"type\":\"ping\"}");
    byte[] frame = LinkCrypto.EncryptFrameV1(kI2R, 0x01, 7, plain);
    Assert(BinaryPrimitives.ReadUInt64BigEndian(frame.AsSpan(0, 8)) == 7 &&
           frame[8] == (byte)'J', "wire seq+kind header");
    Assert(LinkCrypto.DecryptFrameV1(kI2R, 0x01, frame, out ulong seq)
        .SequenceEqual(plain) && seq == 7, "frame round-trip");
    bool Throws(Action a) { try { a(); return false; } catch { return true; } }
    Assert(Throws(() => LinkCrypto.DecryptFrameV1(kR2I, 0x02, frame, out _)),
        "reflected frame fails opposite direction");
    var tamperSeq = frame.ToArray(); tamperSeq[7] ^= 1;
    Assert(Throws(() => LinkCrypto.DecryptFrameV1(kI2R, 0x01, tamperSeq, out _)),
        "tampered seq fails AAD");
    var tamperKind = frame.ToArray(); tamperKind[8] = (byte)'V';
    Assert(Throws(() => LinkCrypto.DecryptFrameV1(kI2R, 0x01, tamperKind, out _)),
        "tampered kind fails AAD");
    var fs = new FrameSequence();
    Assert(fs.TryAccept(0) && !fs.TryAccept(0) && fs.TryAccept(5) &&
           !fs.TryAccept(3) && !fs.TryAccept(5) && fs.TryAccept(6),
        "watermark: gaps ok, replay/old rejected");
    return Task.CompletedTask;
});

await Test("round2: wire replay/old-seq/forged-high-seq cannot poison session", async () =>
{
    string m1 = "seq-" + Guid.NewGuid().ToString("N");
    await phone.SendJsonAsync(new JsonObject { ["type"] = "clipboard", ["body"] = m1 });
    await WaitUntil(() => { lock (clipboards) return clipboards.Contains(m1); }, "honest frame");
    // Exact replay of the same ciphertext/seq: dropped.
    await phone.ReplayLastFrameAsync();
    // Old seq with fresh ciphertext: dropped.
    await phone.SendJsonWithSeqAsync(
        new JsonObject { ["type"] = "clipboard", ["body"] = m1 + "-old" }, 0);
    // Forged high seq (tampered header, GCM must fail): must NOT advance
    // the watermark, or every later honest frame would be rejected.
    var forged = phone.LastEncryptedFrame!.ToArray();
    BinaryPrimitives.WriteUInt64BigEndian(forged.AsSpan(0, 8), 999_999);
    await phone.ReplayFrameAsync(forged);
    await Task.Delay(600);
    lock (clipboards)
    {
        Assert(clipboards.Count(t => t == m1) == 1, "replay dispatched once only");
        Assert(!clipboards.Contains(m1 + "-old"), "old seq dropped");
    }
    string m2 = "seq-after-" + Guid.NewGuid().ToString("N");
    await phone.SendJsonAsync(new JsonObject { ["type"] = "clipboard", ["body"] = m2 });
    await WaitUntil(() => { lock (clipboards) return clipboards.Contains(m2); },
        "honest frame after forged high seq still accepted");
});


await Test("remote combos, dangerous types, GUID canonicalization", () =>
{
    var gate = new RemoteInputGate();
    Assert(gate.TryAccept("key", 0, 0, "", "ctrl+esc", "",
        DateTimeOffset.Now) is null, "ctrl+esc refused");
    Assert(gate.TryAccept("key", 0, 0, "", "ctrl+shift+esc", "",
        DateTimeOffset.Now) is null, "ctrl+shift+esc refused");
    Assert(gate.TryAccept("key", 0, 0, "", "alt+f4", "",
        DateTimeOffset.Now) is null, "alt+f4 refused");
    foreach (string name in new[]
             { "x.msc", "x.html", "x.svg", "x.theme", "x.library-ms",
               "x.py", "x.vhd", "x.zip", "x.doc", "x.appinstaller" })
        Assert(FileNames.IsDangerous(name), $"{name} dangerous");
    Assert(!FileNames.IsDangerous("photo.jpg"), "jpg inert");
    // GUID canonicalization: format variants are the same device.
    string id = Guid.NewGuid().ToString();
    Assert(TrustedStore.Canon(id.ToUpperInvariant()) == id &&
           TrustedStore.Canon("{" + id + "}") == id,
        "GUID variants canonicalize");
    return Task.CompletedTask;
});

await Test("v6 host as initiator: commit first, responder hello verified, pairing", async () =>
{
    // Independent fake responder: the host must open with a commit
    // frame (never hello-first), reveal hello v6 matching it, and
    // derive the transcript-bound session/SAS.
    approvals.OnPairing = req =>
    {
        capturedSas = req.Sas;
        return Task.FromResult(true);
    };
    capturedSas = null;
    using var listener = new TcpListener(IPAddress.Loopback, 0);
    listener.Start();
    int fakePort = ((IPEndPoint)listener.LocalEndpoint).Port;
    using var fakeIdentity = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
    using var fakeEphemeral = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
    string fakeId = Guid.NewGuid().ToString();
    byte[] ExportPoint(ECDiffieHellman key)
    {
        var p = key.ExportParameters(false);
        var result = new byte[65];
        result[0] = 0x04;
        p.Q.X!.CopyTo(result, 1 + (32 - p.Q.X.Length));
        p.Q.Y!.CopyTo(result, 33 + (32 - p.Q.Y.Length));
        return result;
    }
    byte[] DeriveSecret(ECDiffieHellman mine, byte[] peerPoint)
    {
        using var peer = ECDiffieHellman.Create();
        peer.ImportParameters(new ECParameters
        {
            Curve = ECCurve.NamedCurves.nistP256,
            Q = new ECPoint { X = peerPoint[1..33], Y = peerPoint[33..65] },
        });
        return mine.DeriveRawSecretAgreement(peer.PublicKey);
    }
    byte[] fakePub = ExportPoint(fakeIdentity);
    byte[] fakeEph = ExportPoint(fakeEphemeral);
    byte[] fakeNonce = RandomNumberGenerator.GetBytes(16);
    byte[] fakeCommit = V6.Commitment(6, fakeId, "Responder Phone",
        "android", fakePub, fakeEph, fakeNonce);
    string responderSas = "";
    TcpClient? accepted = null;
    var responder = Task.Run(async () =>
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        accepted = await listener.AcceptTcpClientAsync(timeout.Token);
        var stream = accepted.GetStream();
        async Task<byte[]> ReadFrame()
        {
            var header = new byte[4];
            int got = 0;
            while (got < 4)
            {
                int n = await stream.ReadAsync(header.AsMemory(got), timeout.Token);
                if (n == 0) throw new IOException("closed in frame header");
                got += n;
            }
            int len = BinaryPrimitives.ReadInt32BigEndian(header);
            var payload = new byte[len];
            got = 0;
            while (got < len)
            {
                int n = await stream.ReadAsync(payload.AsMemory(got), timeout.Token);
                if (n == 0) throw new IOException("closed in frame payload");
                got += n;
            }
            return payload;
        }
        async Task WriteFrame(byte[] payload)
        {
            var header = new byte[4];
            BinaryPrimitives.WriteInt32BigEndian(header, payload.Length);
            await stream.WriteAsync(header, timeout.Token);
            await stream.WriteAsync(payload, timeout.Token);
            await stream.FlushAsync(timeout.Token);
        }
        // 1. Host initiator commit first.
        var first = JsonNode.Parse(Encoding.UTF8.GetString(await ReadFrame()))
            as JsonObject;
        Assert(first!["type"]?.GetValue<string>() == "commit" &&
               first["version"]?.GetValue<int>() == 6,
            "host initiator sends commit v6 first, not hello");
        byte[] hostCommit = Convert.FromBase64String(
            first["commit"]!.GetValue<string>());
        Assert(hostCommit.Length == 32, "host commitment is 32 bytes");
        // 2. Responder commit.
        await WriteFrame(Encoding.UTF8.GetBytes(new JsonObject
        {
            ["type"] = "commit", ["version"] = 6,
            ["commit"] = Convert.ToBase64String(fakeCommit),
        }.ToJsonString()));
        // 3. Host hello v6, verified against its commitment.
        var hostHello = JsonNode.Parse(Encoding.UTF8.GetString(await ReadFrame()))
            as JsonObject;
        Assert(hostHello!["type"]?.GetValue<string>() == "hello" &&
               hostHello["version"]?.GetValue<int>() == 6 &&
               hostHello["guest"]?.GetValue<bool>() == false,
            "host reveals hello v6 with guest:false");
        byte[] hostPub = Convert.FromBase64String(hostHello["pubKey"]!.GetValue<string>());
        byte[] hostEph = Convert.FromBase64String(hostHello["eph"]!.GetValue<string>());
        byte[] hostNonce = Convert.FromBase64String(hostHello["nonce"]!.GetValue<string>());
        byte[] expectedHostCommit = V6.Commitment(6,
            hostHello["deviceId"]!.GetValue<string>(),
            hostHello["name"]!.GetValue<string>(),
            hostHello["platform"]!.GetValue<string>(),
            hostPub, hostEph, hostNonce);
        Assert(hostCommit.SequenceEqual(expectedHostCommit),
            "host hello matches its earlier commitment");
        // 4. Responder hello v6.
        await WriteFrame(Encoding.UTF8.GetBytes(new JsonObject
        {
            ["type"] = "hello", ["version"] = 6, ["deviceId"] = fakeId,
            ["name"] = "Responder Phone", ["platform"] = "android",
            ["pubKey"] = Convert.ToBase64String(fakePub),
            ["eph"] = Convert.ToBase64String(fakeEph),
            ["nonce"] = Convert.ToBase64String(fakeNonce),
            ["guest"] = false,
        }.ToJsonString()));
        byte[] transcript = V6.Transcript(hostCommit, fakeCommit);
        responderSas = V6.Sas(transcript);
        byte[] session = V6.SessionSecret(
            DeriveSecret(fakeIdentity, hostPub),
            DeriveSecret(fakeEphemeral, hostEph), transcript);
        ulong sendSeq = 0;
        async Task SendJson(JsonObject msg)
        {
            var plain = Encoding.UTF8.GetBytes("J" + msg.ToJsonString());
            var nonce = RandomNumberGenerator.GetBytes(12);
            var frame = new byte[8 + 1 + 12 + plain.Length + 16];
            BinaryPrimitives.WriteUInt64BigEndian(frame.AsSpan(0, 8), sendSeq);
            frame[8] = (byte)'J';
            nonce.CopyTo(frame, 9);
            var aad = new byte[10];
            aad[0] = 0x02; aad[1] = (byte)'J';
            BinaryPrimitives.WriteUInt64BigEndian(aad.AsSpan(2, 8), sendSeq);
            sendSeq++;
            using var aes = new AesGcm(V6.DirectionKey(session, 0x02), 16);
            aes.Encrypt(nonce, plain, frame.AsSpan(21, plain.Length),
                frame.AsSpan(21 + plain.Length, 16), aad);
            await WriteFrame(frame);
        }
        async Task<JsonObject> ReadJson()
        {
            while (true)
            {
                var frame = await ReadFrame();
                ulong seq = BinaryPrimitives.ReadUInt64BigEndian(frame.AsSpan(0, 8));
                byte kind = frame[8];
                var aad = new byte[10];
                aad[0] = 0x01; aad[1] = kind;
                BinaryPrimitives.WriteUInt64BigEndian(aad.AsSpan(2, 8), seq);
                var plain = new byte[frame.Length - 21 - 16];
                using var aes = new AesGcm(V6.DirectionKey(session, 0x01), 16);
                aes.Decrypt(frame.AsSpan(9, 12), frame.AsSpan(21, plain.Length),
                    frame.AsSpan(frame.Length - 16, 16), plain, aad);
                if (plain.Length > 0 && plain[0] == (byte)'J')
                {
                    var msg = JsonNode.Parse(Encoding.UTF8.GetString(
                        plain, 1, plain.Length - 1)) as JsonObject;
                    if (msg is not null) return msg;
                }
            }
        }
        // Key confirmation ping -> pong, then pairing confirm/result.
        bool confirmed = false, resultSeen = false;
        for (int i = 0; i < 20 && !resultSeen; i++)
        {
            var msg = await ReadJson();
            string type = msg["type"]?.GetValue<string>() ?? "";
            if (type == "ping")
                await SendJson(new JsonObject { ["type"] = "pong" });
            else if (type == "pair_confirm")
            {
                Assert(msg["sas"]?.GetValue<string>() == responderSas,
                    "host pair_confirm SAS matches responder transcript SAS");
                confirmed = true;
                await SendJson(new JsonObject
                    { ["type"] = "pair_result", ["accepted"] = true });
            }
            else if (type == "pair_result" &&
                     msg["accepted"]?.GetValue<bool>() == true)
                resultSeen = true;
        }
        Assert(confirmed && resultSeen,
            "pairing confirmed both ways in initiator role");
        string marker = "responder-text-" + Guid.NewGuid().ToString("N");
        await SendJson(new JsonObject { ["type"] = "text", ["body"] = marker });
        await WaitUntil(() => { lock (texts) return texts.Contains(marker); },
            "responder text delivered to host");
    });
    try
    {
        var peer = await host.ConnectAsync("127.0.0.1", fakePort)
            .WaitAsync(TimeSpan.FromSeconds(15));
        Assert(peer.DeviceId == fakeId, "host connected to responder peer");
        await responder.WaitAsync(TimeSpan.FromSeconds(20));
        Assert(capturedSas is not null && capturedSas == responderSas,
            $"host SAS {capturedSas} == responder SAS {responderSas}");
        Assert(trusted.IsTrusted(fakeId, fakePub),
            "initiator-role pairing stored trust");
    }
    finally
    {
        try { accepted?.Dispose(); } catch { }
        listener.Stop();
        host.Unpair(fakeId);
        approvals.OnPairing = _ => Task.FromResult(true);
    }
});

phone.Disconnect();
host.Stop();

await Test("round3: dangerous types, reserved names, broken-symlink unique path", () =>
{
    foreach (string name in new[]
             { "x.xll", "x.wll", "x.docb", "x.xlam", "x.ppam", "x.one",
               "x.iqy", "x.slk", "x.vsto", "x.mof", "x.apk", "x.ppkg",
               "x.cer", "x.pfx", "photo.jpg.xll" })
        Assert(FileNames.IsDangerous(name), $"{name} dangerous round3");
    Assert(FileNames.Sanitize("COM\u00B9.txt").StartsWith("_"), "COM superscript reserved");
    Assert(FileNames.Sanitize("CONIN$.txt").StartsWith("_"), "CONIN$ reserved");
    Assert(FileNames.Sanitize("COM1 .txt").StartsWith("_"), "COM1 space reserved");
    string dir = Path.Combine(root, "round3-unique");
    Directory.CreateDirectory(dir);
    string link = Path.Combine(dir, "photo.jpg");
    try
    {
        File.CreateSymbolicLink(link, Path.Combine(dir, "nowhere-target.jpg"));
        string chosen = FileNames.UniquePath(dir, "photo.jpg");
        Assert(chosen != link, "broken symlink name not reused");
    }
    catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
    {
        // Symlink creation unavailable on this host; logic is LinkTarget-based.
    }
    return Task.CompletedTask;
});

await Test("round3: sync sanitize-then-block, dangerous kinds, seq jump", () =>
{
    // Tooling segments must be blocked AFTER sanitization normalizes them.
    foreach (string path in new[]
             { ".git /hooks/pre-commit", ".git./config", ".git\u200B/config",
               "desktop.ini ", ".vscode./tasks.json", ".ssh/id_rsa",
               "a/.env", ".github/workflows/x.yml" })
        Assert(SyncEngine.NormalizeRelativePath(path) is null,
            $"sync path blocked: {path}");
    Assert(SyncEngine.NormalizeRelativePath("photos/cat.jpg") is not null,
        "ordinary sync path allowed");
    // No auto-accept allowlist remains (every offer asks); dangerous
    // types are still refused by kind.
    Assert(!FileNames.IsDangerousForSync("report.docx"), "docx may sync");
    Assert(!FileNames.IsDangerousForSync("report.pdf"), "pdf may sync");
    Assert(FileNames.IsDangerousForSync("evil.xll"), "xll never syncs");
    Assert(FileNames.IsDangerousForSync("desktop.ini"), "desktop.ini never syncs");
    Assert(FileNames.IsDangerous("desktop.ini"), "desktop.ini dangerous");
    Assert(FileNames.IsDangerous(".env"), ".env dangerous");
    Assert(FileNames.Sanitize("COM0.txt").StartsWith("_"), "COM0 reserved");
    Assert(FileNames.Sanitize("LPT0.txt").StartsWith("_"), "LPT0 reserved");
    Assert(FileNames.Sanitize("CLOCK$.txt").StartsWith("_"), "CLOCK$ reserved");
    // Seq jump beyond the window is rejected (watermark poisoning).
    var seq = new FrameSequence();
    Assert(seq.TryAccept(0), "seq 0");
    Assert(!seq.TryAccept(5_000_000), "seq jump rejected");
    Assert(seq.TryAccept(1), "seq continues after rejected jump");
    return Task.CompletedTask;
});

await Test("v1.0.2 link normalize: bare domain, www, text, IDN, rejects", () =>
{
    Assert(LinkHost.NormalizeLink("youtube.com/watch?v=1") ==
        "https://youtube.com/watch?v=1", "bare domain gets https");
    Assert(LinkHost.NormalizeLink("www.example.com") ==
        "https://www.example.com/", "www gets https");
    Assert(LinkHost.NormalizeLink("شوف ده https://example.com/a وبعته") ==
        "https://example.com/a", "link extracted from text");
    string? idn = LinkHost.NormalizeLink("https://مثال.com/x");
    Assert(idn is not null && idn.Contains("xn--"), $"IDN punycoded: {idn}");
    Assert(LinkHost.NormalizeLink("not a link") is null, "plain text rejected");
    Assert(LinkHost.NormalizeLink("ftp://example.com") is null, "ftp rejected");
    Assert(LinkHost.NormalizeLink("https://user:pass@example.com") is null,
        "userinfo rejected");
    Assert(LinkHost.NormalizeLink("") is null, "empty rejected");
    return Task.CompletedTask;
});

await Test("v1.0.2 send with no trusted target throws, never silent", async () =>
{
    bool threw = false;
    try { await host.SendLinkAsync("https://example.com", Guid.NewGuid().ToString()); }
    catch (InvalidOperationException) { threw = true; }
    Assert(threw, "zero-target link send is an error, not silent success");
});


int passed = results.Count(r => r.Ok);
Console.WriteLine($"\n{passed}/{results.Count} tests passed");
return passed == results.Count ? 0 : 1;

// ------------------------------------------------------------- test doubles

sealed class StubApprovals : ILinkApprovals
{
    public Func<PairingRequest, Task<bool>> OnPairing = _ => Task.FromResult(true);
    public Func<FileOfferInfo, Task<bool>> OnFileOffer = _ => Task.FromResult(true);
    public int FileOffersAsked;
    public Task<bool> ApprovePairingAsync(PairingRequest r, CancellationToken ct) => OnPairing(r);
    public Task<bool> ApproveFileOfferAsync(FileOfferInfo o, CancellationToken ct)
    {
        Interlocked.Increment(ref FileOffersAsked);
        return OnFileOffer(o);
    }
}

/// <summary>
/// Independent PROTOCOL.md v6 derivations (commitment / transcript /
/// session secret / SAS / direction keys), written from the spec text:
/// domain string with trailing NUL, uint32-BE length-prefixed fields.
/// Deliberately does not call LinkCrypto so a shared bug cannot hide;
/// the unit tests cross-check LinkCrypto against these vectors.
/// </summary>
static class V6
{
    private static byte[] Hash(string domain, params byte[][] fields)
    {
        using var ms = new MemoryStream();
        ms.Write(Encoding.UTF8.GetBytes(domain));
        Span<byte> len = stackalloc byte[4];
        foreach (var field in fields)
        {
            BinaryPrimitives.WriteUInt32BigEndian(len, (uint)field.Length);
            ms.Write(len);
            ms.Write(field);
        }
        return SHA256.HashData(ms.ToArray());
    }

    public static byte[] Commitment(int version, string deviceId, string name,
        string platform, byte[] identityPub, byte[] ephemeralPub, byte[] nonce,
        bool guest = false)
    {
        using var ms = new MemoryStream();
        ms.Write(Encoding.UTF8.GetBytes("DJNLINK1-COMMIT\0"));
        Span<byte> versionBytes = stackalloc byte[4];
        BinaryPrimitives.WriteInt32BigEndian(versionBytes, version);
        ms.Write(versionBytes);
        Span<byte> len = stackalloc byte[4];
        foreach (var field in new[]
                 {
                     Encoding.UTF8.GetBytes(deviceId),
                     Encoding.UTF8.GetBytes(name),
                     Encoding.UTF8.GetBytes(platform),
                     identityPub, ephemeralPub, nonce,
                 })
        {
            BinaryPrimitives.WriteUInt32BigEndian(len, (uint)field.Length);
            ms.Write(len);
            ms.Write(field);
        }
        ms.WriteByte(guest ? (byte)1 : (byte)0);
        return SHA256.HashData(ms.ToArray());
    }

    public static byte[] Transcript(byte[] initiatorCommit, byte[] responderCommit) =>
        Hash("DJNLINK1-TRANSCRIPT\0", initiatorCommit, responderCommit);

    public static byte[] SessionSecret(byte[] staticSecret,
        byte[] ephemeralSecret, byte[] transcript) =>
        Hash("DJNLINK1-KEY\0", staticSecret, ephemeralSecret, transcript);

    public static string Sas(byte[] transcript)
    {
        var hash = Hash("DJNLINK1-SAS\0", transcript);
        int value = (hash[0] << 16 | hash[1] << 8 | hash[2]) % 1_000_000;
        return value.ToString("D6");
    }

    /// <summary>direction 0x01 = initiator->responder, 0x02 = reverse.</summary>
    public static byte[] DirectionKey(byte[] sessionSecret, byte direction) =>
        Hash(direction == 0x01 ? "DJNLINK1-DIR-I2R\0" : "DJNLINK1-DIR-R2I\0",
            sessionSecret);
}

/// <summary>
/// Independent PROTOCOL.md client (simulated Android). Default mode is
/// the v6 commitment handshake: commit frame, responder commit, hello
/// v6, responder hello v6, transcript-bound session/SAS/direction keys.
/// Legacy mode (UseLegacyHello) sends a direct pre-v6 hello with the
/// old derivations, for the exact-trusted legacy tests only.
/// </summary>
sealed class RawClient
{
    private readonly ECDiffieHellman _key = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
    private readonly string _name;
    private TcpClient? _tcp;
    private NetworkStream? _stream;
    private byte[] _sessionKey = Array.Empty<byte>();
    private bool _v6Session;
    private ulong _sendSeq;
    private long _recvHighest = -1;
    private readonly List<JsonObject> _inbox = new();
    private readonly SemaphoreSlim _sendLock = new(1, 1);
    private CancellationTokenSource? _cts;

    public string DeviceId { get; set; } = Guid.NewGuid().ToString();
    /// <summary>Hello version sent in v6 mode (commitment always binds
    /// version 6, so a non-6 value here is a tamper probe).</summary>
    public int HelloVersion { get; set; } = 6;
    public string HelloNameOverride { get; set; } = "";
    public string HelloPlatform { get; set; } = "android";
    public string? HelloPubKeyOverride { get; set; }
    /// <summary>Direct pre-v6 hello (no commitment round), old
    /// derivations. Version sent: HelloVersion if &lt;6, else 5 with
    /// eph / 3 without.</summary>
    public bool UseLegacyHello { get; set; }
    /// <summary>Legacy no-eph form: static-static key, legacy frames.
    /// Only meaningful with UseLegacyHello.</summary>
    public bool OmitEph { get; set; }
    /// <summary>Send guest:true (removed feature; must be rejected).</summary>
    public bool GuestHello { get; set; }
    public string? HelloEphOverride { get; set; }
    public string? HelloNonceOverride { get; set; }
    /// <summary>Send this commitment instead of the computed one
    /// (commitment-mismatch probe).</summary>
    public byte[]? CommitOverride { get; set; }
    /// <summary>Mutate the hello AFTER the commitment was computed
    /// over the original fields (transcript-tamper probe).</summary>
    public Func<JsonObject, JsonObject>? HelloMutator { get; set; }
    /// <summary>Transform the serialized hello JSON (e.g. literal
    /// 6.0 version, which JsonObject would normalize to 6).</summary>
    public Func<string, string>? HelloRawTransform { get; set; }
    public bool ServerSentEph { get; private set; }
    public string SessionKeyHex => Convert.ToHexString(_sessionKey);
    public byte[]? LastEncryptedFrame { get; private set; }
    public byte[]? LastReceivedEncryptedFrame { get; private set; }
    public int ServerHelloVersion { get; private set; }
    public byte[] MyCommit { get; private set; } = Array.Empty<byte>();
    public byte[] ServerCommit { get; private set; } = Array.Empty<byte>();
    public byte[] TranscriptBytes { get; private set; } = Array.Empty<byte>();
    public bool ServerCommitVerified { get; private set; }
    public string Sas { get; private set; } = "";
    public long? AutoAcceptOffset { get; set; }
    public Dictionary<string, List<(long Offset, byte[] Bytes)>> ReceivedChunks { get; } = new();
    public List<byte[]> VideoFrames { get; } = new();

    public RawClient(string name) => _name = name;

    public byte[] PublicKey => ExportPoint(_key);

    private static byte[] ExportPoint(ECDiffieHellman key)
    {
        var p = key.ExportParameters(false);
        var result = new byte[65];
        result[0] = 0x04;
        p.Q.X!.CopyTo(result, 1 + (32 - p.Q.X.Length));
        p.Q.Y!.CopyTo(result, 33 + (32 - p.Q.Y.Length));
        return result;
    }

    private static byte[] Derive(ECDiffieHellman mine, byte[] peerPoint)
    {
        using var peer = ECDiffieHellman.Create();
        peer.ImportParameters(new ECParameters
        {
            Curve = ECCurve.NamedCurves.nistP256,
            Q = new ECPoint { X = peerPoint[1..33], Y = peerPoint[33..65] },
        });
        return mine.DeriveRawSecretAgreement(peer.PublicKey);
    }

    private static byte[] DecodeOrRaw(string? text, byte[] fallback)
    {
        if (text is null) return fallback;
        try { return Convert.FromBase64String(text); }
        catch { return Encoding.UTF8.GetBytes(text); }
    }

    public async Task ConnectAsync(int port)
    {
        _sendSeq = 0; _recvHighest = -1;
        _v6Session = !UseLegacyHello;
        ServerCommitVerified = false;
        _tcp = new TcpClient(AddressFamily.InterNetwork);
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(8));
        await _tcp.ConnectAsync(IPAddress.Loopback, port, timeout.Token);
        _stream = _tcp.GetStream();
        using var ephemeral = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
        byte[] myEph = ExportPoint(ephemeral);
        byte[] myNonce = RandomNumberGenerator.GetBytes(16);
        string helloName = HelloNameOverride.Length > 0 ? HelloNameOverride : _name;
        // Effective hello material (overrides included): the commitment
        // binds exactly what the hello will reveal, unless a tamper
        // probe (CommitOverride/HelloMutator) deliberately breaks that.
        byte[] identityPub = DecodeOrRaw(HelloPubKeyOverride, PublicKey);
        byte[] ephPub = DecodeOrRaw(HelloEphOverride, myEph);
        byte[] nonce = DecodeOrRaw(HelloNonceOverride, myNonce);

        int helloVersion = UseLegacyHello
            ? (HelloVersion < 6 ? HelloVersion : OmitEph ? 3 : 5)
            : HelloVersion;
        var hello = new JsonObject
        {
            ["type"] = "hello", ["version"] = helloVersion, ["deviceId"] = DeviceId,
            ["name"] = helloName,
            ["platform"] = HelloPlatform,
            ["pubKey"] = HelloPubKeyOverride ?? Convert.ToBase64String(PublicKey),
            ["guest"] = GuestHello,
        };
        if (!OmitEph)
        {
            hello["eph"] = HelloEphOverride ?? Convert.ToBase64String(myEph);
            hello["nonce"] = HelloNonceOverride ?? Convert.ToBase64String(myNonce);
        }

        if (_v6Session)
        {
            MyCommit = CommitOverride ?? V6.Commitment(6, DeviceId, helloName,
                HelloPlatform, identityPub, ephPub, nonce);
            var commit = new JsonObject
            {
                ["type"] = "commit", ["version"] = 6,
                ["commit"] = Convert.ToBase64String(MyCommit),
            };
            await WriteFrameAsync(Encoding.UTF8.GetBytes(commit.ToJsonString()));
            var commitReply = await ReadFrameAsync(64 * 1024, timeout.Token)
                ?? throw new IOException("server closed during commit");
            var serverCommitMsg = JsonNode.Parse(
                    Encoding.UTF8.GetString(commitReply)) as JsonObject
                ?? throw new IOException("bad server commit frame");
            if (serverCommitMsg["type"]?.GetValue<string>() != "commit" ||
                serverCommitMsg["version"]?.GetValue<int>() != 6)
                throw new IOException("server did not answer with a v6 commit");
            ServerCommit = Convert.FromBase64String(
                serverCommitMsg["commit"]!.GetValue<string>());
            if (ServerCommit.Length != 32)
                throw new IOException("server commitment is not 32 bytes");
        }

        if (HelloMutator is not null) hello = HelloMutator(hello);
        string helloJson = hello.ToJsonString();
        if (HelloRawTransform is not null) helloJson = HelloRawTransform(helloJson);
        await WriteFrameAsync(Encoding.UTF8.GetBytes(helloJson));

        var reply = await ReadFrameAsync(64 * 1024, timeout.Token)
            ?? throw new IOException("server closed during hello");
        var serverHello = JsonNode.Parse(Encoding.UTF8.GetString(reply)) as JsonObject
            ?? throw new IOException("bad server hello");
        if (serverHello["type"]?.GetValue<string>() != "hello")
            throw new IOException("server reply is not hello");
        ServerHelloVersion = serverHello["version"]?.GetValue<int>() ?? 1;
        string serverId = serverHello["deviceId"]!.GetValue<string>();
        string serverName = serverHello["name"]?.GetValue<string>() ?? "";
        string serverPlatform = serverHello["platform"]?.GetValue<string>() ?? "";
        byte[] serverPub = Convert.FromBase64String(serverHello["pubKey"]!.GetValue<string>());
        string? serverEphText = serverHello["eph"]?.GetValue<string>();
        string? serverNonceText = serverHello["nonce"]?.GetValue<string>();
        ServerSentEph = serverEphText is not null && serverNonceText is not null;

        // ECDH + session key + SAS, derived independently from the spec.
        // RawClient is the initiator.
        byte[] staticSecret = Derive(_key, serverPub);
        if (OmitEph)
        {
            _sessionKey = SHA256.HashData(staticSecret
                .Concat(Encoding.UTF8.GetBytes(DeviceId))
                .Concat(Encoding.UTF8.GetBytes(serverId)).ToArray());
            var sasHash = SHA256.HashData(PublicKey.Concat(serverPub).ToArray());
            Sas = ((sasHash[0] << 16 | sasHash[1] << 8 | sasHash[2]) % 1_000_000).ToString("D6");
        }
        else
        {
            byte[] serverEph = Convert.FromBase64String(serverEphText!);
            byte[] serverNonce = Convert.FromBase64String(serverNonceText!);
            byte[] ephemeralSecret = Derive(ephemeral, serverEph);
            if (_v6Session)
            {
                // Verify the responder reveal against its commitment.
                byte[] expectedServerCommit = V6.Commitment(6, serverId,
                    serverName, serverPlatform, serverPub, serverEph,
                    serverNonce);
                ServerCommitVerified =
                    CryptographicOperations.FixedTimeEquals(
                        ServerCommit, expectedServerCommit);
                if (!ServerCommitVerified)
                    throw new IOException("server hello does not match its commitment");
                TranscriptBytes = V6.Transcript(MyCommit, ServerCommit);
                _sessionKey = V6.SessionSecret(staticSecret,
                    ephemeralSecret, TranscriptBytes);
                Sas = V6.Sas(TranscriptBytes);
            }
            else
            {
                // Legacy direct hello: old forward-secret derivation.
                _sessionKey = SHA256.HashData(staticSecret
                    .Concat(ephemeralSecret).Concat(myNonce).Concat(serverNonce)
                    .ToArray());
                var sasHash = SHA256.HashData(PublicKey.Concat(serverPub)
                    .Concat(myEph).Concat(serverEph).ToArray());
                Sas = ((sasHash[0] << 16 | sasHash[1] << 8 | sasHash[2]) % 1_000_000).ToString("D6");
            }
            CryptographicOperations.ZeroMemory(ephemeralSecret);
        }
        CryptographicOperations.ZeroMemory(staticSecret);

        _cts = new CancellationTokenSource();
        _ = ReadLoopAsync(_cts.Token);
    }

    public void Disconnect()
    {
        try { _cts?.Cancel(); } catch { }
        try { _tcp?.Dispose(); } catch { }
        _tcp = null;
    }

    private async Task ReadLoopAsync(CancellationToken ct)
    {
        try
        {
            while (!ct.IsCancellationRequested)
            {
                var frame = await ReadFrameAsync(1024 * 1024, ct);
                if (frame is null) return;
                LastReceivedEncryptedFrame = frame.ToArray();
                var plain = Decrypt(frame);
                if (plain.Length == 0) continue;
                if (plain[0] == (byte)'J')
                {
                    var msg = JsonNode.Parse(Encoding.UTF8.GetString(plain, 1, plain.Length - 1)) as JsonObject;
                    if (msg is null) continue;
                    if (msg["type"]?.GetValue<string>() == "ping")
                    {
                        await SendJsonAsync(new JsonObject { ["type"] = "pong" });
                        continue;
                    }
                    lock (_inbox) _inbox.Add(msg);
                    if (msg["type"]?.GetValue<string>() == "file_offer" && AutoAcceptOffset is long off)
                    {
                        await SendJsonAsync(new JsonObject
                        {
                            ["type"] = "file_accept",
                            ["transferId"] = msg["transferId"]!.GetValue<string>(),
                            ["offset"] = off,
                        });
                    }
                    if (msg["type"]?.GetValue<string>() == "file_done")
                    {
                        await SendJsonAsync(new JsonObject
                        {
                            ["type"] = "file_ack",
                            ["transferId"] = msg["transferId"]!.GetValue<string>(),
                            ["ok"] = true,
                        });
                    }
                }
                else if (plain[0] == (byte)'V')
                {
                    lock (VideoFrames) VideoFrames.Add(plain[1..]);
                }
                else if (plain[0] == (byte)'C')
                {
                    int headerLen = BinaryPrimitives.ReadUInt16BigEndian(plain.AsSpan(1, 2));
                    var header = JsonNode.Parse(Encoding.UTF8.GetString(plain, 3, headerLen)) as JsonObject;
                    string tid = header!["transferId"]!.GetValue<string>();
                    long off = header["offset"]!.GetValue<long>();
                    lock (ReceivedChunks)
                    {
                        if (!ReceivedChunks.TryGetValue(tid, out var list))
                            ReceivedChunks[tid] = list = new();
                        list.Add((off, plain[(3 + headerLen)..]));
                    }
                }
            }
        }
        catch { /* disconnected */ }
    }

    public async Task<JsonObject> WaitForAsync(string type, Func<JsonObject, bool>? match = null, int ms = 6000)
    {
        var deadline = DateTime.UtcNow.AddMilliseconds(ms);
        while (DateTime.UtcNow < deadline)
        {
            lock (_inbox)
            {
                var found = _inbox.FirstOrDefault(m =>
                    m["type"]?.GetValue<string>() == type && (match is null || match(m)));
                if (found is not null) { _inbox.Remove(found); return found; }
            }
            await Task.Delay(25);
        }
        throw new Exception($"timeout waiting for '{type}'");
    }

    public async Task SendRawPlainAsync(byte[] plain) => await SendEncryptedAsync(plain);

    public async Task ReplayLastFrameAsync()
    {
        if (LastEncryptedFrame is null) throw new InvalidOperationException("no frame");
        await ReplayFrameAsync(LastEncryptedFrame);
    }

    public async Task ReplayFrameAsync(byte[] frame)
    {
        await _sendLock.WaitAsync();
        try { await WriteFrameAsync(frame); }
        finally { _sendLock.Release(); }
    }

    public async Task SendJsonAsync(JsonObject msg) =>
        await SendEncryptedAsync(Encoding.UTF8.GetBytes("J" + msg.ToJsonString()));

    /// <summary>Binary video frame: kind V + JPEG bytes (phone-camera
    /// direction was removed; used to prove such frames are ignored).</summary>
    public async Task SendVideoFrameAsync(byte[] jpeg)
    {
        var plain = new byte[1 + jpeg.Length];
        plain[0] = (byte)'V';
        jpeg.CopyTo(plain, 1);
        await SendEncryptedAsync(plain);
    }

    public void ClearMessages()
    {
        lock (_inbox) _inbox.Clear();
    }

    public bool HasMessage(string type)
    {
        lock (_inbox) return _inbox.Any(m => m["type"]?.GetValue<string>() == type);
    }

    public async Task SendChunksAsync(string transferId, byte[] data, long startOffset)
    {
        long offset = startOffset;
        int pos = 0;
        while (pos < data.Length)
        {
            int n = Math.Min(256 * 1024, data.Length - pos);
            var header = Encoding.UTF8.GetBytes(new JsonObject
            {
                ["transferId"] = transferId, ["offset"] = offset,
            }.ToJsonString());
            var plain = new byte[1 + 2 + header.Length + n];
            plain[0] = (byte)'C';
            BinaryPrimitives.WriteUInt16BigEndian(plain.AsSpan(1, 2), (ushort)header.Length);
            header.CopyTo(plain, 3);
            Array.Copy(data, pos, plain, 3 + header.Length, n);
            await SendEncryptedAsync(plain);
            pos += n;
            offset += n;
        }
    }

    public async Task SendChunkRawAsync(string transferId, long offset, byte[] data)
    {
        var header = Encoding.UTF8.GetBytes(new JsonObject
        {
            ["transferId"] = transferId, ["offset"] = offset,
        }.ToJsonString());
        var plain = new byte[1 + 2 + header.Length + data.Length];
        plain[0] = (byte)'C';
        BinaryPrimitives.WriteUInt16BigEndian(plain.AsSpan(1, 2), (ushort)header.Length);
        header.CopyTo(plain, 3);
        data.CopyTo(plain, 3 + header.Length);
        await SendEncryptedAsync(plain);
    }

    // Frame hardening (wire unchanged in v6): initiator sends
    // kI2R/dir 0x01 with seq(8BE)||kind||nonce||ct||tag,
    // AAD=dir||kind||seq; receives kR2I/dir 0x02 and rejects
    // seq <= highest. v6 direction keys are domain-separated;
    // legacy direct sessions keep SHA-256(secret || directionByte);
    // no-eph legacy keeps the old single-key format.
    private byte[] DirectionKey(byte direction) => _v6Session
        ? V6.DirectionKey(_sessionKey, direction)
        : SHA256.HashData(_sessionKey.Concat(new[] { direction }).ToArray());

    private byte[] EncryptV1(byte[] plain, ulong seq, byte direction = 0x01,
        byte? kindOverride = null)
    {
        var nonce = RandomNumberGenerator.GetBytes(12);
        var frame = new byte[8 + 1 + 12 + plain.Length + 16];
        BinaryPrimitives.WriteUInt64BigEndian(frame.AsSpan(0, 8), seq);
        frame[8] = kindOverride ?? plain[0];
        nonce.CopyTo(frame, 9);
        var aad = new byte[10];
        aad[0] = direction;
        aad[1] = frame[8];
        BinaryPrimitives.WriteUInt64BigEndian(aad.AsSpan(2, 8), seq);
        using var aes = new AesGcm(DirectionKey(direction), 16);
        aes.Encrypt(nonce, plain, frame.AsSpan(21, plain.Length),
            frame.AsSpan(21 + plain.Length, 16), aad);
        return frame;
    }

    /// <summary>Send a JSON frame with an attacker-chosen seq (replay /
    /// watermark-poisoning probes). Does not advance the honest seq.</summary>
    public async Task SendJsonWithSeqAsync(JsonObject msg, ulong seq)
    {
        var plain = Encoding.UTF8.GetBytes("J" + msg.ToJsonString());
        var frame = EncryptV1(plain, seq);
        await _sendLock.WaitAsync();
        try { await WriteFrameAsync(frame); }
        finally { _sendLock.Release(); }
    }

    public ulong NextSeq => _sendSeq;

    private async Task SendEncryptedAsync(byte[] plain)
    {
        await _sendLock.WaitAsync();
        try
        {
            byte[] frame;
            if (OmitEph)
            {
                var nonce = RandomNumberGenerator.GetBytes(12);
                frame = new byte[12 + plain.Length + 16];
                nonce.CopyTo(frame, 0);
                using var aes = new AesGcm(_sessionKey, 16);
                aes.Encrypt(nonce, plain, frame.AsSpan(12, plain.Length),
                    frame.AsSpan(12 + plain.Length, 16));
            }
            else
            {
                frame = EncryptV1(plain, _sendSeq++);
            }
            LastEncryptedFrame = frame.ToArray();
            await WriteFrameAsync(frame);
        }
        finally { _sendLock.Release(); }
    }

    private byte[] Decrypt(byte[] frame)
    {
        if (OmitEph)
        {
            var legacyPlain = new byte[frame.Length - 12 - 16];
            using var legacyAes = new AesGcm(_sessionKey, 16);
            legacyAes.Decrypt(frame.AsSpan(0, 12), frame.AsSpan(12, legacyPlain.Length),
                frame.AsSpan(frame.Length - 16, 16), legacyPlain);
            return legacyPlain;
        }
        ulong seq = BinaryPrimitives.ReadUInt64BigEndian(frame.AsSpan(0, 8));
        byte kind = frame[8];
        var aad = new byte[10];
        aad[0] = 0x02;
        aad[1] = kind;
        BinaryPrimitives.WriteUInt64BigEndian(aad.AsSpan(2, 8), seq);
        var plain = new byte[frame.Length - 21 - 16];
        using var aes = new AesGcm(DirectionKey(0x02), 16);
        aes.Decrypt(frame.AsSpan(9, 12), frame.AsSpan(21, plain.Length),
            frame.AsSpan(frame.Length - 16, 16), plain, aad);
        if (plain.Length == 0 || plain[0] != kind)
            throw new CryptographicException("kind mismatch");
        if ((long)seq <= _recvHighest)
            throw new CryptographicException("replayed host seq");
        _recvHighest = (long)seq;
        return plain;
    }

    private async Task WriteFrameAsync(byte[] payload)
    {
        var header = new byte[4];
        BinaryPrimitives.WriteInt32BigEndian(header, payload.Length);
        await _stream!.WriteAsync(header);
        await _stream.WriteAsync(payload);
        await _stream.FlushAsync();
    }

    private async Task<byte[]?> ReadFrameAsync(int max, CancellationToken ct = default)
    {
        var header = new byte[4];
        int read = await ReadExactAsync(header, ct);
        if (read == 0) return null;
        if (read < 4) throw new IOException("closed in header");
        int len = BinaryPrimitives.ReadInt32BigEndian(header);
        if (len < 0 || len > max) throw new IOException("frame too large");
        var payload = new byte[len];
        read = await ReadExactAsync(payload, ct);
        if (read < len) throw new IOException("closed in payload");
        return payload;
    }

    private async Task<int> ReadExactAsync(byte[] buffer, CancellationToken ct)
    {
        int total = 0;
        while (total < buffer.Length)
        {
            int n = await _stream!.ReadAsync(buffer.AsMemory(total), ct);
            if (n == 0) break;
            total += n;
        }
        return total;
    }
}
