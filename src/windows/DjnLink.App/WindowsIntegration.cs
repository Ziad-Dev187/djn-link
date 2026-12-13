using System.IO;
using System.IO.Pipes;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Runtime.InteropServices;
using DjnLink.Core;
using Microsoft.Win32;
using Windows.Media.Control;

namespace DjnLink.App;

/// <summary>
/// PC now-playing via the Windows media session (GSMTC) — the same source
/// the Windows volume flyout uses. No fake state: if no session exists we
/// report nothing.
/// </summary>
public static class PcMedia
{
    private static GlobalSystemMediaTransportControlsSessionManager? _manager;

    private static async Task<GlobalSystemMediaTransportControlsSession?> SessionAsync()
    {
        _manager ??= await GlobalSystemMediaTransportControlsSessionManager.RequestAsync();
        return _manager.GetCurrentSession();
    }

    public static async Task<MediaState?> GetStateAsync()
    {
        try
        {
            var session = await SessionAsync();
            if (session is null) return null;
            var props = await session.TryGetMediaPropertiesAsync();
            var playback = session.GetPlaybackInfo();
            var timeline = session.GetTimelineProperties();
            string title = props?.Title ?? "";
            if (string.IsNullOrWhiteSpace(title)) return null;
            return new MediaState(
                title, props?.Artist ?? "", session.SourceAppUserModelId ?? "",
                playback?.PlaybackStatus ==
                    GlobalSystemMediaTransportControlsSessionPlaybackStatus.Playing,
                (long)(timeline?.Position.TotalMilliseconds ?? 0),
                (long)(timeline?.EndTime.TotalMilliseconds ?? 0));
        }
        catch { return null; }
    }

    /// <summary>Apply a media_control action from the phone to the PC.</summary>
    public static async Task ControlAsync(string action)
    {
        try
        {
            var session = await SessionAsync();
            switch (action)
            {
                case "play_pause":
                    if (session is not null) await session.TryTogglePlayPauseAsync();
                    else MediaKeys.Press(MediaKeys.PlayPause);
                    break;
                case "next":
                    if (session is not null) await session.TrySkipNextAsync();
                    else MediaKeys.Press(MediaKeys.NextTrack);
                    break;
                case "previous":
                    if (session is not null) await session.TrySkipPreviousAsync();
                    else MediaKeys.Press(MediaKeys.PrevTrack);
                    break;
                case "volume_up": MediaKeys.Press(MediaKeys.VolumeUp); break;
                case "volume_down": MediaKeys.Press(MediaKeys.VolumeDown); break;
                case "mute": MediaKeys.Press(MediaKeys.VolumeMute); break;
            }
        }
        catch { /* media control is best-effort */ }
    }
}

/// <summary>Hardware media/volume keys via keybd_event.</summary>
public static class MediaKeys
{
    public const byte PlayPause = 0xB3;
    public const byte NextTrack = 0xB0;
    public const byte PrevTrack = 0xB1;
    public const byte VolumeMute = 0xAD;
    public const byte VolumeDown = 0xAE;
    public const byte VolumeUp = 0xAF;

    [DllImport("user32.dll")]
    private static extern void keybd_event(byte vk, byte scan, uint flags, IntPtr extra);

    public static void Press(byte vk)
    {
        keybd_event(vk, 0, 0, IntPtr.Zero);
        keybd_event(vk, 0, 2 /* KEYEVENTF_KEYUP */, IntPtr.Zero);
    }
}

/// <summary>
/// Executes validated remote_input via SendInput. Input reaches here only
/// from paired devices and after RemoteInputGate validation/rate-limiting
/// in Core; the settings toggle can disable it entirely.
/// </summary>
public static class RemoteInputExecutor
{
    [StructLayout(LayoutKind.Sequential)]
    private struct MouseInput
    {
        public int Dx, Dy;
        public uint MouseData, Flags, Time;
        public IntPtr ExtraInfo;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct KeyInput
    {
        public ushort Vk, Scan;
        public uint Flags, Time;
        public IntPtr ExtraInfo;
    }

    [StructLayout(LayoutKind.Explicit)]
    private struct InputUnion
    {
        [FieldOffset(0)] public MouseInput Mouse;
        [FieldOffset(0)] public KeyInput Key;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct Input
    {
        public uint Type;
        public InputUnion Union;
    }

    [DllImport("user32.dll", SetLastError = true)]
    private static extern uint SendInput(uint count, Input[] inputs, int size);

    private const uint InputMouse = 0, InputKeyboard = 1;
    private const uint MouseMove = 0x0001, MouseWheel = 0x0800;
    private const uint LeftDown = 0x0002, LeftUp = 0x0004;
    private const uint RightDown = 0x0008, RightUp = 0x0010;
    private const uint MiddleDown = 0x0020, MiddleUp = 0x0040;
    private const uint KeyUp = 0x0002, KeyUnicode = 0x0004;

    public static void Execute(RemoteInput input)
    {
        switch (input.Kind)
        {
            case "move":
                Send(Mouse(input.Dx, input.Dy, 0, MouseMove));
                break;
            case "click":
            {
                var (down, up) = input.Button switch
                {
                    "right" => (RightDown, RightUp),
                    "middle" => (MiddleDown, MiddleUp),
                    _ => (LeftDown, LeftUp),
                };
                Send(Mouse(0, 0, 0, down), Mouse(0, 0, 0, up));
                break;
            }
            case "scroll":
            {
                // Phone sends wheel notches (small ints) or raw deltas.
                long dy = input.Dy;
                int delta = (int)Math.Clamp(Math.Abs(dy) <= 10 ? dy * 120 : dy,
                    -100_000, 100_000);
                Send(Mouse(0, 0, unchecked((uint)delta), MouseWheel));
                break;
            }
            case "key":
                SendKeyCombo(input.Key);
                break;
            case "text":
                foreach (char c in input.Body)
                {
                    if (c == '\n') { SendKeyCombo("enter"); continue; }
                    Send(Key(0, c, KeyUnicode), Key(0, c, KeyUnicode | KeyUp));
                }
                break;
        }
    }

    private static Input Mouse(int dx, int dy, uint data, uint flags) => new()
    {
        Type = InputMouse,
        Union = new InputUnion
        {
            Mouse = new MouseInput { Dx = dx, Dy = dy, MouseData = data, Flags = flags },
        },
    };

    private static Input Key(ushort vk, ushort scan, uint flags) => new()
    {
        Type = InputKeyboard,
        Union = new InputUnion
        {
            Key = new KeyInput { Vk = vk, Scan = scan, Flags = flags },
        },
    };

    private static void Send(params Input[] inputs) =>
        SendInput((uint)inputs.Length, inputs, Marshal.SizeOf<Input>());

    private static void SendKeyCombo(string combo)
    {
        var parts = combo.ToLowerInvariant().Split('+', StringSplitOptions.RemoveEmptyEntries);
        var vks = new List<ushort>();
        foreach (var part in parts)
        {
            ushort vk = part switch
            {
                "ctrl" or "control" => 0x11,
                "alt" => 0x12,
                "shift" => 0x10,
                // No Win/Meta mapping: Win+L must never be injectable.
                "enter" or "return" => 0x0D,
                "esc" or "escape" => 0x1B,
                "tab" => 0x09,
                "space" => 0x20,
                "backspace" => 0x08,
                "delete" or "del" => 0x2E,
                "left" => 0x25, "up" => 0x26, "right" => 0x27, "down" => 0x28,
                "home" => 0x24, "end" => 0x23,
                "pageup" => 0x21, "pagedown" => 0x22,
                _ when part.Length == 1 && char.IsLetterOrDigit(part[0]) =>
                    (ushort)char.ToUpperInvariant(part[0]),
                _ when part.Length >= 2 && part[0] == 'f' &&
                       int.TryParse(part[1..], out int fn) && fn is >= 1 and <= 12 =>
                    (ushort)(0x70 + fn - 1),
                _ => 0,
            };
            if (vk == 0) return; // unknown key: do nothing rather than guess
            vks.Add(vk);
        }
        foreach (var vk in vks) Send(Key(vk, 0, 0));
        for (int i = vks.Count - 1; i >= 0; i--) Send(Key(vks[i], 0, KeyUp));
    }
}

/// <summary>Explorer right-click verb «ابعت بدجن لينك» (HKCU, files only).</summary>
public static class ExplorerMenu
{
    private const string KeyPath = @"Software\Classes\*\shell\DjnLinkSend";

    /// <summary>Registered only when the verb exists AND its command
    /// points at THIS exe. Key-existence alone was fake success: after
    /// moving/updating the exe the menu item silently did nothing.</summary>
    public static bool IsRegistered()
    {
        try
        {
            using var key = Registry.CurrentUser.OpenSubKey(KeyPath + @"\command");
            string? command = key?.GetValue("") as string;
            if (string.IsNullOrWhiteSpace(command)) return false;
            string? exe = Environment.ProcessPath;
            return exe is not null &&
                   string.Equals(command.Trim(), $"\"{exe}\" --send \"%1\"",
                       StringComparison.OrdinalIgnoreCase);
        }
        catch { return false; }
    }

    public static void Register()
    {
        string exe = Environment.ProcessPath
            ?? throw new InvalidOperationException("Cannot locate the app executable");
        using var key = Registry.CurrentUser.CreateSubKey(KeyPath);
        key.SetValue("", "ابعت بدجن لينك");
        key.SetValue("Icon", $"\"{exe}\"");
        using var command = key.CreateSubKey("command");
        command.SetValue("", $"\"{exe}\" --send \"%1\"");
    }

    public static void Unregister() =>
        Registry.CurrentUser.DeleteSubKeyTree(KeyPath, throwOnMissingSubKey: false);
}

/// <summary>
/// Single-instance file forwarding: a second launch (Explorer verb) sends
/// the file path to the running instance over a named pipe and exits.
/// </summary>
public static class SendPipe
{
    // Per-user pipe name: a fixed global name lets another local user
    // squat it first and harvest forwarded paths / swallow sends.
    private static string PipeName
    {
        get
        {
            string sid = WindowsIdentity.GetCurrent().User?.Value
                         ?? Environment.UserName;
            return "DjnLink.SendPipe.v1." + Convert.ToHexString(
                System.Security.Cryptography.SHA256.HashData(
                    System.Text.Encoding.UTF8.GetBytes(sid)))[..16];
        }
    }

    [DllImport("kernel32.dll")]
    private static extern bool GetNamedPipeServerProcessId(
        IntPtr pipe, out uint serverProcessId);

    public static void StartServer(Action<string> onPath, CancellationToken ct)
    {
        _ = Task.Run(async () =>
        {
            while (!ct.IsCancellationRequested)
            {
                try
                {
                    var security = new PipeSecurity();
                    security.AddAccessRule(new PipeAccessRule(
                        WindowsIdentity.GetCurrent().User!,
                        PipeAccessRights.ReadWrite | PipeAccessRights.CreateNewInstance,
                        AccessControlType.Allow));
                    var server = NamedPipeServerStreamAcl.Create(PipeName,
                        PipeDirection.In, 4, PipeTransmissionMode.Byte,
                        PipeOptions.Asynchronous, 4096, 4096, security);
                    await server.WaitForConnectionAsync(ct);
                    // Handle concurrently: one silent client must not block
                    // legitimate forwards. Loop creates the next instance.
                    _ = HandlePipeClientAsync(server, onPath, ct);
                    continue;
                }
                catch (OperationCanceledException) { return; }
                catch { await Task.Delay(500, ct); }
            }
        }, ct);
    }

    private static async Task HandlePipeClientAsync(
        NamedPipeServerStream server, Action<string> onPath,
        CancellationToken ct)
    {
        using (server)
        {
            try
            {
                    using var readCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
                    readCts.CancelAfter(TimeSpan.FromSeconds(5));
                    var buffer = new byte[4096];
                    int total = 0;
                    while (total < buffer.Length)
                    {
                        int n = await server.ReadAsync(
                            buffer.AsMemory(total, buffer.Length - total), readCts.Token);
                        if (n == 0) break;
                        total += n;
                        if (Array.IndexOf(buffer, (byte)'\n', 0, total) >= 0) break;
                    }
                    bool terminated = Array.IndexOf(buffer, (byte)'\n', 0, total) >= 0;
                    if (!terminated && total >= buffer.Length) return; // over-long: reject, never truncate
                    string line = System.Text.Encoding.UTF8.GetString(buffer, 0, total)
                        .Split('\n')[0].TrimEnd('\r');
                    // Reject UNC/device paths before any filesystem touch:
                    // File.Exists on \\attacker\share leaks NetNTLMv2.
                    bool networkPath = line.StartsWith("\\\\") ||
                                       line.StartsWith("//") ||
                                       line.StartsWith("/\\") ||
                                       line.StartsWith("\\/");
                    if (line.Length is > 0 and <= 4096 &&
                        (line == ShowMessage || !networkPath))
                        onPath(line);
            }
            catch { /* one bad pipe client never kills the server */ }
        }
    }

    /// <summary>Magic pipe line: bring the running instance's window front.</summary>
    public const string ShowMessage = "__SHOW__";

    /// <returns>true if a running instance accepted the show request.</returns>
    public static bool TryShow() => TryForward(ShowMessage);

    /// <returns>true if a running instance accepted the path.</returns>
    public static bool TryForward(string path)
    {
        try
        {
            using var client = new NamedPipeClientStream(".", PipeName, PipeDirection.Out);
            client.Connect(3000);
            // Authenticate the server: it must be this same exe, not a
            // squatter harvesting forwarded paths.
            if (!GetNamedPipeServerProcessId(
                    client.SafePipeHandle.DangerousGetHandle(), out uint pid))
                return false;
            using (var serverProc = System.Diagnostics.Process.GetProcessById((int)pid))
            {
                string? serverExe = null;
                try { serverExe = serverProc.MainModule?.FileName; } catch { }
                if (serverExe is null || Environment.ProcessPath is null ||
                    !string.Equals(Path.GetFullPath(serverExe),
                        Path.GetFullPath(Environment.ProcessPath),
                        StringComparison.OrdinalIgnoreCase))
                    return false;
            }
            using var writer = new StreamWriter(client) { AutoFlush = true };
            writer.WriteLine(path);
            return true;
        }
        catch { return false; }
    }
}

/// <summary>
/// Dedicated remote-input executor thread (v0.4 disconnect fix). Touchpad
/// events arrive at up to ~100/s; running SendInput on the WPF dispatcher
/// flooded the UI thread and made the app look hung/dead. Events now queue
/// here, consecutive moves/scrolls coalesce, and the queue is bounded so a
/// flood drops stale motion instead of growing without limit.
/// </summary>
public sealed class RemoteInputQueue : IDisposable
{
    private readonly object _lock = new();
    private readonly LinkedList<RemoteInput> _queue = new();
    private readonly AutoResetEvent _signal = new(false);
    private readonly Thread _thread;
    private volatile bool _running = true;
    private const int MaxQueued = 512;
    public long Dropped { get; private set; }
    public long Coalesced { get; private set; }

    public RemoteInputQueue()
    {
        _thread = new Thread(Run) { IsBackground = true, Name = "DjnLink.RemoteInput" };
        _thread.Start();
    }

    public void Enqueue(RemoteInput input)
    {
        lock (_lock)
        {
            // Coalesce into the tail when it is the same motion kind: the
            // cursor only cares about the summed delta, not every sample.
            if (_queue.Last is { } last && last.Value.Kind == input.Kind &&
                input.Kind is "move" or "scroll")
            {
                var v = last.Value;
                last.Value = v with
                {
                    Dx = Math.Clamp(v.Dx + input.Dx, -4000, 4000),
                    Dy = Math.Clamp(v.Dy + input.Dy, -4000, 4000),
                };
                Coalesced++;
            }
            else
            {
                _queue.AddLast(input);
                while (_queue.Count > MaxQueued)
                {
                    // Drop the oldest motion first; clicks/keys are precious.
                    var node = _queue.First;
                    while (node is not null && node.Value.Kind is not ("move" or "scroll"))
                        node = node.Next;
                    _queue.Remove(node ?? _queue.First!);
                    Dropped++;
                }
            }
        }
        _signal.Set();
    }

    private void Run()
    {
        while (_running)
        {
            _signal.WaitOne(250);
            while (true)
            {
                RemoteInput? next = null;
                lock (_lock)
                {
                    if (_queue.First is { } first)
                    {
                        next = first.Value;
                        _queue.RemoveFirst();
                    }
                }
                if (next is null) break;
                try { RemoteInputExecutor.Execute(next); }
                catch { /* one bad input event must never kill the queue */ }
            }
        }
    }

    public void Dispose()
    {
        _running = false;
        _signal.Set();
    }
}

/// <summary>
/// Windows Firewall rules for Djn Link (private profile only): TCP 47232
/// for sessions, UDP 47231 for discovery. Detection and creation go through
/// netsh; creation tries unelevated first, then one elevated prompt.
/// </summary>
public static class FirewallManager
{
    public const string TcpRuleName = "Djn Link TCP 47232";
    public const string UdpRuleName = "Djn Link UDP 47231";

    private static string ExePath => Environment.ProcessPath ?? "";
    private static string AddTcp =>
        $"advfirewall firewall add rule name=\"{TcpRuleName}\" dir=in action=allow " +
        $"protocol=TCP localport={Protocol.TcpPort} profile=private remoteip=localsubnet edge=no program=\"{ExePath}\"";
    private static string AddUdp =>
        $"advfirewall firewall add rule name=\"{UdpRuleName}\" dir=in action=allow " +
        $"protocol=UDP localport={Protocol.DiscoveryPort} profile=private remoteip=localsubnet edge=no program=\"{ExePath}\"";
    private static string DeleteTcp =>
        $"advfirewall firewall delete rule name=\"{TcpRuleName}\"";
    private static string DeleteUdp =>
        $"advfirewall firewall delete rule name=\"{UdpRuleName}\"";

    /// <summary>True only when both named rules exist, are enabled, allow
    /// inbound, and cover the private profile.</summary>
    public static bool RulesReady()
    {
        return RuleReady(TcpRuleName, "TCP", Protocol.TcpPort)
               && RuleReady(UdpRuleName, "UDP", Protocol.DiscoveryPort);
    }

    private static bool RuleReady(string name, string protocol, int port)
    {
        // Locale-independent source first: netsh labels are localized
        // (enabled:/yes/in/allow differ per Windows language), which made
        // ready rules read as missing on non-English Windows. The
        // FirewallPolicy registry values are pipe-delimited key=value
        // pairs in every locale.
        // Registry only, strict shape. The old netsh substring fallback
        // accepted any-program/public-profile same-named rules as ready.
        return RuleReadyFromRegistry(name, protocol, port);
    }

    private static bool RuleReadyFromRegistry(string name, string protocol, int port)
    {
        try
        {
            using var key = Microsoft.Win32.Registry.LocalMachine.OpenSubKey(
                @"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules");
            if (key is null) return false;
            string protoNumber = protocol == "TCP" ? "6" : "17";
            bool foundExact = false;
            foreach (string valueName in key.GetValueNames())
            {
                if (key.GetValue(valueName) is not string raw) continue;
                var fields = new Dictionary<string, string>(
                    StringComparer.OrdinalIgnoreCase);
                foreach (string part in raw.Split('|'))
                {
                    int eq = part.IndexOf('=');
                    if (eq > 0) fields[part[..eq]] = part[(eq + 1)..];
                }
                if (!fields.TryGetValue("Name", out string? ruleName) ||
                    !string.Equals(ruleName, name, StringComparison.OrdinalIgnoreCase))
                    continue;
                bool active = fields.TryGetValue("Active", out string? a) &&
                              a.Equals("TRUE", StringComparison.OrdinalIgnoreCase);
                bool allow = fields.TryGetValue("Action", out string? act) &&
                             act.Equals("Allow", StringComparison.OrdinalIgnoreCase);
                bool inbound = fields.TryGetValue("Dir", out string? dir) &&
                               dir.Equals("In", StringComparison.OrdinalIgnoreCase);
                bool proto = fields.TryGetValue("Protocol", out string? pr) &&
                             (pr == protoNumber ||
                              pr.Equals(protocol, StringComparison.OrdinalIgnoreCase));
                bool portOk = fields.TryGetValue("LPort", out string? lp) &&
                              lp.Split(',').Contains(port.ToString());
                // Exactly Private: missing/All means Public too.
                bool profile = fields.TryGetValue("Profile", out string? prof) &&
                               prof.Equals("Private", StringComparison.OrdinalIgnoreCase);
                bool hasRa4 = fields.TryGetValue("RA4", out string? ra4);
                bool hasRa6 = fields.TryGetValue("RA6", out string? ra6);
                bool remoteOk = (hasRa4 || hasRa6) &&
                                (!hasRa4 || ra4!.Equals("LocalSubnet", StringComparison.OrdinalIgnoreCase)) &&
                                (!hasRa6 || ra6!.Equals("LocalSubnet", StringComparison.OrdinalIgnoreCase));
                bool edgeOk = !fields.TryGetValue("Edge", out string? edge) ||
                              edge.Equals("FALSE", StringComparison.OrdinalIgnoreCase);
                bool program = fields.TryGetValue("App", out string? app) &&
                               string.Equals(app, ExePath,
                                   StringComparison.OrdinalIgnoreCase);
                if (active && allow && inbound && proto && portOk && profile &&
                    program && remoteOk && edgeOk)
                    foundExact = true;
                else
                    // A same-named broad/mismatched rule coexists: not
                    // ready; EnsureRules deletes and recreates scoped.
                    return false;
            }
            return foundExact;
        }
        catch { return false; }
    }

    /// <summary>True when a same-named rule belongs to a different program
    /// (admin-created or another app). Deleting by name would destroy it,
    /// so EnsureRules refuses instead. Absent App = legacy port-only rule
    /// from an old Djn Link, safe to replace.</summary>
    private static bool ForeignSameNameRuleExists()
    {
        try
        {
            using var key = Microsoft.Win32.Registry.LocalMachine.OpenSubKey(
                @"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules");
            if (key is null) return false;
            foreach (string valueName in key.GetValueNames())
            {
                if (key.GetValue(valueName) is not string raw) continue;
                string? ruleName = null, app = null;
                foreach (string part in raw.Split('|'))
                {
                    int eq = part.IndexOf('=');
                    if (eq <= 0) continue;
                    string k = part[..eq], v = part[(eq + 1)..];
                    if (k.Equals("Name", StringComparison.OrdinalIgnoreCase)) ruleName = v;
                    else if (k.Equals("App", StringComparison.OrdinalIgnoreCase)) app = v;
                }
                if (ruleName is not null &&
                    (ruleName.Equals(TcpRuleName, StringComparison.OrdinalIgnoreCase) ||
                     ruleName.Equals(UdpRuleName, StringComparison.OrdinalIgnoreCase)) &&
                    !string.IsNullOrWhiteSpace(app) &&
                    !app.Equals(ExePath, StringComparison.OrdinalIgnoreCase))
                    return true;
            }
            return false;
        }
        catch { return true; } // unreadable: never delete blind
    }

    /// <summary>Creates both rules. Returns (ok, honest Arabic/English detail).</summary>
    public static (bool Ok, string Detail) EnsureRules()
    {
        if (RulesReady()) return (true, "already");
        if (ForeignSameNameRuleExists())
            return (false, "a same-named firewall rule belongs to another program; " +
                           "remove or rename it in Windows Firewall first");
        // Unelevated first: succeeds when the user is already admin.
        // Delete same-named legacy port-only rules first so the scoped
        // rules replace them instead of accumulating broad allows.
        RunNetsh(DeleteTcp, out _);
        RunNetsh(DeleteUdp, out _);
        RunNetsh(AddTcp, out _);
        RunNetsh(AddUdp, out _);
        if (RulesReady()) return (true, "created");
        // One elevation prompt: re-launch ourselves elevated; that mode
        // only runs absolute-path netsh for these two scoped rules.
        try
        {
            var psi = new System.Diagnostics.ProcessStartInfo
            {
                FileName = ExePath,
                Arguments = "--ensure-firewall",
                UseShellExecute = true,
                Verb = "runas",
                WindowStyle = System.Diagnostics.ProcessWindowStyle.Hidden,
                WorkingDirectory = Environment.GetFolderPath(
                    Environment.SpecialFolder.System),
            };
            using var proc = System.Diagnostics.Process.Start(psi);
            if (proc is null) return (false, "elevation did not start");
            if (!proc.WaitForExit(60_000))
            {
                try { proc.Kill(entireProcessTree: true); } catch { }
                return (false, "firewall helper timed out");
            }
        }
        catch (Exception ex)
        {
            // User declined the UAC prompt, or policy blocks elevation.
            return (false, ex.Message);
        }
        return RulesReady()
            ? (true, "created-elevated")
            : (false, "rules still missing after elevation");
    }

    public static bool EnsureRulesElevated()
    {
        if (ForeignSameNameRuleExists()) return false;
        RunNetsh(DeleteTcp, out _);
        RunNetsh(DeleteUdp, out _);
        RunNetsh(AddTcp, out _);
        RunNetsh(AddUdp, out _);
        return RulesReady();
    }

    private static string RunNetsh(string arguments, out int exitCode)
    {
        exitCode = -1;
        try
        {
            var psi = new System.Diagnostics.ProcessStartInfo
            {
                FileName = Path.Combine(
                    Environment.GetFolderPath(Environment.SpecialFolder.System),
                    "netsh.exe"),
                Arguments = arguments,
                UseShellExecute = false,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                CreateNoWindow = true,
                WorkingDirectory = Environment.GetFolderPath(
                    Environment.SpecialFolder.System),
            };
            using var proc = System.Diagnostics.Process.Start(psi);
            if (proc is null) return "";
            var outputTask = proc.StandardOutput.ReadToEndAsync();
            var errorTask = proc.StandardError.ReadToEndAsync();
            if (!proc.WaitForExit(15_000))
            {
                try { proc.Kill(entireProcessTree: true); } catch { }
                return "";
            }
            exitCode = proc.ExitCode;
            return outputTask.GetAwaiter().GetResult() +
                   errorTask.GetAwaiter().GetResult();
        }
        catch { return ""; }
    }
}
