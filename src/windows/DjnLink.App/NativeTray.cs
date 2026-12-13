using System.IO;
using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Interop;

namespace DjnLink.App;

/// <summary>
/// Tray icon via Shell_NotifyIcon directly. This replaces the WinForms
/// NotifyIcon (the app's only WinForms use) so the whole Windows Forms
/// framework stays out of the single-file publish.
/// </summary>
internal sealed class NativeTray : IDisposable
{
    private const uint WM_TRAY = 0x8000 + 1; // WM_APP + 1
    private const uint NIM_ADD = 0x00000000;
    private const uint NIM_MODIFY = 0x00000001;
    private const uint NIM_DELETE = 0x00000002;
    private const uint NIF_MESSAGE = 0x00000001;
    private const uint NIF_ICON = 0x00000002;
    private const uint NIF_TIP = 0x00000004;
    private const uint NIF_INFO = 0x00000010;
    private const uint NIIF_INFO = 0x00000001;
    private const int WM_LBUTTONDBLCLK = 0x0203;
    private const int WM_RBUTTONUP = 0x0205;
    private const int WM_CONTEXTMENU = 0x007B;

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct NotifyIconData
    {
        public uint cbSize;
        public IntPtr hWnd;
        public uint uID;
        public uint uFlags;
        public uint uCallbackMessage;
        public IntPtr hIcon;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 128)] public string szTip;
        public uint dwState;
        public uint dwStateMask;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 256)] public string szInfo;
        public uint uTimeoutOrVersion;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 64)] public string szInfoTitle;
        public uint dwInfoFlags;
        public Guid guidItem;
        public IntPtr hBalloonIcon;
    }

    [DllImport("shell32.dll", CharSet = CharSet.Unicode)]
    private static extern bool Shell_NotifyIcon(uint dwMessage, ref NotifyIconData lpData);

    [DllImport("user32.dll")]
    private static extern IntPtr LoadIcon(IntPtr hInstance, IntPtr lpIconName);

    [DllImport("user32.dll", SetLastError = true)]
    private static extern IntPtr CreateIconFromResourceEx(byte[] presBits,
        uint dwResSize, bool fIcon, uint dwVer, int cxDesired, int cyDesired,
        uint flags);

    [DllImport("user32.dll")]
    private static extern bool DestroyIcon(IntPtr hIcon);

    [DllImport("user32.dll")]
    private static extern bool SetForegroundWindow(IntPtr hWnd);

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    private static extern uint RegisterWindowMessage(string lpString);

    private readonly Window _owner;
    private readonly IntPtr _hwnd;
    private readonly uint _taskbarCreated;
    private IntPtr _icon;
    private bool _iconOwned;
    private HwndSource? _source;
    private bool _added;
    private bool _disposed;

    public event Action? DoubleClicked;
    public event Action? ContextMenuRequested;

    public NativeTray(Window owner, string tooltip)
    {
        _owner = owner;
        _hwnd = new WindowInteropHelper(owner).EnsureHandle();
        _taskbarCreated = RegisterWindowMessage("TaskbarCreated");
        _source = HwndSource.FromHwnd(_hwnd);
        _source?.AddHook(WndProc);
        _icon = LoadAppIcon(out _iconOwned);
        var data = BaseData();
        data.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP;
        data.szTip = Truncate(tooltip, 127);
        // Explorer may not be ready at logon: keep the object so the
        // TaskbarCreated broadcast can retry instead of losing the tray
        // for the whole session.
        _added = Shell_NotifyIcon(NIM_ADD, ref data);
    }

    private NotifyIconData BaseData() => new()
    {
        cbSize = (uint)Marshal.SizeOf<NotifyIconData>(),
        hWnd = _hwnd,
        uID = 1,
        uCallbackMessage = WM_TRAY,
        hIcon = _icon,
        szTip = "",
        szInfo = "",
        szInfoTitle = "",
    };

    private static string Truncate(string s, int max) => s.Length > max ? s[..max] : s;

    private static IntPtr LoadAppIcon(out bool owned)
    {
        owned = false;
        try
        {
            using var stream = Application.GetResourceStream(
                new Uri("pack://application:,,,/app.ico"))?.Stream;
            if (stream is not null)
            {
                // Parse the ICO in memory: never write a predictable temp
                // path another process can pre-plant as a symlink.
                using var ms = new MemoryStream();
                stream.CopyTo(ms);
                byte[] ico = ms.ToArray();
                if (ico.Length >= 6)
                {
                    int count = BitConverter.ToUInt16(ico, 4);
                    int best = -1, bestScore = int.MaxValue;
                    for (int i = 0; i < count; i++)
                    {
                        int e = 6 + i * 16;
                        if (e + 16 > ico.Length) break;
                        int w = ico[e] == 0 ? 256 : ico[e];
                        int score = Math.Abs(w - 32);
                        if (score < bestScore) { bestScore = score; best = e; }
                    }
                    if (best >= 0)
                    {
                        uint size = BitConverter.ToUInt32(ico, best + 8);
                        uint offset = BitConverter.ToUInt32(ico, best + 12);
                        if (offset + size <= ico.Length && size > 0)
                        {
                            var bits = new byte[size];
                            Array.Copy(ico, offset, bits, 0, (int)size);
                            IntPtr icon = CreateIconFromResourceEx(bits, size,
                                true, 0x00030000, 32, 32, 0);
                            if (icon != IntPtr.Zero) { owned = true; return icon; }
                        }
                    }
                }
            }
        }
        catch { /* fall back below */ }
        return LoadIcon(IntPtr.Zero, (IntPtr)32512); // IDI_APPLICATION (shared)
    }

    public void ShowBalloon(string title, string body)
    {
        if (_disposed || !_added) return;
        var data = BaseData();
        data.uFlags = NIF_INFO;
        data.szInfoTitle = Truncate(title, 63);
        data.szInfo = Truncate(body, 255);
        data.dwInfoFlags = NIIF_INFO;
        Shell_NotifyIcon(NIM_MODIFY, ref data);
    }

    private IntPtr WndProc(IntPtr hwnd, int msg, IntPtr wParam, IntPtr lParam, ref bool handled)
    {
        if (_disposed) return IntPtr.Zero;
        if ((uint)msg == _taskbarCreated)
        {
            // Explorer (re)started: (re-)add the icon, including when the
            // first NIM_ADD raced Explorer startup at logon.
            var data = BaseData();
            data.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP;
            data.szTip = Truncate(_owner.Title, 127);
            _added = Shell_NotifyIcon(NIM_ADD, ref data);
            handled = true;
        }
        else if (msg == WM_TRAY && wParam == (IntPtr)1)
        {
            int mouse = (int)lParam;
            if (mouse == WM_LBUTTONDBLCLK) DoubleClicked?.Invoke();
            else if (mouse == WM_RBUTTONUP || mouse == WM_CONTEXTMENU)
            {
                SetForegroundWindow(_hwnd);
                ContextMenuRequested?.Invoke();
            }
            handled = true;
        }
        return IntPtr.Zero;
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        _source?.RemoveHook(WndProc);
        _source = null;
        if (_added)
        {
            var data = BaseData();
            Shell_NotifyIcon(NIM_DELETE, ref data);
            _added = false;
        }
        if (_icon != IntPtr.Zero && _iconOwned) DestroyIcon(_icon);
        _icon = IntPtr.Zero;
    }
}
