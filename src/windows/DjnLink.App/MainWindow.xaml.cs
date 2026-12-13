using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Runtime.InteropServices;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Data;
using System.Windows.Interop;
using System.Windows.Media.Imaging;
using System.Windows.Threading;
using DjnLink.Core;
using Microsoft.Win32;
using QRCoder;
using Button = System.Windows.Controls.Button;
using MessageBox = System.Windows.MessageBox;
using Clipboard = System.Windows.Clipboard;
using OpenFileDialog = Microsoft.Win32.OpenFileDialog;
using DataFormats = System.Windows.DataFormats;
using DragDropEffects = System.Windows.DragDropEffects;

namespace DjnLink.App;

public partial class MainWindow : Window, ILinkApprovals
{
    private readonly AppSettings _settings;
    private readonly FileIdentityStore _identityStore;
    private readonly DeviceIdentity _identity;
    private readonly TrustedStore _trusted;
    private readonly LinkHost _host;
    private readonly ObservableCollection<DeviceVm> _discovered = new();
    private readonly ObservableCollection<DeviceVm> _peers = new();
    private readonly ObservableCollection<DeviceVm> _trustedVms = new();
    private readonly ObservableCollection<ClipVm> _clips = new();
    private readonly ObservableCollection<TransferVm> _transfers = new();
    private readonly ObservableCollection<ReceivedVm> _received = new();
    private readonly ObservableCollection<string> _log = new();
    private NativeTray? _trayIcon;
    private bool _exiting;
    private string? _lastClipboardSent;
    private string? _lastClipboardReceived;
    private readonly List<string> _startupWarnings = new();
    private PeerInfo? _pairingPeer;
    private readonly DispatcherTimer _pairingTimer =
        new() { Interval = TimeSpan.FromSeconds(125) };
    private readonly Dictionary<string, Task<bool>> _pairingDialogs = new();
    private DateTimeOffset _lastLinkPromptAt = DateTimeOffset.MinValue;
    private readonly SemaphoreSlim _approvalGate = new(1, 1);
    // Consent integrity: remote input is suspended while any approval
    // dialog is open (+1s after), so a trusted phone cannot click its
    // own file/camera/pairing approval.
    internal volatile bool _approvalOpen;
    internal DateTimeOffset _approvalClosedAt = DateTimeOffset.MinValue;
    private DateTimeOffset _lastRingAt = DateTimeOffset.MinValue;
    private bool _pipeConfirmOpen;
    private DateTimeOffset _lastPipeConfirmAt = DateTimeOffset.MinValue;
    private readonly Dictionary<string, DateTimeOffset> _progressUiAt = new();

    public MainWindow(List<string>? initialSendPaths = null)
    {
        InitializeComponent();
        FitToWorkArea();
        _settings = AppSettings.Load();
        L10n.Arabic = _settings.Arabic;
        Directory.CreateDirectory(AppSettings.DataDir);
        _identityStore = new FileIdentityStore(
            Path.Combine(AppSettings.DataDir, "identity.json"), Dpapi.Protect, Dpapi.Unprotect);
        try
        {
            _identity = _identityStore.LoadOrCreate(_settings.DeviceName);
        }
        catch (Exception ex)
        {
            // DPAPI/identity failure must not kill startup silently: log it,
            // fall back to a recovery identity (re-pairing may be needed),
            // and tell the user once the window is up.
            CrashLog.Write("Identity.LoadOrCreate", ex);
            _startupWarnings.Add(ex.Message);
            // Never fall back to a plaintext private key. Quarantine the
            // unreadable identity and create a fresh DPAPI-protected one
            // (re-pairing may be needed).
            try
            {
                string identityPath = Path.Combine(AppSettings.DataDir, "identity.json");
                if (File.Exists(identityPath))
                    File.Move(identityPath,
                        identityPath + ".corrupt-" + DateTime.Now.ToString("yyyyMMddHHmmss"),
                        overwrite: true);
            }
            catch { }
            _identity = _identityStore.LoadOrCreate(_settings.DeviceName);
        }
        _trusted = new TrustedStore(Path.Combine(AppSettings.DataDir, "trusted.json"));
        // Desktop\Djn Link (+ Photos/Scans/Sync) created automatically at
        // startup; failure is surfaced, never silent.
        try
        {
            StoragePaths.EnsureReceiveTree(_settings.ReceiveFolder, SyncFolder);
        }
        catch (Exception ex)
        {
            CrashLog.Write("ReceiveTree.Create", ex);
            _startupWarnings.Add(L10n.F("folder_not_writable",
                _settings.ReceiveFolder, ex.Message));
        }
        _host = new LinkHost(_identity, _trusted, new LinkHostOptions
        {
            Platform = "windows",
            ReceiveFolder = _settings.ReceiveFolder,
            SizeCapBytes = (long)(_settings.SizeCapGb * 1024 * 1024 * 1024),
            SyncFolder = SyncFolder,
            RemoteInputEnabled = _settings.RemoteInputEnabled,
        }, this);

        DiscoveredList.ItemsSource = _discovered;
        PeersList.ItemsSource = _peers;
        TrustedList.ItemsSource = _trustedVms;
        ClipList.ItemsSource = _clips;
        TransfersList.ItemsSource = _transfers;
        ReceivedList.ItemsSource = _received;
        LogList.ItemsSource = _log;
        CollectionViewSource.GetDefaultView(_clips).Filter = o =>
            o is ClipVm c && (string.IsNullOrWhiteSpace(ClipSearchBox.Text) ||
                              c.Body.Contains(ClipSearchBox.Text, StringComparison.OrdinalIgnoreCase));

        DeviceNameBox.Text = _identity.Name;
        ReceiveFolderBox.Text = _settings.ReceiveFolder;
        SizeCapBox.Text = _settings.SizeCapGb.ToString("0.##");
        StartWindowsCheck.IsChecked = _settings.StartWithWindows;
        ClipSyncCheck.IsChecked = _settings.ClipboardSync;

        WireHostEvents();
        WireV2Events();
        WireV3Events();
        InitV2(initialSendPaths);
        InitV3();
        InitPcCamera();
        WireTransferCancelEvents();
        _pairingTimer.Tick += (_, _) =>
        {
            _pairingTimer.Stop();
            if (_pairingPeer is not null && !_pairingPeer.IsTrusted)
            {
                PairingBannerText.Text = L10n.T("pairing_timeout");
                PairingBanner.Visibility = Visibility.Visible;
                PairingRetryButton.Visibility = Visibility.Visible;
                StatusText.Text = L10n.T("pairing_timeout");
                Log("⚠️ " + L10n.T("pairing_timeout"));
            }
        };
        InitUpdate();
        LoadShelf();
        ApplyLanguage();
        InitActivation();
        RefreshTrusted();
        try { RefreshPairingQr(); }
        catch (Exception ex) { CrashLog.Write("RefreshPairingQr", ex); }
        try { SetupTrayIcon(); }
        catch (Exception ex) { CrashLog.Write("SetupTrayIcon", ex); _startupWarnings.Add(ex.Message); }
        Loaded += (_, _) =>
        {
            try { SetupClipboardListener(); }
            catch (Exception ex) { CrashLog.Write("SetupClipboardListener", ex); }
            if (_startupWarnings.Count > 0)
            {
                Log("⚠️ " + string.Join(" / ", _startupWarnings));
                Balloon(L10n.T("app_title"),
                    "حصلت مشكلة صغيرة أثناء التشغيل واتسجلت في crash.log — التطبيق شغال.");
            }
            try
            {
                _host.Start();
                Log(L10n.T("status_listening"));
            }
            catch (Exception ex)
            {
                ShowError(L10n.F("err_connect", ex.Message));
            }
            RefreshStatus();
            RefreshActivation(forceFirewallCheck: true);
            TryAutoConnectTrusted();
            if (!_settings.ReceiveFolderMigratedNoticeShown)
            {
                _settings.ReceiveFolderMigratedNoticeShown = true;
                _settings.Save();
                Log("📁 " + L10n.F("receive_folder_migrated", _settings.ReceiveFolder));
                Balloon(L10n.T("app_title"),
                    L10n.F("receive_folder_migrated", _settings.ReceiveFolder));
            }
        };
        Closing += OnClosing;
        KeyDown += (_, e) =>
        {
            if (e.Key != System.Windows.Input.Key.Escape) return;
            if (_arrivalToast is not null) { CloseArrivalToast(); e.Handled = true; }
            else if (ActivationPanel.Visibility == Visibility.Visible &&
                     MainTabs.SelectedItem == SettingsTab)
            {
                ActivationClose_Click(this, new RoutedEventArgs());
                e.Handled = true;
            }
        };
    }

    // ------------------------------------------------------------ host events


    /// <summary>Never open bigger than the usable screen: on a 1366x768
    /// laptop (or 125-150% DPI scaling) the old 1080x740 default ran
    /// under the taskbar and tab content clipped with no way to reach
    /// it. WorkArea is in DIPs, so this is DPI-correct; mins shrink too
    /// so the window can always be made to fit.</summary>
    private bool _fittingToWorkArea;
    private void FitToWorkArea()
    {
        // Idempotent + reentrancy-guarded: setting Width/Height/Min*
        // raises layout/size events, and this must never chase itself.
        if (_fittingToWorkArea) return;
        _fittingToWorkArea = true;
        try
        {
        var area = SystemParameters.WorkArea;
        MinWidth = Math.Min(MinWidth, Math.Max(640, area.Width - 16));
        MinHeight = Math.Min(MinHeight, Math.Max(440, area.Height - 16));
        double w = Math.Clamp(Width, MinWidth, Math.Max(MinWidth, area.Width - 16));
        double h = Math.Clamp(Height, MinHeight, Math.Max(MinHeight, area.Height - 16));
        if (Math.Abs(Width - w) > 0.5) Width = w;
        if (Math.Abs(Height - h) > 0.5) Height = h;
        }
        finally { _fittingToWorkArea = false; }
    }

    private void WireHostEvents()
    {
        _host.Discovery.DevicesChanged += devices => Ui(() => HandleDiscoveredDevices(devices));
        _host.PeerConnected += peer => Ui(() =>
        {
            RefreshPeers(); RefreshStatus(); Log($"🔗 {peer.Name}");
            if (peer.IsLegacySession)
            {
                string warning =
                    $"⚠️ {peer.Name} شغال بنسخة قديمة من غير تشفير جلسة متجدد. حدّث التطبيق على الجهاز التاني.";
                Log(warning);
                Balloon(L10n.T("app_title"), warning);
            }
            HandleDiscoveredDevices(_lastDiscovered);
            if (!peer.IsTrusted)
                ShowPairingProgress(peer,
                    L10n.F("pairing_waiting_local", peer.Name, peer.Sas));
        });
        _host.PeerDisconnected += peer => Ui(() =>
        {
            RefreshPeers(); RefreshStatus(); Log($"⛓️‍💥 {peer.Name}");
            NotePeerDisconnected(peer.DeviceId);
            HandleDiscoveredDevices(_lastDiscovered);
        });
        _host.PairingCompleted += (peer, ok, reason) => Ui(() =>
        {
            RefreshPeers(); RefreshTrusted(); RefreshStatus();
            Log(ok ? $"✅ {peer.Name}" : $"🚫 {peer.Name}: {reason}");
            _pairingTimer.Stop();
            _pairingPeer = peer;
            PairingBannerText.Text = ok
                ? L10n.F("pairing_done", peer.Name)
                : reason == "timeout"
                    ? L10n.T("pairing_timeout")
                    : L10n.F("pairing_failed", peer.Name, reason ?? "");
            PairingBanner.Visibility = Visibility.Visible;
            PairingRetryButton.Visibility = ok
                ? Visibility.Collapsed : Visibility.Visible;
            StatusText.Text = PairingBannerText.Text;
        });
        _host.StatusChanged += _ => Ui(RefreshPeers);
        _host.TextReceived += (peer, body) => Ui(() =>
        {
            AddReceivedText(body);
            Balloon(peer.Name, body);
        });
        _host.LinkReceived += (peer, url) => Ui(() =>
        {
            AddReceivedText(url);
            // Never auto-open a peer link (phishing/drive-by/tab flood,
            // DNS-rebinding to LAN targets). Confirm every link, No is
            // the default button, prompts coalesced to one per 10s; the
            // link stays in clipboard history for deliberate use later.
            if (DateTimeOffset.Now - _lastLinkPromptAt < TimeSpan.FromSeconds(10))
            {
                Log($"🔗 {peer.Name}: {url}");
                return;
            }
            _lastLinkPromptAt = DateTimeOffset.Now;
            string host = Uri.TryCreate(url, UriKind.Absolute, out var uri)
                ? uri.Host : url;
            var answer = MessageBox.Show(this,
                $"وصل رابط من {peer.Name}:\n{url}\n(الموقع: {host})\n\nتفتحه؟",
                L10n.T("app_title"), MessageBoxButton.YesNo,
                MessageBoxImage.Warning, MessageBoxResult.No);
            if (answer != MessageBoxResult.Yes) return;
            try { Process.Start(new ProcessStartInfo(url) { UseShellExecute = true }); }
            catch (Exception ex) { Log(ex.Message); }
        });
        _host.ClipboardReceived += (_, body) => Ui(() =>
        {
            if (!_settings.ClipboardSync) return;
            if (body.Length > 256 * 1024) return;
            _lastClipboardReceived = body;
            try { SetClipboardExcluded(body); } catch { /* clipboard busy */ }
            AddClip(body);
        });
        _host.RingReceived += peer => Ui(() =>
        {
            // Dedupe: a ring flood must not stack focus-stealing modals.
            var now = DateTimeOffset.Now;
            if (now - _lastRingAt < TimeSpan.FromSeconds(10)) return;
            _lastRingAt = now;
            ShowWindow();
            Balloon(L10n.T("app_title"), L10n.T("ring_alert"));
            Log("🔔 " + L10n.T("ring_alert") + " — " + peer.Name);
        });
        _host.TransferProgressChanged += p => Ui(() =>
        {
            var nowUi = DateTimeOffset.Now;
            bool complete = p.Transferred >= p.Total;
            if (!complete && _progressUiAt.TryGetValue(p.TransferId, out var lastUi) &&
                nowUi - lastUi < TimeSpan.FromMilliseconds(100))
                return; // coalesce per-chunk progress to ~10 Hz
            _progressUiAt[p.TransferId] = nowUi;
            if (complete) _progressUiAt.Remove(p.TransferId);
            var vm = _transfers.FirstOrDefault(t => t.TransferId == p.TransferId);
            if (vm is null)
            {
                vm = new TransferVm
                {
                    TransferId = p.TransferId, Name = p.Name,
                    Incoming = p.Incoming, PeerName = p.PeerName,
                };
                _transfers.Insert(0, vm);
                while (_transfers.Count > 100)
                    _transfers.RemoveAt(_transfers.Count - 1);
            }
            vm.Total = p.Total;
            vm.Transferred = p.Transferred;
            vm.Kind = p.Kind;
            vm.DeviceId = p.DeviceId;
            vm.CanCancel = p.Transferred < p.Total;
            vm.State = p.Incoming ? L10n.F("incoming", p.PeerName) : L10n.F("outgoing", p.PeerName);
            if (p.Transferred >= p.Total) vm.State = L10n.T("done");
        });
        _host.TransferFailed += (id, error) => Ui(() =>
        {
            string human = HumanTransferError(error);
            var vm = _transfers.FirstOrDefault(t => t.TransferId == id);
            if (vm is not null)
            {
                vm.CanCancel = false;
                vm.State = L10n.F("failed", human);
            }
            Log($"⚠️ {human}");
        });
        _host.FileReceived += file => Ui(() =>
        {
            if (file.Kind == "sync") OnSyncFileReceived();
            if (file.Kind == "scan") OnScanReceived(file);
            _received.Insert(0, new ReceivedVm
                { Path = file.Path, Name = file.Name, Kind = file.Kind });
            while (_received.Count > 100) _received.RemoveAt(_received.Count - 1);
            OnArrival(file);
            if (file.Kind == "clipboard_image")
            {
                try
                {
                    var info = new FileInfo(file.Path);
                    if (info.Length > 25 * 1024 * 1024) throw new IOException("clipboard image too large");
                    using var fs = File.OpenRead(file.Path);
                    var decoder = BitmapDecoder.Create(fs,
                        BitmapCreateOptions.DelayCreation, BitmapCacheOption.None);
                    var frame = decoder.Frames.FirstOrDefault()
                        ?? throw new IOException("invalid clipboard image");
                    if (frame.PixelWidth > 8192 || frame.PixelHeight > 8192 ||
                        (long)frame.PixelWidth * frame.PixelHeight > 40_000_000)
                        throw new IOException("clipboard image dimensions too large");
                    fs.Position = 0;
                    var img = new BitmapImage();
                    img.BeginInit();
                    img.StreamSource = fs;
                    img.DecodePixelWidth = 4096;
                    img.CacheOption = BitmapCacheOption.OnLoad;
                    img.EndInit();
                    img.Freeze();
                    SetClipboardImageExcluded(img);
                    AddClip($"🖼 {file.Name}");
                }
                catch (Exception ex) { Log(ex.Message); }
            }
        });
        _host.Log += m => Ui(() => Log(m));
    }

    // --------------------------------------------------------------- approvals

    private void ShowPairingProgress(PeerInfo peer, string text)
    {
        _pairingPeer = peer;
        PairingBannerText.Text = text;
        PairingBanner.Visibility = Visibility.Visible;
        PairingRetryButton.Visibility = Visibility.Collapsed;
        StatusText.Text = text;
        _pairingTimer.Stop();
        _pairingTimer.Start();
    }

    private void PairingBannerClose_Click(object sender, RoutedEventArgs e)
    {
        _pairingTimer.Stop();
        PairingBanner.Visibility = Visibility.Collapsed;
    }

    private async void PairingRetry_Click(object sender, RoutedEventArgs e)
    {
      try
      {
        if (_pairingPeer is null) return;
        string ip = _pairingPeer.RemoteAddress;
        string name = _pairingPeer.Name;
        _manuallyDisconnected.Remove(_pairingPeer.DeviceId);
        _host.Disconnect(_pairingPeer.DeviceId);
        PairingRetryButton.Visibility = Visibility.Collapsed;
        PairingBannerText.Text = L10n.F("connecting", name);
        await Task.Delay(400);
        if (IPAddress.TryParse(ip, out _))
            await ConnectAsync(ip, Protocol.TcpPort);
        else
            PairingBannerText.Text = L10n.T("pairing_timeout");
      }
      catch (Exception ex) { Log(ex.Message); }
    }

    public Task<bool> ApprovePairingAsync(PairingRequest request, CancellationToken ct)
    {
        // One SAS dialog per device: a replaced/retry session must not
        // stack dialogs or leave the visible one answering a dead session.
        lock (_pairingDialogs)
        {
            if (_pairingDialogs.TryGetValue(request.Peer.DeviceId, out var existing) &&
                !existing.IsCompleted)
                return existing;
            var task = ApprovePairingDialogAsync(request, ct);
            _pairingDialogs[request.Peer.DeviceId] = task;
            _ = task.ContinueWith(_ =>
            {
                lock (_pairingDialogs)
                {
                    if (_pairingDialogs.TryGetValue(request.Peer.DeviceId, out var current) &&
                        current == task)
                        _pairingDialogs.Remove(request.Peer.DeviceId);
                }
            }, TaskScheduler.Default);
            return task;
        }
    }

    private Task<bool> ApprovePairingDialogAsync(PairingRequest request,
        CancellationToken ct) =>
        ShowApprovalDialogAsync(
            L10n.T("pair_title"),
            L10n.F("pair_body", request.Peer.Name) + "\n" +
            $"{request.Peer.RemoteAddress} • {request.Peer.Platform} • " +
            $"#{request.Peer.Fingerprint[..Math.Min(8, request.Peer.Fingerprint.Length)]}\n\n" +
            request.Sas,
            L10n.T("pair_yes"), L10n.T("pair_no"), ct,
            () => ShowPairingProgress(request.Peer,
                L10n.F("pairing_waiting_local", request.Peer.Name, request.Sas)));

    /// <summary>Approval dialog that actually closes on cancellation /
    /// timeout, so a dead session never leaves a live-looking prompt.</summary>
    internal async Task<bool> ShowApprovalDialogAsync(string title, string body,
        string yesText, string noText, CancellationToken ct,
        Action? onShow = null)
    {
        // Serialize approvals: pairing/file prompts never stack.
        try { await _approvalGate.WaitAsync(ct); }
        catch (OperationCanceledException) { return false; }
        _approvalOpen = true;
        try
        {
        return await Dispatcher.InvokeAsync(() =>
        {
            onShow?.Invoke();
            ShowWindow();
            var dialog = new Window
            {
                Title = title,
                Width = 440,
                SizeToContent = SizeToContent.Height,
                MaxHeight = 560,
                WindowStartupLocation = WindowStartupLocation.CenterOwner,
                Owner = this,
                Background = (System.Windows.Media.Brush)FindResource("PanelBrush"),
                FlowDirection = FlowDirection,
                ResizeMode = ResizeMode.NoResize,
            };
            var stack = new StackPanel { Margin = new Thickness(22) };
            stack.Children.Add(new TextBlock
            {
                Text = body.Length > 4000 ? body[..4000] + "…" : body,
                TextWrapping = TextWrapping.Wrap, FontSize = 15,
            });
            var buttons = new WrapPanel
            {
                HorizontalAlignment = System.Windows.HorizontalAlignment.Center,
                Margin = new Thickness(0, 16, 0, 0),
            };
            // Consent must never be the accidental Enter/click: No is the
            // default+focused button, Yes arms after a short delay so a
            // prompt timed against the user's keystrokes cannot approve.
            var yes = new Button { Content = yesText, Style = (Style)FindResource("GoldButton"), IsEnabled = false };
            var no = new Button { Content = noText, IsDefault = true, IsCancel = true };
            dialog.Loaded += (_, _) =>
            {
                // An approval the user never sees auto-rejects on
                // timeout: bring it to front explicitly.
                dialog.Activate();
                dialog.Topmost = true;
                dialog.Topmost = false;
                no.Focus();
                var arm = new System.Windows.Threading.DispatcherTimer
                    { Interval = TimeSpan.FromMilliseconds(700) };
                arm.Tick += (_, _) => { arm.Stop(); yes.IsEnabled = true; };
                arm.Start();
            };
            yes.Click += (_, _) => dialog.DialogResult = true;
            no.Click += (_, _) => dialog.DialogResult = false;
            dialog.KeyDown += (_, e) =>
            {
                if (e.Key == System.Windows.Input.Key.Escape)
                    dialog.DialogResult = false;
            };
            buttons.Children.Add(yes);
            buttons.Children.Add(no);
            stack.Children.Add(buttons);
            dialog.Content = stack;
            using var registration = ct.Register(() =>
                Dispatcher.BeginInvoke(() =>
                {
                    try { dialog.DialogResult = false; } catch { }
                }));
            return dialog.ShowDialog() == true && !ct.IsCancellationRequested;
        }).Task;
        }
        finally
        {
            _approvalOpen = false;
            _approvalClosedAt = DateTimeOffset.Now;
            _approvalGate.Release();
        }
    }

    public Task<bool> ApproveFileOfferAsync(FileOfferInfo offer, CancellationToken ct)
    {
        // No auto-accept: every incoming file asks first, including
        // manual-sync, photo, and scan offers.
        string body = L10n.F("file_offer_body", offer.Peer.Name, offer.Name,
            TransferVm.FormatBytes(offer.Size)) +
            $"\n{offer.Kind} • {offer.Peer.RemoteAddress}" +
            (offer.RelativePath.Length > 0 ? $"\n{offer.RelativePath}" : "") +
            (offer.Peer.IsLegacySession ? "\n⚠️ Legacy session (old app version)" : "");
        if (FileNames.IsDangerous(offer.Name))
            body += "\n\n⚠️ ده ملف تنفيذي/سكربت من التليفون. ما تقبلوش غير لو واثق في مصدره تماماً، وما تفتحوش من غير فحص.";
        return ShowApprovalDialogAsync(L10n.T("file_offer_title"), body,
            "قبول", "رفض", ct);
    }

    internal static bool IsPrivateOrLoopbackUrl(string url)
    {
        if (!Uri.TryCreate(url, UriKind.Absolute, out var uri)) return true;
        if (uri.IsLoopback) return true;
        if (IPAddress.TryParse(uri.Host, out var ip))
        {
            byte[] b = ip.GetAddressBytes();
            if (b.Length == 4)
                return b[0] == 10 || b[0] == 127 ||
                       (b[0] == 172 && b[1] is >= 16 and <= 31) ||
                       (b[0] == 192 && b[1] == 168) ||
                       (b[0] == 169 && b[1] == 254) || b[0] == 0;
            return ip.IsIPv6LinkLocal || ip.IsIPv6SiteLocal ||
                   ip.IsIPv6UniqueLocal;
        }
        return uri.Host.EndsWith(".local", StringComparison.OrdinalIgnoreCase) ||
               !uri.Host.Contains('.');
    }

    /// <summary>Peer-received clipboard content must not persist in
    /// Win+V history or sync to the Microsoft cloud clipboard.</summary>
    internal static void SetClipboardExcluded(string text)
    {
        var data = new DataObject();
        data.SetText(text);
        data.SetData("ExcludeClipboardContentFromMonitorProcessing", new byte[] { 1 });
        data.SetData("CanIncludeInClipboardHistory", BitConverter.GetBytes(0u));
        data.SetData("CanUploadToCloudClipboard", BitConverter.GetBytes(0u));
        Clipboard.SetDataObject(data, true);
    }

    internal static void SetClipboardImageExcluded(System.Windows.Media.Imaging.BitmapSource image)
    {
        var data = new DataObject();
        data.SetImage(image);
        data.SetData("ExcludeClipboardContentFromMonitorProcessing", new byte[] { 1 });
        data.SetData("CanIncludeInClipboardHistory", BitConverter.GetBytes(0u));
        data.SetData("CanUploadToCloudClipboard", BitConverter.GetBytes(0u));
        Clipboard.SetDataObject(data, true);
    }

    /// <summary>Explicit warning before shell-opening a peer-sent
    /// executable/script/shortcut. Returns false when the user declines.</summary>
    internal bool ConfirmOpenReceived(string path)
    {
        if (!FileNames.IsDangerous(path)) return true;
        var answer = MessageBox.Show(this,
            $"⚠️ «{Path.GetFileName(path)}» ملف تنفيذي/سكربت وصل من التليفون.\n" +
            "فتحه ممكن يشغّل كود على جهازك. متأكد إنك عاوز تفتحه؟",
            L10n.T("app_title"), MessageBoxButton.YesNo, MessageBoxImage.Warning,
            MessageBoxResult.No);
        return answer == MessageBoxResult.Yes;
    }

    // ---------------------------------------------------------------- devices

    private async void ConnectDiscovered_Click(object sender, RoutedEventArgs e)
    {
        if (DiscoveredList.SelectedItem is not DeviceVm device) return;
        await ConnectDeviceAsync(device);
    }

    /// <summary>Clicking «متصل» (already connected) must be a harmless
    /// no-op with visible feedback — never a reconnect flap.</summary></summary>
    internal async Task ConnectDeviceAsync(DeviceVm device)
    {
        var live = _host.Peers.FirstOrDefault(p =>
            p.DeviceId == device.DeviceId && p.IsConnected);
        if (live is not null)
        {
            StatusText.Text = L10n.F("already_connected", live.Name);
            Log("🔗 " + L10n.F("already_connected", live.Name));
            RefreshPeers();
            RefreshStatus();
            return;
        }
        _manuallyDisconnected.Remove(device.DeviceId);
        StatusText.Text = L10n.F("connecting", device.Name);
        await ConnectAsync(device.Ip, device.Port, device.DeviceId);
    }

    private async void ConnectManual_Click(object sender, RoutedEventArgs e)
    {
        if (!IPAddress.TryParse(ManualIpBox.Text.Trim(), out var ip))
        {
            ShowError(L10n.T("err_bad_ip"));
            return;
        }
        await ConnectAsync(ip.ToString(), Protocol.TcpPort);
    }

    private async Task ConnectAsync(string ip, int port, string? deviceId = null)
    {
        StatusText.Text = L10n.F("connecting", ip);
        try
        {
            var expected = deviceId is null ? null : _trusted.Find(deviceId);
            var peer = await _host.ConnectAsync(ip, port,
                expectedDeviceId: expected?.DeviceId,
                expectedFingerprint: expected?.Fingerprint);
            Log($"🔗 {peer.Name} ({peer.Sas})");
            StatusText.Text = peer.IsTrusted
                ? L10n.F("status_connected", peer.Name)
                : L10n.T("pairing_wait");
            RefreshPeers();
            RefreshStatus();
        }
        catch (Exception ex)
        {
            StatusText.Text = L10n.F("err_connect", ex.Message);
            ShowError(L10n.F("err_connect", ex.Message));
        }
    }

    private DeviceVm? SelectedPeer => PeersList.SelectedItem as DeviceVm;

    private async void Ring_Click(object sender, RoutedEventArgs e)
    {
        var peer = SelectedPeer ?? _peers.FirstOrDefault();
        if (peer is null) { ShowError(L10n.T("err_no_peer")); return; }
        try { await _host.SendRingAsync(peer.DeviceId); }
        catch (Exception ex) { ShowError(ex.Message); }
    }

    private void Disconnect_Click(object sender, RoutedEventArgs e)
    {
        if (SelectedPeer is DeviceVm peer)
        {
            // Respect the user's disconnect: auto-connect waits until the
            // device leaves and reappears, or the user connects manually.
            _manuallyDisconnected.Add(peer.DeviceId);
            _host.Disconnect(peer.DeviceId);
        }
    }

    private void Unpair_Click(object sender, RoutedEventArgs e)
    {
        if (SelectedPeer is DeviceVm peer) UnpairDevice(peer);
    }

    private void UnpairTrusted_Click(object sender, RoutedEventArgs e)
    {
        if (TrustedList.SelectedItem is DeviceVm device) UnpairDevice(device);
    }

    private void UnpairDevice(DeviceVm device)
    {
        _manuallyDisconnected.Add(device.DeviceId);
        _host.ResumeSync(device.DeviceId);
        _host.Unpair(device.DeviceId);
        RefreshTrusted();
        RefreshPeers();
        Log(L10n.F("unpaired", device.Name));
    }

    private PeerInfo? TrustedPeer() =>
        _host.Peers.FirstOrDefault(p => p.IsTrusted && p.IsConnected);

    // ------------------------------------------------------- send & clipboard

    private async void SendText_Click(object sender, RoutedEventArgs e) =>
        await SendBoxAsync(body => _host.SendTextAsync(body), "text_sent");

    private async void SendLink_Click(object sender, RoutedEventArgs e)
    {
        // Accept what people actually paste: bare domains, www., or a
        // link inside surrounding text. Normalize before sending.
        // Every attempt leaves a log line with its result: "the button
        // does nothing" must always be diagnosable from سجل الأحداث.
        string? link = LinkHost.NormalizeLink(SendBox.Text);
        if (link is null)
        {
            Log("🔗⚠️ " + L10n.T("err_bad_link"));
            ShowError(L10n.T("err_bad_link"));
            return;
        }
        var peer = TrustedPeer();
        string host = Uri.TryCreate(link, UriKind.Absolute, out var uri)
            ? uri.Host : link;
        if (peer is null)
        {
            Log($"🔗⚠️ {host}: " + L10n.T("err_no_peer"));
            ShowError(L10n.T("err_no_peer"));
            return;
        }
        Log($"🔗 → {peer.Name}: {host} …");
        try
        {
            // Target the exact trusted session, not a broadcast.
            await _host.SendLinkAsync(link, peer.DeviceId);
            SendBox.Clear();
            Log(L10n.F("link_sent", peer.Name));
            StatusText.Text = L10n.F("link_sent", peer.Name);
        }
        catch (Exception ex)
        {
            Log($"🔗⚠️ {host} → {peer.Name}: {ex.Message}");
            ShowError(ex.Message);
        }
    }

    private async void SendClipboard_Click(object sender, RoutedEventArgs e) =>
        await SendBoxAsync(body => _host.SendClipboardAsync(body), "text_sent");

    private async Task SendBoxAsync(Func<string, Task> send, string sentKey)
    {
        string body = SendBox.Text;
        if (string.IsNullOrWhiteSpace(body)) { ShowError(L10n.T("err_empty")); return; }
        var peer = TrustedPeer();
        if (peer is null) { ShowError(L10n.T("err_no_peer")); return; }
        try
        {
            await send(body);
            SendBox.Clear();
            // Visible proof it went somewhere: success used to be a
            // silently cleared box, indistinguishable from a dead button.
            Log(L10n.F(sentKey, peer.Name));
            StatusText.Text = L10n.F(sentKey, peer.Name);
        }
        catch (Exception ex) { ShowError(ex.Message); }
    }

    private void ClipCopy_Click(object sender, RoutedEventArgs e)
    {
        if (ClipList.SelectedItem is ClipVm clip)
        {
            _lastClipboardReceived = clip.Body; // don't echo our own copy back
            try { SetClipboardExcluded(clip.Body); } catch { }
        }
    }

    private void ClipPin_Click(object sender, RoutedEventArgs e)
    {
        if (ClipList.SelectedItem is ClipVm clip) { clip.Pinned = !clip.Pinned; SaveShelf(); }
    }

    private void ClipDelete_Click(object sender, RoutedEventArgs e)
    {
        if (ClipList.SelectedItem is ClipVm clip) { _clips.Remove(clip); SaveShelf(); }
    }

    private void ClipSearch_TextChanged(object sender, TextChangedEventArgs e) =>
        CollectionViewSource.GetDefaultView(_clips).Refresh();

    private void ClipSync_Changed(object sender, RoutedEventArgs e)
    {
        if (!_activationReady || _syncingCheckboxes) return;
        _settings.ClipboardSync = ClipSyncCheck.IsChecked == true;
        _settings.Save();
        PermClipboardCheck.IsChecked = _settings.ClipboardSync;
        LogActivation("clipboard_sync", _settings.ClipboardSync ? "on" : "off");
        RefreshActivation();
    }

    /// <summary>Text/link from the paired phone lands in clipboard
    /// history (copy/pin/delete there). OTP-like content expires in 60s
    /// and is never persisted (see SaveShelf).</summary>
    private void AddReceivedText(string body)
    {
        AddClip(body);
        if (!ContainsOtp(body)) return;
        var clip = _clips.FirstOrDefault(c => c.Body == body);
        if (clip is null) return;
        clip.Pinned = false;
        var timer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(60) };
        timer.Tick += (_, _) =>
        {
            timer.Stop();
            clip.Pinned = false;
            _clips.Remove(clip); SaveShelf();
        };
        timer.Start();
    }

    private static readonly Regex ContainsOtpRegex =
        new(@"\b\d(?:[ -]?\d){3,11}\b", RegexOptions.Compiled);
    private static bool ContainsOtp(string? body) =>
        body is not null && ContainsOtpRegex.IsMatch(body);

    private static readonly Regex OtpLike = new(@"^\s*\d(?:[ -]?\d){3,11}\s*$", RegexOptions.Compiled);

    private void AddClip(string body)
    {
        if (string.IsNullOrWhiteSpace(body)) return;
        var existing = _clips.FirstOrDefault(c => c.Body == body);
        if (existing is not null) _clips.Remove(existing);
        bool otp = OtpLike.IsMatch(body);
        var clip = new ClipVm { Body = body, Pinned = !otp && (existing?.Pinned ?? false) };
        _clips.Insert(0, clip);
        while (_clips.Count > 100)
            _clips.Remove(_clips.LastOrDefault(c => !c.Pinned) ?? _clips[^1]);
        SaveShelf();
        if (otp)
        {
            // One-time codes self-delete from history after 60s (protocol policy).
            var timer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(60) };
            timer.Tick += (_, _) =>
            {
                timer.Stop();
                clip.Pinned = false;
                _clips.Remove(clip); SaveShelf();
            };
            timer.Start();
        }
    }

    private sealed record ShelfData(List<ClipVm> Clips);

    private System.Windows.Threading.DispatcherTimer? _shelfSaveTimer;
    private void SaveShelf()
    {
        // Coalesce: a clipboard flood must not serialize+DPAPI+write the
        // whole shelf on the UI thread per message.
        _shelfSaveTimer ??= new System.Windows.Threading.DispatcherTimer
            { Interval = TimeSpan.FromMilliseconds(800) };
        _shelfSaveTimer.Stop();
        _shelfSaveTimer.Tick -= ShelfSaveTick;
        _shelfSaveTimer.Tick += ShelfSaveTick;
        _shelfSaveTimer.Start();
    }

    private void ShelfSaveTick(object? sender, EventArgs e)
    {
        _shelfSaveTimer?.Stop();
        try
        {
            // Clipboard history is sensitive: DPAPI-encrypted at rest,
            // OTP-like clips never persisted at all.
            var data = new ShelfData(
                _clips.Where(c => !ContainsOtp(c.Body)).Take(100).ToList());
            byte[] plain = System.Text.Encoding.UTF8.GetBytes(
                JsonSerializer.Serialize(data));
            byte[] cipher = Dpapi.Protect(plain);
            string tmp = Path.Combine(AppSettings.DataDir,
                "shelf.json." + Guid.NewGuid().ToString("N") + ".tmp");
            File.WriteAllText(tmp, Convert.ToBase64String(cipher));
            File.Move(tmp, Path.Combine(AppSettings.DataDir, "shelf.json"),
                overwrite: true);
        }
        catch { /* shelf persistence is best-effort */ }
    }

    private void LoadShelf()
    {
        try
        {
            var path = Path.Combine(AppSettings.DataDir, "shelf.json");
            if (!File.Exists(path)) return;
            if (new FileInfo(path).Length > 4 * 1024 * 1024) return;
            string raw = File.ReadAllText(path);
            ShelfData? data;
            if (raw.TrimStart().StartsWith("{"))
            {
                // Legacy plaintext shelf: delete it rather than load
                // secrets that sat unencrypted (round-3).
                try { File.Delete(path); } catch { }
                return;
            }
            {
                byte[] plain = Dpapi.Unprotect(Convert.FromBase64String(raw.Trim()));
                data = JsonSerializer.Deserialize<ShelfData>(
                    System.Text.Encoding.UTF8.GetString(plain));
            }
            if (data is null) return;
            foreach (var c in (data.Clips ?? new()).Take(100))
                if (c.Body is { Length: <= 256 * 1024 } && !ContainsOtp(c.Body))
                    _clips.Add(c);
            // Rewrite clips-only: purges any legacy shared-tray items a
            // previous version persisted in this file.
            SaveShelf();
        }
        catch { /* start with an empty shelf */ }
    }

    // --------------------------------------------------------------- transfers

    private void ChooseFiles_Click(object sender, RoutedEventArgs e)
    {
        var dialog = new OpenFileDialog { Multiselect = true };
        if (dialog.ShowDialog(this) == true)
            _ = SendFilesAsync(dialog.FileNames);
    }

    private void DropZone_DragOver(object sender, System.Windows.DragEventArgs e)
    {
        e.Effects = e.Data.GetDataPresent(DataFormats.FileDrop)
            ? DragDropEffects.Copy : DragDropEffects.None;
        e.Handled = true;
    }

    private void DropZone_Drop(object sender, System.Windows.DragEventArgs e)
    {
        if (e.Data.GetData(DataFormats.FileDrop) is string[] files)
            _ = SendFilesAsync(files.Where(File.Exists).ToArray());
    }

    private async Task SendFilesAsync(string[] files)
    {
        var peer = TrustedPeer();
        if (peer is null) { ShowError(L10n.T("err_no_peer")); return; }
        await SendFilesWithCancelAsync(peer, files.Take(100).ToArray());
    }

    private void OpenReceived_Click(object sender, RoutedEventArgs e)
    {
        if (ReceivedList.SelectedItem is ReceivedVm file && File.Exists(file.Path) &&
            ConfirmOpenReceived(file.Path))
            try { Process.Start(new ProcessStartInfo(file.Path) { UseShellExecute = true }); }
            catch (Exception ex) { ShowError(ex.Message); }
    }

    private void OpenReceiveFolder_Click(object sender, RoutedEventArgs e) =>
        OpenFolderInExplorer(_host.Options.ReceiveFolder);

    // ---------------------------------------------------------------- settings

    private void BrowseFolder_Click(object sender, RoutedEventArgs e)
    {
        var dialog = new OpenFolderDialog { InitialDirectory = ReceiveFolderBox.Text };
        if (dialog.ShowDialog(this) == true)
            ReceiveFolderBox.Text = dialog.FolderName;
    }

    private void SaveSettings_Click(object sender, RoutedEventArgs e)
    {
        if (!double.TryParse(SizeCapBox.Text, out double capGb) ||
            !double.IsFinite(capGb) || capGb < 0.1 || capGb > 64)
        {
            ShowError(L10n.T("size_cap"));
            return;
        }
        string newReceiveFolder = ReceiveFolderBox.Text.Trim();
        string? folderError = null;
        if (newReceiveFolder.Length == 0 ||
            !StoragePaths.IsWritable(newReceiveFolder, out folderError))
        {
            ShowError(L10n.F("folder_not_writable", newReceiveFolder,
                folderError ?? ""));
            return;
        }
        string deviceName = DeviceNameBox.Text.Trim();
        if (deviceName.Length > 80) deviceName = deviceName[..80];
        _settings.DeviceName = string.IsNullOrWhiteSpace(deviceName)
            ? Environment.MachineName : deviceName;
        _settings.ReceiveFolder = newReceiveFolder;
        _settings.ReceiveFolderCustomized =
            !string.Equals(newReceiveFolder, StoragePaths.DefaultReceiveFolder(),
                StringComparison.OrdinalIgnoreCase);
        _settings.SizeCapGb = capGb;
        _settings.StartWithWindows = StartWindowsCheck.IsChecked == true;
        _settings.RemoteInputEnabled = RemoteInputCheck.IsChecked == true;
        _settings.ExplorerContextMenu = ExplorerMenuCheck.IsChecked == true;
        _settings.Save();
        try { _settings.ApplyStartWithWindows(); }
        catch (Exception ex) { CrashLog.Write("ApplyStartWithWindows", ex); Log(ex.Message); }
        try
        {
            if (_settings.ExplorerContextMenu) ExplorerMenu.Register();
            else ExplorerMenu.Unregister();
        }
        catch (Exception ex) { Log(ex.Message); }
        _identity.Name = _settings.DeviceName;
        _identityStore.Save(_identity);
        _host.Options.RemoteInputEnabled = _settings.RemoteInputEnabled;
        PermRemoteCheck.IsChecked = _settings.RemoteInputEnabled;
        _host.Options.ReceiveFolder = _settings.ReceiveFolder;
        _host.Options.SyncFolder = SyncFolder;
        _host.Options.SizeCapBytes = (long)(capGb * 1024 * 1024 * 1024);
        StoragePaths.EnsureReceiveTree(_settings.ReceiveFolder, SyncFolder);
        RefreshReceiveFolderUi();
        RefreshPairingQr();
        Log(L10n.T("saved"));
    }

    // -------------------------------------------------------------------- misc

    private void LangButton_Click(object sender, RoutedEventArgs e)
    {
        L10n.Arabic = !L10n.Arabic;
        _settings.Arabic = L10n.Arabic;
        _settings.Save();
        ApplyLanguage();
        RefreshPeers();
        RefreshTrusted();
        RefreshStatus();
        RefreshQuietButton();
        foreach (var n in _notifications) n.RefreshLabels();
        RefreshPcCamStatus();
        RefreshReceiveFolderUi();
        RefreshSecurityDevices();
        HandleDiscoveredDevices(_lastDiscovered);
        RefreshActivation(forceFirewallCheck: true);
        SetupTrayIcon();
    }

    private void ApplyLanguage()
    {
        FlowDirection = L10n.Arabic
            ? System.Windows.FlowDirection.RightToLeft
            : System.Windows.FlowDirection.LeftToRight;
        Title = L10n.Arabic ? "دجن لينك — Djn Link" : "Djn Link — دجن لينك";
        ApplyLanguageTo(this);
        RefreshQuietButton();
    }

    private static void ApplyLanguageTo(DependencyObject root) =>
        ApplyLanguageTo(root, new HashSet<DependencyObject>(), 0);

    private static void ApplyLanguageTo(
        DependencyObject root, HashSet<DependencyObject> seen, int depth)
    {
        // The logical tree should be a tree, but a shared/cyclic child
        // must never turn localization into a stack overflow.
        if (depth > 64 || !seen.Add(root)) return;
        foreach (var child in LogicalTreeHelper.GetChildren(root).OfType<DependencyObject>())
        {
            if (child is FrameworkElement fe && fe.Tag is string tag && tag.StartsWith("L:"))
            {
                string text = L10n.T(tag[2..]);
                switch (fe)
                {
                    case TextBlock tb: tb.Text = text; break;
                    case TabItem ti: ti.Header = text; break;
                    case ContentControl cc: cc.Content = text; break;
                }
            }
            ApplyLanguageTo(child, seen, depth + 1);
        }
    }

    private bool _refreshingPeers;
    private void RefreshPeers()
    {
        if (_refreshingPeers) return;
        _refreshingPeers = true;
        try
        {
        var selectedId = SelectedPeer?.DeviceId;
        _peers.Clear();
        foreach (var peer in _host.Peers)
        {
            string badge = peer.IsTrusted ? L10n.T("trusted_badge") : "…";
            string battery = peer.Battery >= 0
                ? "  •  " + L10n.F("battery", peer.Battery, peer.Charging ? L10n.T("charging") : "")
                : "";
            _peers.Add(new DeviceVm
            {
                DeviceId = peer.DeviceId, Name = peer.Name, Ip = peer.RemoteAddress,
                Display = $"{peer.Name}  •  {badge}  •  {peer.RemoteAddress}{battery}",
            });
        }
        var wanted = _peers.FirstOrDefault(p => p.DeviceId == selectedId) ?? _peers.FirstOrDefault();
        if (!ReferenceEquals(PeersList.SelectedItem, wanted))
            PeersList.SelectedItem = wanted;
        }
        finally { _refreshingPeers = false; }
    }

    private void RefreshTrusted()
    {
        RefreshSecurityDevices();
        _trustedVms.Clear();
        foreach (var d in _trusted.Devices)
            _trustedVms.Add(new DeviceVm
            {
                DeviceId = d.DeviceId, Name = d.Name,
                Display = $"{d.Name}  •  {d.Platform}  •  {d.LastSeenAt:yyyy-MM-dd HH:mm}",
            });
    }

    private void RefreshStatus()
    {
        var peer = TrustedPeer();
        StatusText.Text = peer is not null
            ? "🟢 " + L10n.F("status_connected", peer.Name)
            : "🟡 " + L10n.T("status_none") + " — " + L10n.T("status_listening");
    }

    private void RefreshPairingQr()
    {
        string? ip = Discovery.LocalIpv4();
        PairingQrImage.Source = QrImage(JsonSerializer.Serialize(new
        {
            app = "djnlink", ip, port = Protocol.TcpPort,
            deviceId = _identity.DeviceId, name = _identity.Name,
        }));
        MyInfoText.Text = $"{_identity.Name}\n{ip}:{Protocol.TcpPort}";
    }

    private static BitmapImage QrImage(string payload)
    {
        using var generator = new QRCodeGenerator();
        using var data = generator.CreateQrCode(payload, QRCodeGenerator.ECCLevel.M);
        var png = new PngByteQRCode(data).GetGraphic(8);
        var image = new BitmapImage();
        using var ms = new MemoryStream(png);
        image.BeginInit();
        image.CacheOption = BitmapCacheOption.OnLoad;
        image.StreamSource = ms;
        image.EndInit();
        image.Freeze();
        return image;
    }

    private DateTimeOffset _lastBalloonAt = DateTimeOffset.MinValue;
    private void Log(string message)
    {
        if (message.Length > 1000) message = message[..1000] + "…";
        _log.Insert(0, $"{DateTime.Now:HH:mm:ss}  {message}");
        while (_log.Count > 200) _log.RemoveAt(_log.Count - 1);
    }

    private void ShowError(string message) =>
        MessageBox.Show(this, message, L10n.T("app_title"),
            MessageBoxButton.OK, MessageBoxImage.Warning);

    /// <summary>Wire reject codes -> words a person understands.
    /// "rejected" alone told Ziad nothing about why files bounced.</summary>
    internal static string HumanTransferError(string error) => error switch
    {
        "rejected" => "الجهاز التاني رفض الاستقبال",
        "not_paired" => "الجهاز مش مقترن — اقرن الأول",
        "busy" => "فيه نقلات كتير شغالة دلوقتي — استنى شوية وجرّب تاني",
        "too_large" => "الملف أكبر من الحد المسموح",
        "dangerous_type" => "نوع الملف ده مش مسموح بالنوع ده من الإرسال",
        "bad_offer" => "عرض ملف غير صالح من الجهاز التاني",
        "bad_path" => "مسار الحفظ مش صالح",
        "disk_full" => "مفيش مساحة كفاية على القرص",
        "not_wanted" => "الملف مش مطلوب في المزامنة دي",
        "cancelled" => "اتلغى",
        "kind_removed" => "النوع ده من الإرسال اتشال — ابعته كملف عادي",
        "approval_error" => "حصلت مشكلة في نافذة القبول على الكمبيوتر — جرّب تاني",
        _ => error,
    };

    private void Ui(Action action)
    {
        if (Dispatcher.CheckAccess()) action();
        else Dispatcher.BeginInvoke(action);
    }

    // --------------------------------------------------------- clipboard watch

    [DllImport("user32.dll")]
    private static extern bool AddClipboardFormatListener(IntPtr hwnd);
    private const int WmClipboardUpdate = 0x031D;

    private void SetupClipboardListener()
    {
        var source = HwndSource.FromHwnd(new WindowInteropHelper(this).Handle);
        source?.AddHook(WndProc);
        AddClipboardFormatListener(new WindowInteropHelper(this).Handle);
    }

    private IntPtr WndProc(IntPtr hwnd, int msg, IntPtr wParam, IntPtr lParam, ref bool handled)
    {
        if (msg == WmClipboardUpdate && _settings.ClipboardSync)
        {
            try
            {
                var dataObject = Clipboard.GetDataObject();
                if (dataObject is not null &&
                    (dataObject.GetDataPresent("ExcludeClipboardContentFromMonitorProcessing") ||
                     dataObject.GetDataPresent("CanIncludeInClipboardHistory")))
                    return IntPtr.Zero;
                if (Clipboard.ContainsText())
                {
                    string text = Clipboard.GetText();
                    if (text.Length > 256 * 1024) return IntPtr.Zero;
                    if (!string.IsNullOrWhiteSpace(text) &&
                        text != _lastClipboardSent && text != _lastClipboardReceived)
                    {
                        _lastClipboardSent = text;
                        AddClip(text);
                        if (!OtpLike.IsMatch(text) && TrustedPeer() is not null)
                            _ = _host.SendClipboardAsync(text);
                    }
                }
            }
            catch { /* clipboard momentarily locked by another app */ }
        }
        return IntPtr.Zero;
    }

    // ------------------------------------------------------------- system tray

    private void SetupTrayIcon()
    {
      try
      {
        _trayIcon?.Dispose();
        _trayIcon = new NativeTray(this, L10n.T("app_title"));
        _trayIcon.DoubleClicked += () => Ui(ShowWindow);
        _trayIcon.ContextMenuRequested += () => Ui(ShowTrayMenu);
      }
      catch (Exception ex)
      {
        // No tray icon is survivable; a dead app is not.
        CrashLog.Write("SetupTrayIcon", ex);
        _trayIcon = null;
      }
    }

    private void ShowTrayMenu()
    {
        var menu = new ContextMenu();
        var show = new MenuItem { Header = L10n.T("tray_show") };
        show.Click += (_, _) => ShowWindow();
        var quiet = new MenuItem
        {
            Header = L10n.T("tray_quiet"),
            IsCheckable = true,
            IsChecked = _settings.QuietMode,
        };
        quiet.Click += (_, _) => SetQuiet(quiet.IsChecked);
        var exit = new MenuItem { Header = L10n.T("tray_exit") };
        exit.Click += (_, _) => ExitApp();
        menu.Items.Add(show);
        menu.Items.Add(quiet);
        menu.Items.Add(new Separator());
        menu.Items.Add(exit);
        menu.PlacementTarget = this;
        menu.Placement = System.Windows.Controls.Primitives.PlacementMode.MousePoint;
        menu.IsOpen = true;
    }

    private void Balloon(string title, string body)
    {
        var now = DateTimeOffset.Now;
        if (now - _lastBalloonAt < TimeSpan.FromSeconds(2)) return;
        _lastBalloonAt = now;
        try { _trayIcon?.ShowBalloon(title, body); }
        catch { /* notifications are best-effort */ }
    }

    private void ShowWindow()
    {
        Show();
        if (WindowState == WindowState.Minimized) WindowState = WindowState.Normal;
        Activate();
    }

    private void OnClosing(object? sender, CancelEventArgs e)
    {
        if (_exiting) return;
        e.Cancel = true; // closing hides to tray; Exit is in the tray menu
        // Never stream the laptop camera invisibly from the tray.
        if (_pcCam is not null || _pcCamStarting)
            _ = StopPcCameraAsync(sendAck: true, announce: true);
        Hide();
    }

    private void ExitApp()
    {
      _exiting = true;
      try
      {
        _autoConnectTimer.Stop();
        _remoteQueue.Dispose();
        _mediaPollTimer.Stop();
        _pcCamStatusTimer.Stop();
        _arrivalToastTimer.Stop();
        _pcCamMaxTimer.Stop();
        _pcCamGeneration++;
        _pipeCts?.Cancel();
        _pcCam?.Dispose();
        CloseArrivalToast();
        _trayIcon?.Dispose();
        _host.Dispose();
      }
      catch (Exception ex) { CrashLog.Write("ExitApp", ex); }
      finally
      {
        try { System.Windows.Application.Current.Shutdown(); } catch { }
      }
    }
}
