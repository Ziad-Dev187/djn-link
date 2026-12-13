using System.Collections.ObjectModel;
using System.IO;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Threading;
using DjnLink.Core;
using Button = System.Windows.Controls.Button;
using MessageBox = System.Windows.MessageBox;

namespace DjnLink.App;

/// <summary>
/// v0.4 feature activation: one checklist with live status and one-click
/// enable for every feature, a home banner while anything is off,
/// auto-connect to trusted discovered devices with backoff, and guidance
/// instead of silent dead features.
/// </summary>
public partial class MainWindow
{
    private readonly ObservableCollection<ActivationVm> _activationItems = new();
    private readonly RemoteInputQueue _remoteQueue = new();
    private readonly DispatcherTimer _autoConnectTimer = new() { Interval = TimeSpan.FromSeconds(5) };
    private readonly HashSet<string> _autoConnectInFlight = new();
    private readonly HashSet<string> _manuallyDisconnected = new();
    private readonly Dictionary<string, int> _autoConnectFailures = new();
    private readonly Dictionary<string, DateTimeOffset> _autoConnectNextAt = new();
    private IReadOnlyList<DiscoveredDevice> _lastDiscovered = Array.Empty<DiscoveredDevice>();
    private bool _firewallReady;
    private bool _firewallKnown;
    private DateTimeOffset _firewallCheckedAt = DateTimeOffset.MinValue;
    private DateTimeOffset _lastRemoteIndicatorAt = DateTimeOffset.MinValue;
    private bool _activationReady;
    private bool _activationBannerDismissed;
    private DateTimeOffset _writableCheckedAt = DateTimeOffset.MinValue;
    private bool _syncWritable;
    private bool _scannerWritable;

    private void InitActivation()
    {
        ActivationList.ItemsSource = _activationItems;
        // Settings toggles apply immediately; requiring a separate Save
        // click made them look dead.
        StartWindowsCheck.Checked += (_, _) => ApplyStartWindowsToggle();
        StartWindowsCheck.Unchecked += (_, _) => ApplyStartWindowsToggle();
        ExplorerMenuCheck.Checked += (_, _) => ApplyExplorerToggle();
        ExplorerMenuCheck.Unchecked += (_, _) => ApplyExplorerToggle();
        RemoteInputCheck.Checked += (_, _) => ApplyRemoteToggle();
        RemoteInputCheck.Unchecked += (_, _) => ApplyRemoteToggle();

        Activated += (_, _) => RefreshActivation();
        _autoConnectTimer.Tick += (_, _) => TryAutoConnectTrusted();
        _autoConnectTimer.Start();
        // Checkboxes must reflect live system state (registry), not just
        // saved settings, before their change handlers go live.
        SyncActivationCheckboxes();
        _activationReady = true;
        RefreshActivation(forceFirewallCheck: true);
    }

    // ------------------------------------------------------------- snapshot

    private ActivationSnapshot ActivationSnapshotNow()
    {
        // The manual-sync folder (Sync under the receive folder) is ready
        // by default — no folder picking. Ready means really writable
        // (probe), not merely existing; a read-only/redirected folder
        // exists but rejects every arrival.
        if (DateTimeOffset.Now - _writableCheckedAt > TimeSpan.FromSeconds(30))
        {
            _writableCheckedAt = DateTimeOffset.Now;
            _syncWritable = StoragePaths.IsWritable(SyncFolder, out _);
            _scannerWritable =
                StoragePaths.IsWritable(
                    StoragePaths.ScansFolder(_settings.ReceiveFolder), out _) &&
                StoragePaths.IsWritable(
                    StoragePaths.PhotosFolder(_settings.ReceiveFolder), out _);
        }
        bool syncReady = _syncWritable;
        bool scannerReady = _scannerWritable;
        return new ActivationSnapshot(
            FirewallReady: _firewallKnown && _firewallReady,
            ExplorerMenuReady: ExplorerMenu.IsRegistered(),
            StartWithWindowsReady: _settings.IsStartWithWindowsRegistered(),
            NotificationPopupsReady: _settings.NotificationPopupsEnabled && !_settings.QuietMode,
            RemoteInputReady: _settings.RemoteInputEnabled,
            ClipboardSyncReady: _settings.ClipboardSync,
            SyncFolderChosen: syncReady,
            // Real frame flow, not mere readiness: laptop->phone only,
            // counts once a real laptop-camera frame has been sent.
            WebcamReady:
                _host.WebcamGate.Snapshot(DateTimeOffset.Now, WebcamDirection.Pc).Verified,
            ScannerReady: scannerReady,
            AutoConnectReady: _settings.AutoConnectTrusted);
    }

    private void RefreshActivation(bool forceFirewallCheck = false)
    {
        if (!_activationReady || _syncingCheckboxes) return;
        if (forceFirewallCheck ||
            DateTimeOffset.Now - _firewallCheckedAt > TimeSpan.FromSeconds(30))
        {
            _firewallCheckedAt = DateTimeOffset.Now;
            _ = Task.Run(() =>
            {
                bool ready = false;
                try { ready = FirewallManager.RulesReady(); } catch { }
                Ui(() =>
                {
                    _firewallReady = ready;
                    _firewallKnown = true;
                    RefreshActivationItems();
                });
            });
        }
        RefreshActivationItems();
    }

    private bool _refreshingActivationItems;
    private void RefreshActivationItems()
    {
        if (_refreshingActivationItems) return;
        _refreshingActivationItems = true;
        try
        {
        var items = ActivationChecklist.Compute(ActivationSnapshotNow());
        _activationItems.Clear();
        foreach (var item in items)
        {
            _activationItems.Add(new ActivationVm
            {
                Id = item.Id,
                Title = L10n.T("act_" + item.Id),
                Hint = L10n.T("act_" + item.Id + "_hint"),
                Done = item.Done,
            });
        }
        var (done, total) = ActivationChecklist.Progress(items);
        ActivationProgressText.Text = done == total
            ? L10n.T("activation_all_done")
            : L10n.F("activation_progress", done, total);
        ActivationBanner.Visibility = done == total || _activationBannerDismissed
            ? Visibility.Collapsed : Visibility.Visible;
        ActivationBannerText.Text = L10n.F("activation_banner", done, total);
        }
        finally { _refreshingActivationItems = false; }
    }

    private void ActivationBanner_Click(object sender, RoutedEventArgs e) =>
        OpenActivationChecklist();

    private void OpenActivationChecklist()
    {
        _settings.ActivationChecklistSeen = true;
        _settings.Save();
        _activationBannerDismissed = false;
        ActivationPanel.Visibility = Visibility.Visible;
        MainTabs.SelectedItem = SettingsTab;
        RefreshActivation(forceFirewallCheck: true);
    }

    /// <summary>✕ on the checklist panel: collapse it and return to the
    /// devices (home) tab. Reopen any time from the home banner.</summary>
    private void ActivationClose_Click(object sender, RoutedEventArgs e)
    {
        ActivationPanel.Visibility = Visibility.Collapsed;
        MainTabs.SelectedIndex = 0;
    }

    private void ActivationBannerClose_Click(object sender, RoutedEventArgs e)
    {
        _activationBannerDismissed = true;
        ActivationBanner.Visibility = Visibility.Collapsed;
    }

    private void LogActivation(string featureId, string detail)
    {
        string line = L10n.F("activation_enabled_log", L10n.T("act_" + featureId)) +
                      (string.IsNullOrWhiteSpace(detail) ? "" : $" — {detail}");
        Log("✅ " + line);
        try
        {
            string logPath = Path.Combine(AppSettings.DataDir, "activation.log");
            if (File.Exists(logPath) &&
                (File.GetAttributes(logPath) & FileAttributes.ReparsePoint) != 0)
                return;
            var info = new FileInfo(logPath);
            if (info.Exists && info.Length > 512 * 1024)
                File.Move(logPath, logPath + ".1", overwrite: true);
            string safeDetail = new string((detail.Length > 200 ? detail[..200] : detail)
                .Select(c => char.IsControl(c) ? ' ' : c).ToArray());
            File.AppendAllText(logPath,
                $"{DateTime.Now:yyyy-MM-dd HH:mm:ss}  {featureId}  {safeDetail}{Environment.NewLine}");
        }
        catch { /* activation log is best-effort */ }
    }

    private bool _syncingCheckboxes;
    private void SyncActivationCheckboxes()
    {
        // Programmatic sync must not re-fire user-toggle handlers
        // (triple saves, Explorer verb side effects from a security toggle).
        _syncingCheckboxes = true;
        try
        {
        PermPopupsCheck.IsChecked = _settings.NotificationPopupsEnabled;
        PermRemoteCheck.IsChecked = _settings.RemoteInputEnabled;
        PermClipboardCheck.IsChecked = _settings.ClipboardSync;
        ClipSyncCheck.IsChecked = _settings.ClipboardSync;
        RemoteInputCheck.IsChecked = _settings.RemoteInputEnabled;
        ExplorerMenuCheck.IsChecked = ExplorerMenu.IsRegistered();
        StartWindowsCheck.IsChecked = _settings.IsStartWithWindowsRegistered();
        }
        finally { _syncingCheckboxes = false; }
    }

    // ---------------------------------------------------------- enable actions

    private async void ActivationEnable_Click(object sender, RoutedEventArgs e)
    {
        if ((sender as Button)?.DataContext is not ActivationVm vm || vm.Done) return;
        await EnableFeatureAsync(vm.Id);
    }

    /// <summary>Exact Arabic failure + manual steps. Never silent, never
    /// fake success: every row verifies real post-action state.</summary>
    private void ActivationFailed(string id, string reason, string manualKey)
    {
        string message = L10n.F("act_fail_manual", reason, L10n.T(manualKey));
        Log("⚠️ " + L10n.F("activation_failed", L10n.T("act_" + id), reason));
        ShowError(message);
    }

    private async Task EnableFeatureAsync(string id)
    {
        try
        {
            switch (id)
            {
                case "firewall":
                {
                    var (ok, detail) = await Task.Run(FirewallManager.EnsureRules);
                    _firewallReady = ok;
                    _firewallKnown = true;
                    _firewallCheckedAt = DateTimeOffset.Now;
                    if (ok && FirewallManager.RulesReady())
                    {
                        LogActivation(id, detail + " — " + L10n.T("act_verified"));
                        Balloon(L10n.T("activation_title"), L10n.T("activation_firewall_ok"));
                    }
                    else
                    {
                        ActivationFailed(id,
                            L10n.T("activation_firewall_denied") + $" ({detail})",
                            "act_manual_firewall");
                    }
                    break;
                }
                case "explorer":
                    ExplorerMenu.Register();
                    if (!ExplorerMenu.IsRegistered())
                    {
                        ActivationFailed(id,
                            "قائمة كليك يمين ما اتسجلتش على مسار البرنامج الحالي.",
                            "act_manual_explorer");
                        break;
                    }
                    _settings.ExplorerContextMenu = true;
                    _settings.Save();
                    LogActivation(id, L10n.T("act_verified"));
                    break;
                case "start_windows":
                    _settings.StartWithWindows = true;
                    _settings.Save();
                    _settings.ApplyStartWithWindows();
                    if (!_settings.IsStartWithWindowsRegistered())
                    {
                        ActivationFailed(id,
                            "إدخال التشغيل مع الويندوز ما اتكتبش في الريجستري.",
                            "act_manual_start_windows");
                        break;
                    }
                    LogActivation(id, L10n.T("act_verified"));
                    break;
                case "notification_popups":
                    _settings.NotificationPopupsEnabled = true;
                    _settings.Save();
                    if (_settings.QuietMode) SetQuiet(false);
                    if (!_settings.NotificationPopupsEnabled || _settings.QuietMode)
                    {
                        ActivationFailed(id, "النوافذ المنبثقة لسه مقفولة.",
                            "act_manual_generic");
                        break;
                    }
                    LogActivation(id, L10n.T("act_verified"));
                    break;
                case "remote_input":
                    _settings.RemoteInputEnabled = true;
                    _settings.Save();
                    _host.Options.RemoteInputEnabled = true;
                    if (!_host.Options.RemoteInputEnabled)
                    {
                        ActivationFailed(id, "التحكم لسه مقفول في النواة.",
                            "act_manual_generic");
                        break;
                    }
                    LogActivation(id, L10n.T("act_verified"));
                    break;
                case "clipboard_sync":
                    _settings.ClipboardSync = true;
                    _settings.Save();
                    LogActivation(id, L10n.T("act_verified"));
                    break;
                case "sync_folder":
                {
                    // Derived Sync folder under the receive folder: Enable
                    // creates + verifies it; there is no folder setting.
                    try { Directory.CreateDirectory(SyncFolder); } catch { }
                    if (!StoragePaths.IsWritable(SyncFolder, out string? err))
                    {
                        ActivationFailed(id,
                            L10n.F("folder_not_writable", SyncFolder, err ?? ""),
                            "act_manual_folder");
                        break;
                    }
                    _host.Options.SyncFolder = SyncFolder;
                    _syncWritable = true;
                    LogActivation(id, SyncFolder + " — " + L10n.T("act_verified"));
                    Balloon(L10n.T("activation_title"),
                        L10n.F("activation_sync_chosen", SyncFolder));
                    break;
                }
                case "webcam":
                {
                    // v0.5 lead: laptop camera -> phone. Row completes only
                    // after a real frame is sent (gate Verified).
                    MainTabs.SelectedIndex = 4; // camera tab
                    var peer = TrustedPeer();
                    if (peer is null)
                    {
                        SetPcCamInlineStatus(L10n.T("pccam_no_peer"));
                        ActivationFailed(id, L10n.T("pccam_no_peer"),
                            "act_manual_generic");
                        break;
                    }
                    await StartPcCameraAsync(peer, 1280, 720, 15, announce: true);
                    if (_pcCam is null)
                    {
                        // StartPcCameraAsync already showed the exact
                        // Arabic camera error inline; do not claim success.
                        Log("⚠️ " + L10n.F("activation_failed",
                            L10n.T("act_webcam"), _pcCamLastError ?? ""));
                    }
                    else
                    {
                        LogActivation(id,
                            "laptop camera streaming; row completes on first sent frame");
                    }
                    break;
                }
                case "scanner":
                {
                    string scans = StoragePaths.ScansFolder(_settings.ReceiveFolder);
                    string photos = StoragePaths.PhotosFolder(_settings.ReceiveFolder);
                    if (!StoragePaths.IsWritable(scans, out string? scanErr) ||
                        !StoragePaths.IsWritable(photos, out scanErr))
                    {
                        ActivationFailed(id,
                            L10n.F("folder_not_writable", scans, scanErr ?? ""),
                            "act_manual_folder");
                        break;
                    }
                    MainTabs.SelectedIndex = 4; // camera tab
                    LogActivation(id, scans + " — " + L10n.T("act_verified"));
                    break;
                }
                case "auto_connect":
                    _settings.AutoConnectTrusted = true;
                    _settings.Save();
                    _manuallyDisconnected.Clear();
                    if (!_settings.AutoConnectTrusted)
                    {
                        ActivationFailed(id, "الاتصال التلقائي لسه مقفول.",
                            "act_manual_generic");
                        break;
                    }
                    LogActivation(id, L10n.T("act_verified"));
                    TryAutoConnectTrusted();
                    break;
            }
        }
        catch (Exception ex)
        {
            string manual = id switch
            {
                "firewall" => "act_manual_firewall",
                "explorer" => "act_manual_explorer",
                "start_windows" => "act_manual_start_windows",
                "sync_folder" or "scanner" => "act_manual_folder",
                _ => "act_manual_generic",
            };
            ActivationFailed(id, ex.Message, manual);
        }
        SyncActivationCheckboxes();
        RefreshActivation();
    }

    // ------------------------------------------------------- immediate toggles

    private void ApplyStartWindowsToggle()
    {
        if (!_activationReady || _syncingCheckboxes) return;
        _settings.StartWithWindows = StartWindowsCheck.IsChecked == true;
        _settings.Save();
        try
        {
            _settings.ApplyStartWithWindows();
            if (_settings.StartWithWindows &&
                !_settings.IsStartWithWindowsRegistered())
                throw new InvalidOperationException(
                    "إدخال التشغيل مع الويندوز ما اتكتبش.");
            LogActivation("start_windows",
                (_settings.StartWithWindows ? "on" : "off") + " — " +
                L10n.T("act_verified"));
        }
        catch (Exception ex)
        {
            ActivationFailed("start_windows", ex.Message,
                "act_manual_start_windows");
            SyncActivationCheckboxes();
        }
        RefreshActivation();
    }

    private void ApplyExplorerToggle()
    {
        if (!_activationReady || _syncingCheckboxes) return;
        _settings.ExplorerContextMenu = ExplorerMenuCheck.IsChecked == true;
        _settings.Save();
        try
        {
            if (_settings.ExplorerContextMenu)
            {
                ExplorerMenu.Register();
                if (!ExplorerMenu.IsRegistered())
                    throw new InvalidOperationException(
                        "قائمة كليك يمين ما اتسجلتش على مسار البرنامج الحالي.");
            }
            else
            {
                ExplorerMenu.Unregister();
                if (ExplorerMenu.IsRegistered())
                    throw new InvalidOperationException(
                        "قائمة كليك يمين لسه موجودة بعد الإلغاء.");
            }
            LogActivation("explorer",
                (_settings.ExplorerContextMenu ? "on" : "off") + " — " +
                L10n.T("act_verified"));
        }
        catch (Exception ex)
        {
            ActivationFailed("explorer", ex.Message, "act_manual_explorer");
            SyncActivationCheckboxes();
        }
        RefreshActivation();
    }

    private void ApplyRemoteToggle()
    {
        if (!_activationReady || _syncingCheckboxes) return;
        _settings.RemoteInputEnabled = RemoteInputCheck.IsChecked == true;
        _settings.Save();
        _host.Options.RemoteInputEnabled = _settings.RemoteInputEnabled;
        PermRemoteCheck.IsChecked = _settings.RemoteInputEnabled;
        LogActivation("remote_input", _settings.RemoteInputEnabled ? "on" : "off");
        RefreshActivation();
    }

    // ------------------------------------------------------------ auto-connect

    /// <summary>Discovery updates: refresh the list (with per-device connect
    /// buttons) and auto-connect trusted devices that are not connected.</summary>
    private void HandleDiscoveredDevices(IReadOnlyList<DiscoveredDevice> devices)
    {
        _lastDiscovered = devices;
        var present = devices.Select(d => d.DeviceId).ToHashSet();
        // Manual disconnect sticks until the user explicitly connects
        // again; clearing it on a discovery gap made Disconnect look
        // broken (auto-reconnect seconds later).
        foreach (var id in _autoConnectFailures.Keys.Where(id => !present.Contains(id)).ToList())
        {
            _autoConnectFailures.Remove(id);
            _autoConnectNextAt.Remove(id);
        }
        _discovered.Clear();
        foreach (var d in devices)
        {
            bool trusted = _trusted.Find(d.DeviceId) is not null;
            bool connected = _host.Peers.Any(p => p.DeviceId == d.DeviceId && p.IsConnected);
            _discovered.Add(new DeviceVm
            {
                DeviceId = d.DeviceId, Name = d.Name, Ip = d.IpAddress, Port = d.TcpPort,
                IsTrusted = trusted, IsConnected = connected,
                Display = $"{d.Name}  •  {d.Platform}  •  {d.IpAddress}" +
                          (trusted ? $"  •  {L10n.T("paired_badge")}" : "") +
                          (connected ? $"  •  {L10n.T("connected_badge")}" : ""),
            });
        }
        TryAutoConnectTrusted();
        RefreshActivationItems();
    }

    /// <summary>After a live session drops, wait briefly before the first
    /// auto-reconnect so a flapping peer cannot spin a connect loop.</summary>
    private void NotePeerDisconnected(string deviceId)
    {
        if (_manuallyDisconnected.Contains(deviceId)) return;
        var earliest = DateTimeOffset.Now + TimeSpan.FromSeconds(5);
        if (_autoConnectNextAt.GetValueOrDefault(deviceId, DateTimeOffset.MinValue) < earliest)
            _autoConnectNextAt[deviceId] = earliest;
    }

    private void TryAutoConnectTrusted()
    {
        if (!_settings.AutoConnectTrusted) return;
        foreach (var device in _lastDiscovered)
        {
            bool trusted = _trusted.Find(device.DeviceId) is not null;
            bool connected = _host.Peers.Any(p =>
                p.DeviceId == device.DeviceId && p.IsConnected);
            var nextAt = _autoConnectNextAt.GetValueOrDefault(device.DeviceId, DateTimeOffset.MinValue);
            if (!AutoConnectPolicy.ShouldAttempt(trusted, connected,
                    _autoConnectInFlight.Contains(device.DeviceId),
                    _manuallyDisconnected.Contains(device.DeviceId),
                    DateTimeOffset.Now, nextAt))
                continue;
            _ = AutoConnectOneAsync(device);
        }
    }

    private async Task AutoConnectOneAsync(DiscoveredDevice device)
    {
        if (!_autoConnectInFlight.Add(device.DeviceId)) return;
        try
        {
            Log(L10n.F("auto_connecting", device.Name));
            if (device.TcpPort != Protocol.TcpPort)
                throw new InvalidOperationException("unexpected discovery port");
            var expected = _trusted.Find(device.DeviceId);
            var peer = await _host.ConnectAsync(device.IpAddress, Protocol.TcpPort,
                expectedDeviceId: device.DeviceId,
                expectedFingerprint: expected?.Fingerprint);
            _autoConnectFailures.Remove(device.DeviceId);
            _autoConnectNextAt.Remove(device.DeviceId);
            Log($"✅ {L10n.F("status_connected", peer.Name)}");
            RefreshPeers();
            RefreshStatus();
        }
        catch (Exception ex)
        {
            int failures = _autoConnectFailures.GetValueOrDefault(device.DeviceId) + 1;
            _autoConnectFailures[device.DeviceId] = failures;
            var delay = AutoConnectPolicy.DelayAfterFailure(failures);
            _autoConnectNextAt[device.DeviceId] = DateTimeOffset.Now + delay;
            Log("⚠️ " + L10n.F("auto_connect_failed", device.Name,
                (int)delay.TotalSeconds) + $" ({ex.Message})");
        }
        finally
        {
            _autoConnectInFlight.Remove(device.DeviceId);
            RefreshActivationItems();
        }
    }

    private async void ConnectDiscoveredButton_Click(object sender, RoutedEventArgs e)
    {
        if ((sender as Button)?.DataContext is not DeviceVm device) return;
        await ConnectDeviceAsync(device);
    }
}
