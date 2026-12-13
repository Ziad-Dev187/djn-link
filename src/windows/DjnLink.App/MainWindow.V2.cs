using System.Collections.ObjectModel;
using System.IO;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Threading;
using DjnLink.Core;
using Button = System.Windows.Controls.Button;
using TextBox = System.Windows.Controls.TextBox;

namespace DjnLink.App;

/// <summary>
/// Notification center + toasts, media card, remote-input indicator,
/// local quiet mode (own popups only, never synced), Explorer --send
/// queue. Protocol lives in Core; this is presentation.
/// </summary>
public partial class MainWindow
{
    private readonly ObservableCollection<NotificationVm> _notifications = new();
    private readonly ObservableCollection<string> _mutedApps = new();
    private readonly Queue<string> _sendQueue = new();
    private readonly Dictionary<string, Window> _toasts = new();
    private readonly DispatcherTimer _remoteHideTimer = new() { Interval = TimeSpan.FromSeconds(3) };
    private readonly DispatcherTimer _mediaPollTimer = new() { Interval = TimeSpan.FromSeconds(5) };
    private CancellationTokenSource? _pipeCts;
    private bool _mediaPollRunning;
    private string? _lastPcMediaKey;

    private void InitV2(List<string>? initialSendPaths)
    {
        NotificationsList.ItemsSource = _notifications;
        MutedAppsList.ItemsSource = _mutedApps;
        RemoteInputCheck.IsChecked = _settings.RemoteInputEnabled;
        ExplorerMenuCheck.IsChecked = _settings.ExplorerContextMenu;
        RefreshMutedApps();
        RefreshQuietButton();
        RefreshNotifEmpty();

        _remoteHideTimer.Tick += (_, _) =>
        {
            _remoteHideTimer.Stop();
            RemoteIndicator.Visibility = Visibility.Collapsed;
        };
        _mediaPollTimer.Tick += async (_, _) => await PollPcMediaAsync();
        _mediaPollTimer.Start();
        MainTabs.SelectionChanged += (_, e) =>
        {
            // SelectionChanged BUBBLES: every inner ListBox selection
            // change reaches this handler too. Without this check,
            // RefreshSecurityDevices() re-selecting a device re-fired
            // the handler, which refreshed again — infinite recursion
            // and a stack-overflow "guard page" crash on the security
            // tab. Only the TabControl's own selection counts here.
            if (!ReferenceEquals(e.OriginalSource, MainTabs)) return;
            // Notifications & media tab: ask the phone for its current
            // media state instead of showing a stale/blank card.
            if (MainTabs.SelectedIndex == 3 && TrustedPeer() is { } peer)
                _ = _host.SendMediaRequestAsync(peer.DeviceId);
            // Security center: always show live trust/permission state,
            // never whatever was true at startup.
            if (MainTabs.SelectedIndex == 5)
            {
                RefreshSecurityDevices();
                SyncActivationCheckboxes();
            }
        };

        // Explorer verb forwarding from later launches.
        _pipeCts = new CancellationTokenSource();
        try
        {
            SendPipe.StartServer(path => Ui(() =>
            {
                // Second launch with no --send: surface this window instead
                // of the new launch exiting silently.
                if (path == SendPipe.ShowMessage) ShowWindow();
                else QueueSendFile(path, requireConfirm: true);
            }), _pipeCts.Token);
        }
        catch (Exception ex) { CrashLog.Write("SendPipe.StartServer", ex); }
        if (initialSendPaths is not null)
            foreach (var path in initialSendPaths) QueueSendFile(path, requireConfirm: TrustedPeer() is null);
    }

    private void WireV2Events()
    {
        _host.NotificationPosted += (peer, n) => Ui(() => OnNotificationPosted(peer, n));
        _host.NotificationRemoved += (peer, id) => Ui(() => RemoveNotification(peer.DeviceId + "|" + id));
        _host.MediaStateReceived += (_, state) => Ui(() => OnPhoneMedia(state));
        _host.PeerDisconnected += _ => Ui(ClearPhoneMedia);
        _host.MediaControlReceived += (peer, action) => { _ = PcMedia.ControlAsync(action); };
        _host.RemoteInputReceived += (_, input) => Ui(() => OnRemoteInput(input));
        _host.PeerConnected += peer => Ui(() =>
        {
            if (!peer.IsTrusted) return;
            FlushSendQueue();
            _lastPcMediaKey = null; // resend PC now-playing to the new peer
            // Ask for the phone's current media right away instead of
            // waiting for the next track change.
            _ = _host.SendMediaRequestAsync(peer.DeviceId);
        });
        _host.PairingCompleted += (_, ok, _) => Ui(() =>
        {
            if (ok) FlushSendQueue();
        });
    }

    // ---------------------------------------------------------- notifications

    private void OnNotificationPosted(PeerInfo peer, PhoneNotification n)
    {
        string scopedId = peer.DeviceId + "|" + n.Id;
        RemoveNotification(scopedId, closeToastOnly: false);
        var vm = new NotificationVm
        {
            Id = scopedId, DeviceId = peer.DeviceId, Package = n.Package,
            AppName = (string.IsNullOrWhiteSpace(n.AppName) ? n.Package : n.AppName) +
                      $" • {peer.Name}",
            Title = n.Title, Body = n.Body, CanReply = n.CanReply, Time = n.Time,
            Muted = _settings.MutedNotificationPackages.Contains(n.Package),
        };
        _notifications.Insert(0, vm);
        while (_notifications.Count > 100)
        {
            CloseToast(_notifications[^1].Id);
            _notifications.RemoveAt(_notifications.Count - 1);
        }
        RefreshNotifEmpty();
        if (!_settings.QuietMode && !vm.Muted && _settings.NotificationPopupsEnabled)
            ShowToast(vm);
    }

    private void RemoveNotification(string id, bool closeToastOnly = false)
    {
        CloseToast(id);
        if (closeToastOnly) return;
        var vm = _notifications.FirstOrDefault(n => n.Id == id);
        if (vm is not null) _notifications.Remove(vm);
        RefreshNotifEmpty();
    }

    private void RefreshNotifEmpty() =>
        NotifEmptyText.Visibility = _notifications.Count == 0
            ? Visibility.Visible : Visibility.Collapsed;

    private async void NotifReply_Click(object sender, RoutedEventArgs e)
    {
        if ((sender as Button)?.DataContext is not NotificationVm vm) return;
        await ReplyToNotificationAsync(vm, vm.ReplyText);
    }

    private async Task ReplyToNotificationAsync(NotificationVm vm, string text)
    {
        if (string.IsNullOrWhiteSpace(text)) return;
        try
        {
            await _host.SendNotificationReplyAsync(vm.DeviceId, vm.Id[(vm.DeviceId.Length + 1)..], text.Trim());
            RemoveNotification(vm.Id);
        }
        catch (Exception ex) { ShowError(ex.Message); }
    }

    private async void NotifDismiss_Click(object sender, RoutedEventArgs e)
    {
        if ((sender as Button)?.DataContext is not NotificationVm vm) return;
        await DismissNotificationAsync(vm);
    }

    private async Task DismissNotificationAsync(NotificationVm vm)
    {
        try { await _host.SendNotificationDismissAsync(vm.DeviceId, vm.Id[(vm.DeviceId.Length + 1)..]); }
        catch { /* still remove locally */ }
        RemoveNotification(vm.Id);
    }

    private void NotifMute_Click(object sender, RoutedEventArgs e)
    {
        if ((sender as Button)?.DataContext is not NotificationVm vm) return;
        if (!_settings.MutedNotificationPackages.Contains(vm.Package))
        {
            _settings.MutedNotificationPackages.Add(vm.Package);
            _settings.Save();
        }
        foreach (var n in _notifications.Where(n => n.Package == vm.Package))
        {
            n.Muted = true;
            CloseToast(n.Id);
        }
        RefreshMutedApps();
    }

    private void UnmuteApp_Click(object sender, RoutedEventArgs e)
    {
        if (MutedAppsList.SelectedItem is not string package) return;
        _settings.MutedNotificationPackages.Remove(package);
        _settings.Save();
        foreach (var n in _notifications.Where(n => n.Package == package))
            n.Muted = false;
        RefreshMutedApps();
    }

    private void RefreshMutedApps()
    {
        _mutedApps.Clear();
        foreach (var package in _settings.MutedNotificationPackages)
            _mutedApps.Add(package);
    }

    private async void ClearNotifs_Click(object sender, RoutedEventArgs e)
    {
        foreach (var vm in _notifications.ToList())
        {
            try { await _host.SendNotificationDismissAsync(vm.DeviceId, vm.Id[(vm.DeviceId.Length + 1)..]); }
            catch { /* local clear still proceeds */ }
        }
        foreach (var id in _toasts.Keys.ToList()) CloseToast(id);
        _notifications.Clear();
        RefreshNotifEmpty();
    }

    // ------------------------------------------------------------------ toast

    private void ShowToast(NotificationVm vm)
    {
        CloseToast(vm.Id);
        while (_toasts.Count >= 3)
            CloseToast(_toasts.Keys.First());
        var replyBox = new TextBox
        {
            Visibility = vm.CanReply ? Visibility.Visible : Visibility.Collapsed,
            Margin = new Thickness(0, 6, 0, 0),
        };
        var stack = new StackPanel { Margin = new Thickness(14) };
        var toastHeader = new DockPanel();
        var toastClose = new Button
        {
            Content = "✕", ToolTip = L10n.T("close"),
            Padding = new Thickness(8, 2, 8, 2),
        };
        DockPanel.SetDock(toastClose, Dock.Right);
        toastClose.Click += (_, _) => CloseToast(vm.Id);
        toastHeader.Children.Add(toastClose);
        toastHeader.Children.Add(new TextBlock
        {
            Text = vm.Header, FontSize = 11,
            Foreground = (System.Windows.Media.Brush)FindResource("MutedBrush"),
        });
        stack.Children.Add(toastHeader);
        stack.Children.Add(new TextBlock
        {
            Text = vm.Title, FontWeight = FontWeights.Bold, FontSize = 15,
            TextWrapping = TextWrapping.Wrap,
        });
        if (!string.IsNullOrWhiteSpace(vm.Body))
            stack.Children.Add(new TextBlock { Text = vm.Body, TextWrapping = TextWrapping.Wrap });
        stack.Children.Add(replyBox);
        var buttons = new WrapPanel { HorizontalAlignment = System.Windows.HorizontalAlignment.Right };
        if (vm.CanReply)
        {
            replyBox.KeyDown += async (_, e) =>
            {
                if (e.Key == System.Windows.Input.Key.Enter)
                    await ReplyToNotificationAsync(vm, replyBox.Text);
            };
            var reply = new Button
            {
                Content = L10n.T("reply"),
                Style = (Style)FindResource("GoldButton"),
            };
            reply.Click += async (_, _) => await ReplyToNotificationAsync(vm, replyBox.Text);
            buttons.Children.Add(reply);
        }
        var dismiss = new Button { Content = L10n.T("dismiss") };
        dismiss.Click += async (_, _) => await DismissNotificationAsync(vm);
        buttons.Children.Add(dismiss);
        stack.Children.Add(buttons);

        var toast = new Window
        {
            Title = vm.AppName,
            Width = 360,
            SizeToContent = SizeToContent.Height,
            WindowStyle = WindowStyle.None,
            AllowsTransparency = true,
            Background = System.Windows.Media.Brushes.Transparent,
            Topmost = true,
            ShowInTaskbar = false,
            ShowActivated = false,
            FlowDirection = FlowDirection,
            Content = new Border
            {
                Background = (System.Windows.Media.Brush)FindResource("PanelBrush"),
                BorderBrush = (System.Windows.Media.Brush)FindResource("AccentBrush"),
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(16),
                Child = stack,
            },
        };
        var work = SystemParameters.WorkArea;
        toast.Left = work.Right - toast.Width - 16;
        toast.Top = work.Bottom - 190 - _toasts.Count * 12;
        toast.Loaded += (_, _) => toast.Top = work.Bottom - toast.ActualHeight - 16
                                              - (_toasts.Count - 1) * 12;
        toast.KeyDown += (_, e) =>
        {
            if (e.Key == System.Windows.Input.Key.Escape) CloseToast(vm.Id);
        };
        _toasts[vm.Id] = toast;
        toast.Show();
        var timer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(10) };
        timer.Tick += (_, _) => { timer.Stop(); CloseToast(vm.Id); };
        timer.Start();
    }

    private void CloseToast(string id)
    {
        if (_toasts.TryGetValue(id, out var toast))
        {
            _toasts.Remove(id);
            try { toast.Close(); } catch { }
        }
    }

    // ------------------------------------------------------------------ media

    private void OnPhoneMedia(DjnLink.Core.MediaState state)
    {
        PhoneMediaTitle.Tag = null;
        // Artist/app-only states are real (some players publish no
        // title): show what we have instead of "nothing playing".
        string title = !string.IsNullOrWhiteSpace(state.Title) ? state.Title
            : !string.IsNullOrWhiteSpace(state.Artist) ? state.Artist
            : !string.IsNullOrWhiteSpace(state.App) ? state.App
            : L10n.T("nothing_playing");
        PhoneMediaTitle.Text = title;
        string hint = state.Reason switch
        {
            "no_permission" => L10n.T("media_no_permission"),
            "sync_off" => L10n.T("media_sync_off"),
            "app_muted" => L10n.T("media_app_muted"),
            _ => "",
        };
        if (hint.Length > 0 && string.IsNullOrWhiteSpace(state.Title) &&
            string.IsNullOrWhiteSpace(state.Artist) &&
            string.IsNullOrWhiteSpace(state.App))
        {
            PhoneMediaDetail.Text = hint;
            return;
        }
        string pos = state.DurationMs > 0
            ? $"  •  {FormatMs(state.PositionMs)} / {FormatMs(state.DurationMs)}" : "";
        var parts = new[] { state.Artist, state.App }
            .Where(x => !string.IsNullOrWhiteSpace(x) && x != title);
        PhoneMediaDetail.Text =
            $"{(state.Playing ? "▶" : "⏸")} {string.Join("  •  ", parts)}{pos}" +
            $"  •  {DateTime.Now:HH:mm:ss}";
    }

    private void ClearPhoneMedia()
    {
        PhoneMediaTitle.Tag = null;
        PhoneMediaTitle.Text = L10n.T("nothing_playing");
        PhoneMediaDetail.Text = L10n.T("media_waiting");
    }

    private static string FormatMs(long ms)
    {
        var t = TimeSpan.FromMilliseconds(Math.Max(0, ms));
        return t.Hours > 0 ? t.ToString(@"h\:mm\:ss") : t.ToString(@"m\:ss");
    }

    private async Task PollPcMediaAsync()
    {
        if (_mediaPollRunning) return;
        _mediaPollRunning = true;
        try { await PollPcMediaCoreAsync(); }
        catch (Exception ex) { CrashLog.Write("PollPcMedia", ex); }
        finally { _mediaPollRunning = false; }
    }

    private async Task PollPcMediaCoreAsync()
    {
        var state = await PcMedia.GetStateAsync();
        PcMediaText.Tag = null;
        PcMediaText.Text = state is null
            ? L10n.T("nothing_playing")
            : $"{(state.Playing ? "▶" : "⏸")} {state.Title} — {state.Artist}";
        string key = state is null ? "" : $"{state.Title}|{state.Artist}|{state.Playing}";
        if (key != _lastPcMediaKey && TrustedPeer() is not null)
        {
            _lastPcMediaKey = key;
            try
            {
                await _host.SendMediaStateAsync(state ??
                    new DjnLink.Core.MediaState("", "", "", false, 0, 0));
            }
            catch { }
        }
    }

    private async Task MediaControlAsync(string action)
    {
        var peer = TrustedPeer();
        if (peer is null) { ShowError(L10n.T("err_no_peer")); return; }
        try { await _host.SendMediaControlAsync(peer.DeviceId, action); }
        catch (Exception ex) { ShowError(ex.Message); }
    }

    private async void MediaPlayPause_Click(object sender, RoutedEventArgs e) =>
        await MediaControlAsync("play_pause");
    private async void MediaNext_Click(object sender, RoutedEventArgs e) =>
        await MediaControlAsync("next");
    private async void MediaPrev_Click(object sender, RoutedEventArgs e) =>
        await MediaControlAsync("previous");
    private async void MediaVolUp_Click(object sender, RoutedEventArgs e) =>
        await MediaControlAsync("volume_up");
    private async void MediaVolDown_Click(object sender, RoutedEventArgs e) =>
        await MediaControlAsync("volume_down");
    private async void MediaMute_Click(object sender, RoutedEventArgs e) =>
        await MediaControlAsync("mute");

    // ------------------------------------------------------------ remote input

    private void OnRemoteInput(RemoteInput input)
    {
        if (!_settings.RemoteInputEnabled) return;
        // Consent integrity: never execute remote input while an approval
        // dialog is open or within 1s after it closes.
        if (_approvalOpen ||
            DateTimeOffset.Now - _approvalClosedAt < TimeSpan.FromSeconds(1))
            return;
        // Dedicated queue thread with move coalescing: SendInput must never
        // run on (or flood) the WPF dispatcher at touchpad rates.
        _remoteQueue.Enqueue(input);
        var now = DateTimeOffset.Now;
        if (now - _lastRemoteIndicatorAt > TimeSpan.FromMilliseconds(500))
        {
            _lastRemoteIndicatorAt = now;
            RemoteIndicator.Visibility = Visibility.Visible;
            _remoteHideTimer.Stop();
            _remoteHideTimer.Start();
        }
    }

    // ------------------------------------------------------- local quiet mode

    private void QuietButton_Click(object sender, RoutedEventArgs e) =>
        SetQuiet(!_settings.QuietMode);

    /// <summary>Purely local: suppresses this PC's own notification
    /// popups/toasts. Never sent to or set by the phone.</summary>
    private void SetQuiet(bool enabled)
    {
        bool changed = _settings.QuietMode != enabled;
        _settings.QuietMode = enabled;
        _settings.Save();
        RefreshQuietButton();
        if (changed)
        {
            SetupTrayIcon();
            Log(enabled ? "🔕 " + L10n.T("quiet_on") : "🔔 " + L10n.T("quiet_off"));
        }
        if (enabled)
            foreach (var id in _toasts.Keys.ToList()) CloseToast(id);
    }

    private void RefreshQuietButton() =>
        QuietButton.Content = (_settings.QuietMode ? "🔕 " : "🔔 ") + L10n.T("quiet");

    // ------------------------------------------------------------- send queue

    /// <summary>Explorer verb / --send entry: send now if a trusted phone is
    /// connected, otherwise queue with a clear status and flush on connect.</summary>
    public void QueueSendFile(string path, bool requireConfirm = false)
    {
        // Reject UNC/device paths BEFORE any filesystem touch: even
        // File.Exists on \\attacker\share triggers SMB authentication
        // (NetNTLMv2 leak) with no user interaction.
        if (string.IsNullOrWhiteSpace(path) ||
            path.StartsWith("\\\\") || path.StartsWith("//") ||
            path.StartsWith("/\\") || path.StartsWith("\\/") ||
            !Path.IsPathFullyQualified(path) ||
            path.IndexOf(':', 2) >= 0) // ADS / device stream syntax
            return;
        if (!File.Exists(path)) return;
        if (requireConfirm)
        {
            // One confirm at a time, rate-limited: a pipe flood must not
            // stack modals into approval fatigue. Default is No.
            if (_pipeConfirmOpen ||
                DateTimeOffset.Now - _lastPipeConfirmAt < TimeSpan.FromSeconds(2))
            {
                Log("⚠️ " + L10n.F("failed", Path.GetFileName(path)));
                return;
            }
            _pipeConfirmOpen = true;
            _lastPipeConfirmAt = DateTimeOffset.Now;
            try
            {
                ShowWindow();
                long size = 0;
                try { size = new FileInfo(path).Length; } catch { }
                string shownName = FileNames.Sanitize(Path.GetFileName(path));
                string shownFolder = Path.GetDirectoryName(path) ?? "";
                if (shownFolder.Length > 120) shownFolder = "…" + shownFolder[^120..];
                var answer = System.Windows.MessageBox.Show(this,
                    $"ابعت الملف ده للتليفون المقترن؟\n{shownName}\n{shownFolder}\n({TransferVm.FormatBytes(size)})",
                    L10n.T("app_title"), MessageBoxButton.YesNo,
                    MessageBoxImage.Question, MessageBoxResult.No);
                if (answer != MessageBoxResult.Yes) return;
            }
            finally { _pipeConfirmOpen = false; }
        }
        if (TrustedPeer() is not null)
        {
            _ = SendFilesAsync(new[] { path });
        }
        else
        {
            if (_sendQueue.Count >= 100)
            {
                Log("⚠️ " + L10n.F("failed", Path.GetFileName(path)));
                return;
            }
            _sendQueue.Enqueue(path);
            Log(L10n.F("queued_send", Path.GetFileName(path)));
            ShowWindow();
        }
    }

    private void FlushSendQueue()
    {
        if (_sendQueue.Count == 0 || TrustedPeer() is null) return;
        var files = new List<string>();
        while (_sendQueue.Count > 0) files.Add(_sendQueue.Dequeue());
        _ = SendFilesAsync(files.ToArray());
    }
}
