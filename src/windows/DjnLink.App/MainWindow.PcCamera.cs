using System.Collections.ObjectModel;
using System.Diagnostics;
using System.IO;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media.Imaging;
using System.Windows.Threading;
using DjnLink.Core;
using Button = System.Windows.Controls.Button;

namespace DjnLink.App;

/// <summary>
/// v0.5: laptop camera -> phone (the lead camera direction), prominent
/// photo/document arrivals, and the Desktop receive folder.
///
/// Phone->PC camera preview does not exist: the PC never requests or
/// renders phone camera frames.
/// </summary>
public partial class MainWindow
{
    private readonly ObservableCollection<ArrivalVm> _arrivals = new();
    private PcCameraCapture? _pcCam;
    private string? _pcCamDeviceId;
    private bool _pcCamStarting;
    private bool _pcCamStopping;
    private int _pcCamGeneration;
    private readonly SemaphoreSlim _pcCamSendGate = new(1, 1);
    private readonly DispatcherTimer _pcCamMaxTimer =
        new() { Interval = TimeSpan.FromMinutes(30) };
    private string? _pcCamLastError;
    private DateTimeOffset _pcCamPreviewAt = DateTimeOffset.MinValue;
    private Window? _arrivalToast;
    private TextBlock? _arrivalToastTitle;
    private TextBlock? _arrivalToastBody;
    private ArrivalVm? _arrivalToastItem;
    private int _arrivalToastCount;
    private readonly DispatcherTimer _arrivalToastTimer =
        new() { Interval = TimeSpan.FromSeconds(12) };
    private ArrivalVm? _latestArrival;

    private void InitPcCamera()
    {
        ArrivalsList.ItemsSource = _arrivals;
        _arrivalToastTimer.Tick += (_, _) =>
        {
            _arrivalToastTimer.Stop();
            CloseArrivalToast();
        };
        _pcCamMaxTimer.Tick += (_, _) =>
        {
            _pcCamMaxTimer.Stop();
            Log("📷 " + L10n.T("pccam_stopped_by_phone"));
            Balloon(L10n.T("app_title"), L10n.T("pccam_stopped_by_phone"));
            _ = StopPcCameraAsync(sendAck: true, announce: true);
        };
        _host.PcWebcamStartRequested += (peer, w, h, fps) => Ui(() =>
        {
            Log("📷 " + L10n.T("pccam_requested"));
            SetPcCamInlineStatus(L10n.T("pccam_requested"));
            _ = StartPcCameraFromPhoneAsync(peer, w, h, fps);
        });
        _host.PcWebcamStopRequested += peer => Ui(() =>
        {
            if (_pcCamDeviceId == peer.DeviceId && (_pcCam is not null || _pcCamStarting))
            {
                Log("📷 " + L10n.T("pccam_stopped_by_phone"));
                _ = StopPcCameraAsync(sendAck: true, announce: false);
            }
            else
            {
                // Idempotent: phone stopped a stream we already ended.
                // Answer once so its preview closes, never loop.
                _host.WebcamGate.MarkStopped(peer.DeviceId, WebcamDirection.Pc);
                _ = SafeSendStoppedAckAsync(peer.DeviceId);
            }
        });
        _host.PeerDisconnected += peer => Ui(() =>
        {
            if (_pcCamDeviceId == peer.DeviceId)
                _ = StopPcCameraAsync(sendAck: false, announce: false);
            RefreshPcCamStatus();
        });
        RefreshReceiveFolderUi();
        LoadRecentArrivals();
        _ = RefreshPcCameraListAsync();
        RefreshPcCamStatus();
        RefreshArrivalsEmpty();
    }

    private async Task SafeSendStoppedAckAsync(string deviceId)
    {
        try
        {
            await _host.SendWebcamStoppedAsync(deviceId, WebcamDirection.Pc);
        }
        catch { /* peer may already be gone */ }
    }

    // ---------------------------------------------------------- camera list

    private async Task RefreshPcCameraListAsync()
    {
        try
        {
            var cameras = await PcCameraCapture.EnumerateAsync();
            Ui(() =>
            {
                PcCamNameText.Tag = null;
                PcCamNameText.Text = cameras.Count == 0
                    ? L10n.T("pccam_no_camera_found")
                    : L10n.F("pccam_camera_name", cameras[0].Name) +
                      (cameras.Count > 1 ? $" (+{cameras.Count - 1})" : "");
            });
        }
        catch (Exception ex)
        {
            Ui(() =>
            {
                PcCamNameText.Tag = null;
                PcCamNameText.Text = L10n.F("pccam_failed", ex.Message);
            });
        }
    }

    private async void PcCamRefreshCameras_Click(object sender, RoutedEventArgs e) =>
        await RefreshPcCameraListAsync();

    private void PcCamOpenPrivacy_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            Process.Start(new ProcessStartInfo("ms-settings:privacy-webcam")
                { UseShellExecute = true });
        }
        catch (Exception ex) { SetPcCamInlineStatus(ex.Message); }
    }

    private readonly HashSet<string> _pcCamConsentPending = new();

    private async Task StartPcCameraFromPhoneAsync(PeerInfo peer,
        int width, int height, int fps)
    {
        if (_pcCam is not null && _pcCamDeviceId == peer.DeviceId)
        {
            await StartPcCameraAsync(peer, width, height, fps, announce: false);
            return;
        }
        // No stream steal: another device's live camera is not redirected.
        if ((_pcCam is not null || _pcCamStarting) &&
            _pcCamDeviceId is not null && _pcCamDeviceId != peer.DeviceId)
        {
            await SafeSendStoppedAckAsync(peer.DeviceId);
            return;
        }
        {
            // One pending consent per peer, 30s timeout: request floods
            // must not queue endless modal dialogs.
            if (!_pcCamConsentPending.Add(peer.DeviceId)) return;
            bool allowed;
            try
            {
                ShowWindow();
                using var consentCts = new CancellationTokenSource(
                    TimeSpan.FromSeconds(30));
                allowed = await ShowApprovalDialogAsync(
                    L10n.T("app_title"),
                    $"📷 {peer.Name} بيطلب يشغّل كاميرا اللاب ويشوفها على التليفون.\nتسمح؟",
                    "اسمح", "ارفض", consentCts.Token);
            }
            finally { _pcCamConsentPending.Remove(peer.DeviceId); }
            // Revalidate after approval: stale consent for a disconnected /
            // untrusted peer or a changed setting never starts the camera.
            bool stillValid = peer.IsConnected && peer.IsTrusted &&
                _host.Peers.Any(p => p.DeviceId == peer.DeviceId &&
                                     p.IsConnected && p.IsTrusted);
            if (!allowed || !stillValid)
            {
                _host.WebcamGate.MarkStopped(peer.DeviceId, WebcamDirection.Pc);
                await SafeSendStoppedAckAsync(peer.DeviceId);
                Log("📷 " + L10n.T("pccam_stopped_by_phone"));
                return;
            }
        }
        Balloon(L10n.T("app_title"), "📷 " + L10n.T("pccam_requested"));
        await StartPcCameraAsync(peer, width, height, fps, announce: false);
    }

    // ------------------------------------------------------------- start/stop

    private async void PcCamToggle_Click(object sender, RoutedEventArgs e)
    {
        if (_pcCam is not null || _pcCamStarting)
        {
            await StopPcCameraAsync(sendAck: true, announce: true);
            return;
        }
        var peer = TrustedPeer();
        if (peer is null)
        {
            SetPcCamInlineStatus(L10n.T("pccam_no_peer"));
            return;
        }
        await StartPcCameraAsync(peer, 1280, 720, 15, announce: true);
    }

    internal async Task StartPcCameraAsync(PeerInfo peer,
        int width, int height, int fps, bool announce)
    {
        if (_pcCamStarting || _pcCamStopping) return;
        _pcCamStarting = true;
        int generation = ++_pcCamGeneration;
        try
        {
        await StartPcCameraCoreAsync(peer, width, height, fps, announce, generation);
        }
        finally
        {
            if (generation == _pcCamGeneration) _pcCamStarting = false;
            RefreshPcCamStatus();
            RefreshActivation();
        }
    }

    private async Task StartPcCameraCoreAsync(PeerInfo peer,
        int width, int height, int fps, bool announce, int generation)
    {
        if (_pcCam is not null && _pcCamDeviceId == peer.DeviceId)
        {
            // Already streaming to this phone: re-send the ack so its
            // preview (re)opens, but never restart capture.
            try
            {
                await _host.SendWebcamStartedAsync(peer.DeviceId,
                    WebcamDirection.Pc, _pcCam.Width, _pcCam.Height, _pcCam.Fps);
            }
            catch { }
            RefreshPcCamStatus();
            return;
        }
        if (_pcCam is not null)
            await StopPcCameraAsync(sendAck: true, announce: true);

        if (!_host.TryBeginPcWebcam(peer.DeviceId))
        {
            RefreshPcCamStatus();
            return;
        }

        _pcCamDeviceId = peer.DeviceId;
        _pcCamLastError = null;
        SetPcCamInlineStatus(L10n.T("pccam_starting"));
        RefreshPcCamStatus();
        var capture = new PcCameraCapture();
        try
        {
            if (announce)
            {
                try
                {
                    await _host.SendPcWebcamAnnounceAsync(
                        peer.DeviceId, width, height, fps);
                }
                catch { /* started ack below is the authoritative signal */ }
            }
            capture.FrameJpeg += (jpeg, w, h) =>
                _ = OnPcCamFrameAsync(peer.DeviceId, capture, jpeg, w, h);
            capture.Failed += error => Ui(() =>
            {
                _pcCamLastError = PcCamErrorText(error);
                Log("⚠️ " + _pcCamLastError);
                _ = StopPcCameraAsync(sendAck: true, announce: true);
            });
            await capture.StartAsync(width, height, fps);
            if (generation != _pcCamGeneration || _pcCamStopping)
            {
                try { await capture.StopAsync(); } catch { }
                capture.Dispose();
                return;
            }
            _pcCam = capture;
            _pcCamMaxTimer.Stop();
            _pcCamMaxTimer.Start();
            PcCamNameText.Tag = null;
            PcCamNameText.Text = L10n.F("pccam_camera_name", capture.CameraName);
            await _host.SendWebcamStartedAsync(peer.DeviceId,
                WebcamDirection.Pc, capture.Width, capture.Height, capture.Fps);
            Log("📷 " + L10n.F("pccam_live", capture.Width, capture.Height,
                capture.Fps));
        }
        catch (Exception ex)
        {
            var error = ex as PcCameraException
                        ?? PcCameraCapture.Classify(ex, "camera start failed");
            _pcCamLastError = PcCamErrorText(error);
            SetPcCamInlineStatus(_pcCamLastError);
            Log("⚠️ " + _pcCamLastError);
            try { await capture.StopAsync(); } catch { }
            if (ReferenceEquals(_pcCam, capture)) _pcCam = null;
            _pcCamDeviceId = null;
            _host.WebcamGate.MarkStopped(peer.DeviceId, WebcamDirection.Pc);
            await SafeSendStoppedAckAsync(peer.DeviceId);
        }
        finally
        {
            RefreshPcCamStatus();
            RefreshActivation();
        }
    }

    internal async Task StopPcCameraAsync(bool sendAck, bool announce)
    {
        if (_pcCamStopping) return;
        var capture = _pcCam;
        string? deviceId = _pcCamDeviceId;
        if (capture is null && deviceId is null && !_pcCamStarting)
        {
            RefreshPcCamStatus();
            return;
        }
        _pcCamStopping = true;
        _pcCamGeneration++;
        _pcCamMaxTimer.Stop();
        try
        {
            _pcCam = null;
            _pcCamDeviceId = null;
            if (capture is not null)
            {
                try { await capture.StopAsync(); } catch { }
                capture.Dispose();
            }
            if (deviceId is not null)
            {
                if (announce && sendAck)
                {
                    try { await _host.SendPcWebcamStopAnnounceAsync(deviceId); }
                    catch { }
                }
                if (sendAck) await SafeSendStoppedAckAsync(deviceId);
                else _host.WebcamGate.MarkStopped(deviceId, WebcamDirection.Pc);
            }
        }
        finally
        {
            _pcCamStopping = false;
            _pcCamStarting = false;
            RefreshPcCamStatus();
            RefreshActivation();
        }
    }

    private async Task OnPcCamFrameAsync(string deviceId,
        PcCameraCapture capture, byte[] jpeg, int width, int height)
    {
        if (!ReferenceEquals(_pcCam, capture)) return;
        if (!await _pcCamSendGate.WaitAsync(0)) return; // drop, never queue stale video
        try
        {
            if (ReferenceEquals(_pcCam, capture))
                await _host.SendWebcamFrameAsync(deviceId, jpeg, width, height);
        }
        catch { /* shed frames are counted in Core; stream continues */ }
        finally { _pcCamSendGate.Release(); }

        // Local preview at ~5 fps: proof the camera is really capturing,
        // without burning the UI thread decoding every frame.
        var now = DateTimeOffset.Now;
        if (now - _pcCamPreviewAt < TimeSpan.FromMilliseconds(200)) return;
        _pcCamPreviewAt = now;
        try
        {
            var bitmap = DecodeWebcamJpeg(jpeg);
            Ui(() => PcCamImage.Source = bitmap);
        }
        catch { /* preview decode failure never stops the stream */ }
    }

    private static BitmapSource DecodeWebcamJpeg(byte[] jpeg)
    {
        var image = new BitmapImage();
        using (var ms = new MemoryStream(jpeg, writable: false))
        {
            image.BeginInit();
            image.CacheOption = BitmapCacheOption.OnLoad;
            image.StreamSource = ms;
            image.EndInit();
        }
        image.Freeze();
        return image;
    }

    private string PcCamErrorText(PcCameraException error) => error.Kind switch
    {
        PcCameraErrorKind.NoCamera => L10n.T("pccam_no_camera"),
        PcCameraErrorKind.PrivacyBlocked => L10n.T("pccam_privacy"),
        PcCameraErrorKind.InUse => L10n.T("pccam_in_use"),
        _ => L10n.F("pccam_failed", error.Message),
    };

    private void SetPcCamInlineStatus(string text)
    {
        PcCamStatusText.Tag = null;
        PcCamStatusText.Text = text;
    }

    internal void RefreshPcCamStatus()
    {
        if (!Dispatcher.CheckAccess()) { Ui(RefreshPcCamStatus); return; }
        var now = DateTimeOffset.Now;
        var s = _host.WebcamGate.Snapshot(now, WebcamDirection.Pc);
        bool active = _pcCam is not null || _pcCamStarting;
        PcCamIndicator.Visibility = active ? Visibility.Visible : Visibility.Collapsed;
        PcCamLiveBadge.Visibility = active ? Visibility.Visible : Visibility.Collapsed;
        PcCamToggleButton.Content = active
            ? L10n.T("pccam_stop") : L10n.T("pccam_start");
        PcCamPrivacyButton.Visibility =
            _pcCamLastError == L10n.T("pccam_privacy")
                ? Visibility.Visible : Visibility.Collapsed;

        string status;
        if (_pcCamStarting) status = L10n.T("pccam_starting");
        else if (_pcCam is not null)
            status = L10n.F("pccam_live", s.Width, s.Height,
                s.FramesPerSecond.ToString("0.#"));
        else if (_pcCamLastError is not null) status = _pcCamLastError;
        else status = L10n.T("pccam_idle");
        SetPcCamInlineStatus(status);

        string last = s.LastSentAt is { } at
            ? L10n.F("webcam_last_frame",
                Math.Max(0, (int)(now - at).TotalSeconds))
            : L10n.T("webcam_no_frames_yet");
        long captured = _pcCam?.FramesCaptured ?? 0;
        PcCamDiagnosticsText.Text = L10n.F("pccam_diagnostics",
            captured, s.FramesSent, s.FramesDropped,
            TransferVm.FormatBytes(s.BytesSent),
            s.FramesPerSecond.ToString("0.#"), last);
    }

    // ------------------------------------------------- receive folder (Desktop)

    internal void RefreshReceiveFolderUi()
    {
        string folder = _settings.ReceiveFolder;
        HomeReceiveFolderText.Text = folder;
        TransferReceiveFolderText.Text = folder;
        CameraReceiveFolderText.Text = folder;
    }

    private void OpenReceiveFolderButton_Click(object sender, RoutedEventArgs e) =>
        OpenFolderInExplorer(_settings.ReceiveFolder);

    internal void OpenFolderInExplorer(string folder)
    {
        try
        {
            Directory.CreateDirectory(folder);
            if (!Directory.Exists(folder)) return;
            string explorer = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.Windows),
                "explorer.exe");
            Process.Start(new ProcessStartInfo(explorer, $"\"{folder}\"")
                { UseShellExecute = false });
        }
        catch (Exception ex) { ShowError(ex.Message); }
    }

    internal static void OpenFileInExplorer(string path)
    {
        // Select the file in its folder: the user sees exactly where it is.
        if (!File.Exists(path)) return;
        string explorer = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.Windows),
            "explorer.exe");
        Process.Start(new ProcessStartInfo(explorer,
            $"/select,\"{path}\"") { UseShellExecute = false });
    }

    // ------------------------------------------------------------- arrivals

    private void LoadRecentArrivals()
    {
        try
        {
            var files = new List<(string Path, string Kind, DateTime At)>();
            foreach (var (folder, kind) in new[]
            {
                (StoragePaths.PhotosFolder(_settings.ReceiveFolder), "photo"),
                (StoragePaths.ScansFolder(_settings.ReceiveFolder), "scan"),
            })
            {
                if (!Directory.Exists(folder)) continue;
                foreach (string path in Directory.EnumerateFiles(folder).Take(500))
                {
                    if (path.EndsWith(".part", StringComparison.OrdinalIgnoreCase) ||
                        path.EndsWith(".json", StringComparison.OrdinalIgnoreCase))
                        continue;
                    files.Add((path, kind, File.GetLastWriteTime(path)));
                }
            }
            foreach (var file in files.OrderByDescending(f => f.At).Take(30))
                _arrivals.Add(MakeArrivalVm(file.Path, file.Kind, file.At));
        }
        catch (Exception ex) { CrashLog.Write("LoadRecentArrivals", ex); }
    }

    private ArrivalVm MakeArrivalVm(string path, string kind, DateTime? at = null)
    {
        BitmapImage? thumb = null;
        string ext = Path.GetExtension(path).ToLowerInvariant();
        if (ext is ".jpg" or ".jpeg" or ".png" or ".webp" or ".bmp" &&
            File.Exists(path) && new FileInfo(path).Length <= 64 * 1024 * 1024)
        {
            try
            {
                using var fs = File.OpenRead(path);
                var decoder = BitmapDecoder.Create(fs,
                    BitmapCreateOptions.DelayCreation, BitmapCacheOption.None);
                var frame = decoder.Frames.FirstOrDefault();
                if (frame is not null && frame.PixelWidth <= 8192 &&
                    frame.PixelHeight <= 8192 &&
                    (long)frame.PixelWidth * frame.PixelHeight <= 40_000_000)
                {
                    fs.Position = 0;
                    thumb = new BitmapImage();
                    thumb.BeginInit();
                    thumb.CacheOption = BitmapCacheOption.OnLoad;
                    thumb.DecodePixelWidth = 160;
                    thumb.DecodePixelHeight = 160;
                    thumb.StreamSource = fs;
                    thumb.EndInit();
                    thumb.Freeze();
                }
            }
            catch { thumb = null; }
        }
        return new ArrivalVm
        {
            Path = path,
            Name = Path.GetFileName(path),
            Kind = kind,
            KindLabel = L10n.T("kind_" + (kind is "photo" or "scan" or "sync"
                ? kind : "file")),
            TimeText = (at ?? DateTime.Now).ToString("yyyy-MM-dd HH:mm"),
            Thumb = thumb,
        };
    }

    /// <summary>Every arrival lands visibly: camera-tab list + inline
    /// banner + toast with open actions (coalesced for sync bursts).</summary>
    internal void OnArrival(ReceivedFile file)
    {
        var vm = MakeArrivalVm(file.Path, file.Kind);
        _arrivals.Insert(0, vm);
        while (_arrivals.Count > 50) _arrivals.RemoveAt(_arrivals.Count - 1);
        _latestArrival = vm;
        RefreshArrivalsEmpty();

        string title = file.Kind switch
        {
            "photo" or "clipboard_image" => L10n.F("arrival_photo", file.Name),
            "scan" => L10n.F("arrival_scan", file.Name),
            _ => L10n.F("arrival_file", file.Name),
        };
        ArrivalBannerText.Text = title + "\n" +
            L10n.F("arrival_saved_in", vm.Folder);
        ArrivalBanner.Visibility = Visibility.Visible;
        Log("📥 " + title);
        ShowArrivalToast(vm, title);
    }

    private void RefreshArrivalsEmpty() =>
        ArrivalsEmptyText.Visibility = _arrivals.Count == 0
            ? Visibility.Visible : Visibility.Collapsed;

    private void ArrivalBannerClose_Click(object sender, RoutedEventArgs e) =>
        ArrivalBanner.Visibility = Visibility.Collapsed;

    private void ArrivalOpenLatest_Click(object sender, RoutedEventArgs e)
    {
        if (_latestArrival is not null) OpenArrival(_latestArrival);
    }

    private void ArrivalOpenLatestFolder_Click(object sender, RoutedEventArgs e)
    {
        if (_latestArrival is not null)
            OpenFolderInExplorer(_latestArrival.Folder);
    }

    private void ArrivalOpen_Click(object sender, RoutedEventArgs e)
    {
        if ((sender as Button)?.DataContext is ArrivalVm vm) OpenArrival(vm);
    }

    private void ArrivalFolder_Click(object sender, RoutedEventArgs e)
    {
        if ((sender as Button)?.DataContext is ArrivalVm vm)
            OpenFolderInExplorer(vm.Folder);
    }

    private void ArrivalsList_DoubleClick(object sender,
        System.Windows.Input.MouseButtonEventArgs e)
    {
        if (ArrivalsList.SelectedItem is ArrivalVm vm) OpenArrival(vm);
    }

    private void OpenArrival(ArrivalVm vm)
    {
        if (!File.Exists(vm.Path))
        {
            ShowError(L10n.F("scan_failed", vm.Name));
            return;
        }
        if (!ConfirmOpenReceived(vm.Path)) return;
        try
        {
            Process.Start(new ProcessStartInfo(vm.Path)
                { UseShellExecute = true });
        }
        catch (Exception ex) { ShowError(ex.Message); }
    }

    // ------------------------------------------------------------ arrival toast

    private void ShowArrivalToast(ArrivalVm vm, string title)
    {
        if (_settings.QuietMode) return; // inline banner/list still show it
        _arrivalToastCount++;
        if (_arrivalToast is null)
        {
            // Freeze the displayed item: later arrivals only bump the
            // count, so a click can never open a swapped-in second file.
            _arrivalToastItem = vm;
            _arrivalToastTitle = new TextBlock
            {
                FontWeight = FontWeights.Bold, FontSize = 15,
                TextWrapping = TextWrapping.Wrap,
            };
            _arrivalToastBody = new TextBlock { TextWrapping = TextWrapping.Wrap };
            var stack = new StackPanel { Margin = new Thickness(14) };
            var header = new DockPanel();
            var close = new Button
            {
                Content = "✕",
                ToolTip = L10n.T("close"),
                Padding = new Thickness(8, 2, 8, 2),
            };
            DockPanel.SetDock(close, Dock.Right);
            close.Click += (_, _) => CloseArrivalToast();
            header.Children.Add(close);
            header.Children.Add(new TextBlock
            {
                Text = L10n.T("app_title"), FontSize = 11,
                Foreground = (System.Windows.Media.Brush)FindResource("MutedBrush"),
            });
            stack.Children.Add(header);
            stack.Children.Add(_arrivalToastTitle);
            stack.Children.Add(_arrivalToastBody);
            var buttons = new WrapPanel
            {
                HorizontalAlignment = System.Windows.HorizontalAlignment.Right,
                Margin = new Thickness(0, 8, 0, 0),
            };
            var openFile = new Button
            {
                Content = L10n.T("arrival_open_file"),
                Style = (Style)FindResource("GoldButton"),
            };
            openFile.Click += (_, _) =>
            {
                if (_arrivalToastItem is not null) OpenArrival(_arrivalToastItem);
                CloseArrivalToast();
            };
            var openFolder = new Button
            {
                Content = L10n.T("arrival_open_folder"),
            };
            openFolder.Click += (_, _) =>
            {
                if (_arrivalToastItem is not null)
                    OpenFileInExplorer(_arrivalToastItem.Path);
                CloseArrivalToast();
            };
            buttons.Children.Add(openFile);
            buttons.Children.Add(openFolder);
            stack.Children.Add(buttons);

            _arrivalToast = new Window
            {
                Title = L10n.T("app_title"),
                Width = 380,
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
            _arrivalToast.KeyDown += (_, e) =>
            {
                if (e.Key == System.Windows.Input.Key.Escape) CloseArrivalToast();
            };
            var work = SystemParameters.WorkArea;
            _arrivalToast.Left = work.Right - _arrivalToast.Width - 16;
            _arrivalToast.Top = work.Bottom - 220;
            _arrivalToast.Loaded += (_, _) =>
            {
                if (_arrivalToast is not null)
                    _arrivalToast.Top = work.Bottom - _arrivalToast.ActualHeight - 16;
            };
            _arrivalToast.Show();
        }
        if (_arrivalToastCount == 1)
        {
            _arrivalToastTitle!.Text = title;
            _arrivalToastBody!.Text = L10n.F("arrival_saved_in", vm.Folder);
        }
        else
        {
            _arrivalToastBody!.Text =
                L10n.F("arrival_saved_in", _arrivalToastItem!.Folder) +
                $" (+{_arrivalToastCount - 1})";
        }
        _arrivalToastTimer.Stop();
        _arrivalToastTimer.Start();
    }

    private void CloseArrivalToast()
    {
        _arrivalToastTimer.Stop();
        _arrivalToastCount = 0;
        try { _arrivalToast?.Close(); } catch { }
        _arrivalToast = null;
    }
}
