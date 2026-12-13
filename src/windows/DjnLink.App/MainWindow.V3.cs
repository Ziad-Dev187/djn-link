using System.Collections.ObjectModel;
using System.Diagnostics;
using System.IO;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media.Imaging;
using System.Windows.Threading;
using DjnLink.Core;
using PdfSharp.Drawing;
using PdfSharp.Pdf;
using Button = System.Windows.Controls.Button;
using MessageBox = System.Windows.MessageBox;

namespace DjnLink.App;

/// <summary>
/// Security center (paired devices + fingerprints, feature toggles,
/// panic, session/transfer log), manual-sync receive visibility, and
/// the document scanner to PDF. Protocol and pure logic live in Core;
/// this is presentation + PC actions.
/// </summary>
public partial class MainWindow
{
    private readonly ObservableCollection<DeviceVm> _securityDevices = new();
    private readonly ObservableCollection<ScanVm> _scans = new();
    private readonly DispatcherTimer _pcCamStatusTimer =
        new() { Interval = TimeSpan.FromMilliseconds(500) };
    private int _syncReceivedCount;
    private bool _v3Ready; // guards Perm_Changed while InitV3 sets checkbox states

    /// <summary>Manual-sync destination: the Sync subfolder of the
    /// receive folder. Derived, not a user setting (no auto-backup).</summary>
    private string SyncFolder =>
        StoragePaths.DefaultSyncFolder(_settings.ReceiveFolder);

    private void InitV3()
    {
        SecurityDevicesList.ItemsSource = _securityDevices;
        ScansList.ItemsSource = _scans;
        SecurityLogList.ItemsSource = _log;
        SecurityTransfersList.ItemsSource = _transfers;

        _host.Options.SyncFolder = SyncFolder;
        _host.Options.RemoteInputEnabled = _settings.RemoteInputEnabled;
        try { Directory.CreateDirectory(SyncFolder); }
        catch (Exception ex) { CrashLog.Write("SyncFolder.Create", ex); }

        PermPopupsCheck.IsChecked = _settings.NotificationPopupsEnabled;
        PermRemoteCheck.IsChecked = _settings.RemoteInputEnabled;
        PermClipboardCheck.IsChecked = _settings.ClipboardSync;

        RefreshSecurityDevices();
        _pcCamStatusTimer.Tick += (_, _) => RefreshPcCamStatus();
        _pcCamStatusTimer.Start();
        _v3Ready = true;
    }

    private void WireV3Events()
    {
        _host.SyncManifestHandled += (peer, result) => Ui(() => OnSyncManifest(peer, result));
        _host.PeerConnected += _ => Ui(RefreshSecurityDevices);
        _host.PeerDisconnected += _ => Ui(RefreshSecurityDevices);
        _host.PairingCompleted += (_, _, _) => Ui(RefreshSecurityDevices);
        _host.UnpairReceived += peer => Ui(() =>
        {
            _manuallyDisconnected.Add(peer.DeviceId);
            RefreshSecurityDevices();
            RefreshTrusted();
            RefreshPeers();
            RefreshStatus();
            Log(L10n.F("security_unpaired_by_phone", peer.Name));
        });
    }

    // --------------------------------------------------------- security center

    private bool _refreshingSecurityDevices;
    private void RefreshSecurityDevices()
    {
        // Reentrancy guard: clearing/re-selecting fires SelectionChanged;
        // nothing may re-enter this refresh from inside itself.
        if (_refreshingSecurityDevices) return;
        _refreshingSecurityDevices = true;
        try
        {
        string? selected = (SecurityDevicesList.SelectedItem as DeviceVm)?.DeviceId;
        _securityDevices.Clear();
        foreach (var d in _trusted.Devices)
        {
            bool connected = _host.Peers.Any(p => p.DeviceId == d.DeviceId && p.IsConnected);
            _securityDevices.Add(new DeviceVm
            {
                DeviceId = d.DeviceId, Name = d.Name,
                Display = $"{(connected ? "🟢" : "⚪")} {d.Name}  •  {d.Platform}\n" +
                          $"{L10n.T("fingerprint")}: {d.Fingerprint[..Math.Min(16, d.Fingerprint.Length)]}…  •  " +
                          $"{L10n.T("last_seen")}: {d.LastSeenAt:yyyy-MM-dd HH:mm}",
            });
        }
        var wanted = _securityDevices.FirstOrDefault(d => d.DeviceId == selected)
            ?? _securityDevices.FirstOrDefault();
        if (!ReferenceEquals(SecurityDevicesList.SelectedItem, wanted))
            SecurityDevicesList.SelectedItem = wanted;
        SecurityEmptyText.Visibility = _securityDevices.Count == 0
            ? Visibility.Visible : Visibility.Collapsed;
        }
        finally { _refreshingSecurityDevices = false; }
    }

    private void SecurityDisconnect_Click(object sender, RoutedEventArgs e)
    {
        if (SecurityDevicesList.SelectedItem is not DeviceVm device)
        {
            ShowError(L10n.T("security_pick_first"));
            return;
        }
        _manuallyDisconnected.Add(device.DeviceId);
        _host.Disconnect(device.DeviceId);
        Log(L10n.F("security_disconnected", device.Name));
        RefreshSecurityDevices();
        RefreshPeers();
        RefreshStatus();
    }

    private void SecurityUnpair_Click(object sender, RoutedEventArgs e)
    {
        if (SecurityDevicesList.SelectedItem is not DeviceVm device)
        {
            ShowError(L10n.T("security_pick_first"));
            return;
        }
        UnpairDevice(device);
        RefreshSecurityDevices();
    }

    private void Perm_Changed(object sender, RoutedEventArgs e)
    {
        if (!_v3Ready || _syncingCheckboxes) return; // programmatic sync, not the user
        _settings.NotificationPopupsEnabled = PermPopupsCheck.IsChecked == true;
        _settings.RemoteInputEnabled = PermRemoteCheck.IsChecked == true;
        _settings.ClipboardSync = PermClipboardCheck.IsChecked == true;
        _settings.Save();
        _host.Options.RemoteInputEnabled = _settings.RemoteInputEnabled;
        RemoteInputCheck.IsChecked = _settings.RemoteInputEnabled;
        ClipSyncCheck.IsChecked = _settings.ClipboardSync;
        SyncActivationCheckboxes();
        LogActivation("security_perms",
            $"popups={_settings.NotificationPopupsEnabled} remote={_settings.RemoteInputEnabled} " +
            $"clipboard={_settings.ClipboardSync}");
        RefreshActivation();
    }

    private void Panic_Click(object sender, RoutedEventArgs e)
    {
        var result = MessageBox.Show(this, L10n.T("panic_confirm"),
            L10n.T("security_title"), MessageBoxButton.YesNo, MessageBoxImage.Warning,
            MessageBoxResult.No);
        if (result != MessageBoxResult.Yes) return;
        foreach (var d in _trusted.Devices)
        {
            _manuallyDisconnected.Add(d.DeviceId);
        }
        int unpaired = _host.PanicDisconnectAll();
        RefreshTrusted();
        RefreshPeers();
        RefreshSecurityDevices();
        RefreshStatus();
        Log(L10n.F("panic_done", unpaired));
        Balloon(L10n.T("security_title"), L10n.F("panic_done", unpaired));
    }

    // ------------------------------------------------- manual sync visibility

    private void OnSyncManifest(PeerInfo peer, SyncManifestResult result)
    {
        _syncReceivedCount = 0;
        string report = L10n.F("sync_report",
            DateTime.Now.ToString("yyyy-MM-dd HH:mm"),
            result.Diff.TotalEntries, result.Diff.WantPaths.Count,
            TransferVm.FormatBytes(result.Diff.WantBytes),
            result.Diff.SkippedIdentical, "0");
        ShowSyncBatch(peer, result);
        Log($"🔄 {peer.Name}: {report}");
    }

    private void OnSyncFileReceived()
    {
        _syncReceivedCount++;
        RefreshSyncBatchBanner();
    }

    // ---------------------------------------------------------------- scanner

    private readonly SemaphoreSlim _scanGate = new(2, 2);
    private void OnScanReceived(ReceivedFile file)
    {
        _ = Task.Run(async () =>
        {
            await _scanGate.WaitAsync();
            try
            {
                string pdfName = Path.GetFileNameWithoutExtension(file.Name) + ".pdf";
                string scans = StoragePaths.ScansFolder(_host.Options.ReceiveFolder);
                Directory.CreateDirectory(scans);
                string pdfPath = FileNames.UniquePath(scans, pdfName);
                ConvertImageToPdf(file.Path, pdfPath);
                Ui(() =>
                {
                    _scans.Insert(0, new ScanVm { PdfPath = pdfPath, Name = Path.GetFileName(pdfPath) });
                    while (_scans.Count > 50) _scans.RemoveAt(_scans.Count - 1);
                    _received.Insert(0, new ReceivedVm
                        { Path = pdfPath, Name = Path.GetFileName(pdfPath), Kind = "scan" });
                    while (_received.Count > 100) _received.RemoveAt(_received.Count - 1);
                    OnArrival(new ReceivedFile(file.Peer, pdfPath,
                        Path.GetFileName(pdfPath), new FileInfo(pdfPath).Length,
                        "scan", 0, ""));
                    ScannerStatusText.Text = L10n.F("scan_done", Path.GetFileName(pdfPath));
                    Log(L10n.F("scan_done", Path.GetFileName(pdfPath)));
                });
            }
            catch (Exception ex)
            {
                Ui(() =>
                {
                    ScannerStatusText.Text = L10n.F("scan_failed", ex.Message);
                    Log(L10n.F("scan_failed", ex.Message));
                });
            }
            finally { _scanGate.Release(); }
        });
    }

    /// <summary>One image -> one clean PDF page (A4, orientation by aspect).</summary>
    private static void ConvertImageToPdf(string imagePath, string pdfPath)
    {
        var info = new FileInfo(imagePath);
        if (!info.Exists || info.Length > 64 * 1024 * 1024)
            throw new InvalidOperationException("scan image too large");
        string ext = Path.GetExtension(imagePath).ToLowerInvariant();
        if (ext is not (".jpg" or ".jpeg" or ".png" or ".bmp" or ".gif"))
            throw new InvalidOperationException("unsupported scan image type");
        using (var fs = File.OpenRead(imagePath))
        {
            var decoder = BitmapDecoder.Create(fs,
                BitmapCreateOptions.DelayCreation, BitmapCacheOption.None);
            var frame = decoder.Frames.FirstOrDefault()
                ?? throw new InvalidOperationException("invalid scan image");
            if (frame.PixelWidth <= 0 || frame.PixelHeight <= 0 ||
                frame.PixelWidth > 8000 || frame.PixelHeight > 8000 ||
                (long)frame.PixelWidth * frame.PixelHeight > 40_000_000)
                throw new InvalidOperationException("scan image dimensions too large");
        }
        using var document = new PdfDocument();
        document.Info.Title = Path.GetFileNameWithoutExtension(pdfPath);
        document.Info.Creator = "Djn Link";
        var page = document.AddPage();
        using var image = XImage.FromFile(imagePath);
        bool landscape = image.PixelWidth > image.PixelHeight;
        page.Width = XUnit.FromMillimeter(landscape ? 297 : 210);
        page.Height = XUnit.FromMillimeter(landscape ? 210 : 297);
        using var gfx = XGraphics.FromPdfPage(page);
        double margin = XUnit.FromMillimeter(10).Point;
        double maxW = page.Width.Point - margin * 2;
        double maxH = page.Height.Point - margin * 2;
        double scale = Math.Min(maxW / image.PixelWidth, maxH / image.PixelHeight);
        double w = image.PixelWidth * scale;
        double h = image.PixelHeight * scale;
        gfx.DrawImage(image, (page.Width.Point - w) / 2, (page.Height.Point - h) / 2, w, h);
        document.Save(pdfPath);
        // Peer-content-derived: same MOTW as a direct receive.
        DjnLink.Core.LinkHost.StampMarkOfTheWeb(pdfPath);
    }

    private void OpenScan_Click(object sender, RoutedEventArgs e)
    {
        if (ScansList.SelectedItem is not ScanVm scan)
        {
            ScannerStatusText.Text = L10n.T("scanner_pick_first");
            return;
        }
        if (!File.Exists(scan.PdfPath))
        {
            ScannerStatusText.Text = L10n.F("scan_failed", scan.Name);
            return;
        }
        try { Process.Start(new ProcessStartInfo(scan.PdfPath) { UseShellExecute = true }); }
        catch (Exception ex)
        {
            ScannerStatusText.Text = L10n.F("scan_failed", ex.Message);
            Log("⚠️ " + ex.Message);
        }
    }

    private void OpenScanFolder_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            string scans = StoragePaths.ScansFolder(_host.Options.ReceiveFolder);
            OpenFolderInExplorer(scans);
        }
        catch (Exception ex)
        {
            ScannerStatusText.Text = L10n.F("scan_failed", ex.Message);
            Log("⚠️ " + ex.Message);
        }
    }
}
