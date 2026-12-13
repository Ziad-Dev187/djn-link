using System.IO;
using System.Windows;
using System.Windows.Controls;
using DjnLink.Core;
using Button = System.Windows.Controls.Button;

namespace DjnLink.App;

/// <summary>
/// Transfer cancellation + manual-sync batch notice. Every active/
/// queued send and receive shows progress with «إلغاء», plus «إلغاء
/// الكل». Cancelling a receive discards the partial and tells the
/// phone (transfer_cancel); cancelling a send stops between chunks.
/// A manual-sync batch gets a visible banner with cancel, and
/// cancelling it refuses further sync offers until resumed.
/// </summary>
public partial class MainWindow
{
    private readonly HashSet<string> _queuedSendCancelled = new();
    private string? _syncBatchDeviceId;
    private int _syncBatchWant;
    private long _syncBatchBytes;
    private bool _syncBatchCancelled;

    private void WireTransferCancelEvents()
    {
        _host.TransferCancelled += info => Ui(() =>
        {
            var vm = _transfers.FirstOrDefault(t => t.TransferId == info.TransferId);
            if (vm is not null)
            {
                vm.CanCancel = false;
                vm.State = L10n.T("transfer_cancelled").Split(':')[0];
            }
            string notice = L10n.F(info.ByPeer
                ? "transfer_cancelled_by_phone" : "transfer_cancelled", info.Name);
            Log("🛑 " + notice);
            ArrivalBannerText.Text = notice;
            ArrivalBanner.Visibility = Visibility.Visible;
            if (info.Kind == "sync") RefreshSyncBatchBanner();
        });
    }

    private async void CancelTransfer_Click(object sender, RoutedEventArgs e)
    {
        if ((sender as Button)?.DataContext is not TransferVm vm) return;
        vm.CanCancel = false;
        // Queued send that has not reached Core yet: mark and skip it.
        if (_queuedSendCancelled.Count < 1000)
            if (_queuedSendCancelled.Count < 1000)
                _queuedSendCancelled.Add(vm.TransferId);
        bool cancelled = false;
        try { cancelled = await _host.CancelTransferAsync(vm.TransferId); }
        catch (Exception ex) { Log("⚠️ " + ex.Message); }
        if (!cancelled && vm.State == L10n.T("transfer_queued"))
        {
            vm.State = L10n.T("transfer_cancelled").Split(':')[0];
            Log("🛑 " + L10n.F("transfer_cancelled", vm.Name));
        }
    }

    private async void CancelAllTransfers_Click(object sender, RoutedEventArgs e)
    {
        foreach (var vm in _transfers.Where(t => t.CanCancel))
        {
            if (_queuedSendCancelled.Count < 1000)
            if (_queuedSendCancelled.Count < 1000)
                _queuedSendCancelled.Add(vm.TransferId);
            vm.CanCancel = false;
        }
        try
        {
            int cancelled = await _host.CancelAllTransfersAsync();
            Log("🛑 " + L10n.F("transfer_cancelled", $"({cancelled})"));
            if (_syncBatchDeviceId is not null &&
                _host.IsSyncSuppressed(_syncBatchDeviceId))
            {
                _syncBatchCancelled = true;
                RefreshSyncBatchBanner();
            }
        }
        catch (Exception ex) { Log("⚠️ " + ex.Message); }
    }

    // ------------------------------------------------------------ sync batch

    internal void ShowSyncBatch(PeerInfo peer, SyncManifestResult result)
    {
        _syncBatchDeviceId = peer.DeviceId;
        _syncBatchWant = result.Diff.WantPaths.Count;
        _syncBatchBytes = result.Diff.WantBytes;
        _syncBatchCancelled = false;
        if (_syncBatchWant > 0) RefreshSyncBatchBanner();
        else SyncBatchBanner.Visibility = Visibility.Collapsed;
    }

    internal void RefreshSyncBatchBanner()
    {
        if (_syncBatchDeviceId is null) return;
        SyncResumeButton.Visibility = _syncBatchCancelled
            ? Visibility.Visible : Visibility.Collapsed;
        SyncBatchText.Text = _syncBatchCancelled
            ? L10n.T("sync_batch_cancelled")
            : L10n.F("sync_batch_notice", _syncBatchWant,
                TransferVm.FormatBytes(_syncBatchBytes), _syncReceivedCount);
        SyncBatchBanner.Visibility =
            _syncBatchCancelled || _syncReceivedCount < _syncBatchWant
                ? Visibility.Visible : Visibility.Collapsed;
    }

    private async void SyncBatchCancel_Click(object sender, RoutedEventArgs e)
    {
        if (_syncBatchDeviceId is null) return;
        try
        {
            await _host.CancelSyncBatchAsync(_syncBatchDeviceId);
            _syncBatchCancelled = true;
            Log("🛑 " + L10n.T("sync_batch_cancelled"));
            RefreshSyncBatchBanner();
        }
        catch (Exception ex) { Log("⚠️ " + ex.Message); }
    }

    private void SyncResume_Click(object sender, RoutedEventArgs e)
    {
        if (_syncBatchDeviceId is not null)
            _host.ResumeSync(_syncBatchDeviceId);
        _syncBatchCancelled = false;
        SyncBatchBanner.Visibility = Visibility.Collapsed;
        Log("▶️ " + L10n.T("sync_resume"));
    }

    private void SyncBatchBannerClose_Click(object sender, RoutedEventArgs e) =>
        SyncBatchBanner.Visibility = Visibility.Collapsed;

    /// <summary>Send files with a visible queued row + cancel per file.
    /// Queued rows exist before Core starts each file, so «إلغاء» beside
    /// send works for the whole queue, not only the active file.</summary>
    private async Task SendFilesWithCancelAsync(PeerInfo peer, string[] files)
    {
        var queued = new List<(string Path, TransferVm Vm)>();
        foreach (string file in files)
        {
            var vm = new TransferVm
            {
                TransferId = Guid.NewGuid().ToString(),
                Name = Path.GetFileName(file),
                Incoming = false,
                PeerName = peer.Name,
                Kind = "file",
                DeviceId = peer.DeviceId,
                Total = Math.Max(1, new FileInfo(file).Length),
                Transferred = 0,
                State = L10n.T("transfer_queued"),
            };
            _transfers.Insert(0, vm);
            while (_transfers.Count > 100)
                _transfers.RemoveAt(_transfers.Count - 1);
            queued.Add((file, vm));
        }
        foreach (var (file, vm) in queued.Take(100))
        {
            if (_queuedSendCancelled.Contains(vm.TransferId))
            {
                vm.CanCancel = false;
                vm.State = L10n.T("transfer_cancelled").Split(':')[0];
                continue;
            }
            try
            {
                await _host.SendFileAsync(peer.DeviceId, file,
                    transferId: vm.TransferId);
                vm.CanCancel = false;
                vm.State = L10n.T("done");
                Log(L10n.F("sent_ok", Path.GetFileName(file)));
            }
            catch (OperationCanceledException)
            {
                vm.CanCancel = false;
                vm.State = L10n.T("transfer_cancelled").Split(':')[0];
            }
            catch (Exception ex)
            {
                vm.CanCancel = false;
                vm.State = L10n.F("failed", ex.Message);
                ShowError($"{Path.GetFileName(file)}: {ex.Message}");
            }
        }
    }
}
