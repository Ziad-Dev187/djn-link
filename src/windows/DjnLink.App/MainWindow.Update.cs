using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Security.Cryptography;
using System.Text.Json;
using System.Windows;
using DjnLink.Core;

namespace DjnLink.App;

/// <summary>
/// v0.5 in-app update: «تحديث» in settings + banner when a newer GitHub
/// release exists. Downloads DjnLink.exe inside the app with progress,
/// verifies size (and MZ header), then self-replaces: the downloaded exe
/// is launched with --apply-update, waits for this process to exit,
/// copies itself over the running exe path, and relaunches. The user
/// never visits GitHub. Startup checks are throttled to every 6 hours;
/// the manual button always checks. Offline / rate-limit failures are
/// clear Arabic inline errors, never silent.
/// </summary>
public partial class MainWindow
{
    private static readonly HttpClient UpdateHttp = CreateUpdateHttp();
    private UpdateRelease? _availableUpdate;
    private bool _updateBusy;

    private static HttpClient CreateUpdateHttp()
    {
        var http = new HttpClient { Timeout = Timeout.InfiniteTimeSpan };
        http.DefaultRequestHeaders.UserAgent.ParseAdd("DjnLink-Updater");
        http.DefaultRequestHeaders.Accept.ParseAdd("application/vnd.github+json");
        return http;
    }

    internal static string CurrentVersionText()
    {
        var version = typeof(MainWindow).Assembly.GetName().Version;
        return version is null ? "0.0.0"
            : $"{version.Major}.{version.Minor}.{Math.Max(0, version.Build)}";
    }

    private void InitUpdate()
    {
        UpdateCurrentText.Text = L10n.F("update_current", CurrentVersionText());
        // Cached newer release shows the banner immediately, even before
        // the throttled network check runs.
        if (_settings.CachedUpdateVersion.Length > 0 &&
            UpdateLogic.IsOfficialDownloadUrl(_settings.CachedUpdateUrl,
                "v" + _settings.CachedUpdateVersion) &&
            UpdateLogic.IsNewer(_settings.CachedUpdateVersion, CurrentVersionText()))
        {
            _availableUpdate = new UpdateRelease(
                _settings.CachedUpdateVersion,
                "v" + _settings.CachedUpdateVersion,
                _settings.CachedUpdateUrl,
                _settings.CachedUpdateSize,
                UpdateLogic.WindowsAssetName);
            ShowUpdateAvailable(_availableUpdate, fromCache: true);
        }
        if (DateTimeOffset.UtcNow - _settings.LastUpdateCheckUtc >
            TimeSpan.FromHours(6))
        {
            _ = CheckForUpdateAsync(manual: false);
        }
    }

    private async void UpdateCheck_Click(object sender, RoutedEventArgs e) =>
        await CheckForUpdateAsync(manual: true);

    private async Task CheckForUpdateAsync(bool manual)
    {
        if (_updateBusy) return;
        _updateBusy = true;
        UpdateCheckButton.IsEnabled = false;
        if (manual) SetUpdateStatus(L10n.T("update_checking"));
        try
        {
            using var checkCts = new CancellationTokenSource(TimeSpan.FromSeconds(30));
            using var response = await UpdateHttp.GetAsync(UpdateLogic.ReleasesApiUrl, checkCts.Token);
            _settings.LastUpdateCheckUtc = DateTimeOffset.UtcNow;
            if (response.StatusCode is HttpStatusCode.Forbidden
                or HttpStatusCode.TooManyRequests)
            {
                _settings.Save();
                if (manual) SetUpdateStatus(L10n.T("update_rate_limited"));
                Log("⚠️ " + L10n.T("update_rate_limited"));
                return;
            }
            if (!response.IsSuccessStatusCode)
            {
                _settings.Save();
                if (manual)
                    SetUpdateStatus(L10n.F("update_failed",
                        $"HTTP {(int)response.StatusCode}"));
                return;
            }
            if (response.Content.Headers.ContentLength is > 1024 * 1024)
                throw new InvalidOperationException("release metadata too large");
            string json;
            await using (var metaStream = await response.Content
                             .ReadAsStreamAsync(checkCts.Token))
            {
                var metaBuffer = new byte[1024 * 1024 + 1];
                int metaTotal = 0, metaRead;
                while ((metaRead = await metaStream.ReadAsync(
                           metaBuffer.AsMemory(metaTotal), checkCts.Token)) > 0)
                {
                    metaTotal += metaRead;
                    if (metaTotal > 1024 * 1024)
                        throw new InvalidOperationException(
                            "release metadata too large");
                }
                json = System.Text.Encoding.UTF8.GetString(metaBuffer, 0, metaTotal);
            }
            var release = UpdateLogic.ParseRelease(json);
            if (release is null)
            {
                _settings.Save();
                if (manual)
                    SetUpdateStatus(L10n.F("update_failed", "no DjnLink.exe asset"));
                return;
            }
            _settings.CachedUpdateVersion = release.Version;
            _settings.CachedUpdateUrl = release.DownloadUrl;
            _settings.CachedUpdateSize = release.Size;
            _settings.Save();
            if (UpdateLogic.IsNewer(release.Version, CurrentVersionText()))
            {
                _availableUpdate = release;
                ShowUpdateAvailable(release, fromCache: false);
            }
            else
            {
                _availableUpdate = null;
                UpdateBanner.Visibility = Visibility.Collapsed;
                UpdateDownloadButton.Visibility = Visibility.Collapsed;
                if (manual)
                    SetUpdateStatus(L10n.F("update_none", CurrentVersionText()));
            }
        }
        catch (Exception ex) when (ex is HttpRequestException
                                   or TaskCanceledException)
        {
            if (manual) SetUpdateStatus(L10n.T("update_offline"));
            Log("⚠️ " + L10n.T("update_offline"));
        }
        catch (Exception ex)
        {
            if (manual) SetUpdateStatus(L10n.F("update_failed", ex.Message));
            Log("⚠️ " + L10n.F("update_failed", ex.Message));
        }
        finally
        {
            _updateBusy = false;
            UpdateCheckButton.IsEnabled = true;
        }
    }

    private void ShowUpdateAvailable(UpdateRelease release, bool fromCache)
    {
        string text = L10n.F("update_available",
            release.Version, CurrentVersionText());
        SetUpdateStatus(text);
        UpdateDownloadButton.Visibility = Visibility.Visible;
        UpdateBannerText.Text = text;
        UpdateBanner.Visibility =
            _settings.UpdateBannerDismissedVersion == release.Version && fromCache
                ? Visibility.Collapsed : Visibility.Visible;
    }

    private void SetUpdateStatus(string text)
    {
        UpdateStatusText.Tag = null;
        UpdateStatusText.Text = text;
    }

    private void UpdateBannerClose_Click(object sender, RoutedEventArgs e)
    {
        if (_availableUpdate is not null)
        {
            _settings.UpdateBannerDismissedVersion = _availableUpdate.Version;
            _settings.Save();
        }
        UpdateBanner.Visibility = Visibility.Collapsed;
    }

    private async void UpdateDownload_Click(object sender, RoutedEventArgs e)
    {
        // Never install from cached/stale metadata: clear first, re-fetch
        // fresh at click time; a failed re-check installs nothing.
        _availableUpdate = null;
        await CheckForUpdateAsync(manual: true);
        if (_availableUpdate is null) return;
        await DownloadAndApplyUpdateAsync(_availableUpdate);
    }

    private async Task DownloadAndApplyUpdateAsync(UpdateRelease release)
    {
        if (_updateBusy) return;
        _updateBusy = true;
        UpdateCheckButton.IsEnabled = false;
        UpdateDownloadButton.IsEnabled = false;
        UpdateProgressBar.Visibility = Visibility.Visible;
        UpdateProgressBar.Value = 0;
        try
        {
            if (!UpdateLogic.IsOfficialDownloadUrl(release.DownloadUrl, release.Tag) ||
                release.Size <= 0 || release.Size > UpdateLogic.MaxUpdateBytes ||
                release.Sha256 is null)
            {
                SetUpdateStatus(L10n.F("update_failed", "untrusted update source"));
                return;
            }
            string dir = Path.Combine(Path.GetTempPath(),
                "DjnLink-update-" + Guid.NewGuid().ToString("N"));
            try
            {
                var drive = new DriveInfo(Path.GetPathRoot(dir)!);
                if (drive.AvailableFreeSpace < release.Size + 64L * 1024 * 1024)
                {
                    SetUpdateStatus(L10n.F("update_failed", "disk full"));
                    return;
                }
            }
            catch { /* free-space probe is best-effort */ }
            Directory.CreateDirectory(dir);
            string tempExe = Path.Combine(dir, "DjnLink.new.exe");
            using var downloadCts = new CancellationTokenSource(TimeSpan.FromMinutes(15));
            using (var response = await UpdateHttp.GetAsync(release.DownloadUrl,
                       HttpCompletionOption.ResponseHeadersRead, downloadCts.Token))
            {
                if (response.StatusCode is HttpStatusCode.Forbidden
                    or HttpStatusCode.TooManyRequests)
                {
                    SetUpdateStatus(L10n.T("update_rate_limited"));
                    return;
                }
                response.EnsureSuccessStatusCode();
                long total = response.Content.Headers.ContentLength ?? release.Size;
                if (total != release.Size)
                    throw new InvalidOperationException("update size header mismatch");
                await using var input = await response.Content.ReadAsStreamAsync(downloadCts.Token);
                await using var output = new FileStream(tempExe, FileMode.CreateNew,
                    FileAccess.Write, FileShare.None);
                var buffer = new byte[128 * 1024];
                long done = 0;
                int n;
                while ((n = await input.ReadAsync(buffer, downloadCts.Token)) > 0)
                {
                    done += n;
                    if (done > release.Size)
                        throw new InvalidOperationException("update larger than declared size");
                    await output.WriteAsync(buffer.AsMemory(0, n), downloadCts.Token);
                    double fraction = total > 0
                        ? Math.Clamp((double)done / total, 0, 1) : 0;
                    UpdateProgressBar.Value = fraction;
                    SetUpdateStatus(L10n.F("update_downloading",
                        (int)Math.Round(fraction * 100)));
                }
            }

            SetUpdateStatus(L10n.T("update_verifying"));
            var info = new FileInfo(tempExe);
            bool mz = false;
            await using (var fs = File.OpenRead(tempExe))
            {
                var head = new byte[2];
                mz = await fs.ReadAsync(head) == 2 &&
                     head[0] == (byte)'M' && head[1] == (byte)'Z';
            }
            string actualSha;
            await using (var hashStream = File.OpenRead(tempExe))
                actualSha = Convert.ToHexString(
                    await SHA256.HashDataAsync(hashStream)).ToLowerInvariant();
            string? fileVersion = null;
            try
            {
                var fv = FileVersionInfo.GetVersionInfo(tempExe);
                fileVersion = fv.FileVersion;
            }
            catch { }
            bool versionOk = fileVersion is not null &&
                UpdateLogic.CompareVersions(fileVersion, release.Version) == 0 &&
                UpdateLogic.IsNewer(fileVersion, CurrentVersionText());
            bool hashOk = release.Sha256 is not null &&
                string.Equals(actualSha, release.Sha256, StringComparison.OrdinalIgnoreCase);
            if (!mz || info.Length != release.Size || !hashOk || !versionOk ||
                !Authenticode.IsAcceptable(tempExe))
            {
                try { Directory.Delete(dir, recursive: true); } catch { }
                SetUpdateStatus(L10n.T("update_size_mismatch"));
                Log("⚠️ " + L10n.T("update_size_mismatch") +
                    $" (got {info.Length}, expected {release.Size}, hashOk={hashOk}, version={fileVersion})");
                return;
            }

            string currentExe = Environment.ProcessPath
                ?? throw new InvalidOperationException(
                    "Cannot locate the running executable");
            SetUpdateStatus(L10n.T("update_applying"));
            Log("⬆️ " + L10n.T("update_applying"));
            // One-time token binds this exact downloaded binary to this
            // exact target/pid; --apply-update refuses anything else.
            string tokenPath = Path.Combine(dir, "update-token.json");
            await File.WriteAllTextAsync(tokenPath, JsonSerializer.Serialize(new
            {
                target = currentExe,
                pid = Environment.ProcessId,
                sha256 = actualSha,
                version = release.Version,
                expiresUtc = DateTimeOffset.UtcNow.AddMinutes(10).ToString("o"),
            }));
            Process.Start(new ProcessStartInfo(tempExe,
                $"--apply-update \"{currentExe}\" {Environment.ProcessId}")
            {
                UseShellExecute = true,
                WorkingDirectory = dir,
            });
            ExitApp();
        }
        catch (Exception ex) when (ex is HttpRequestException
                                   or TaskCanceledException)
        {
            SetUpdateStatus(L10n.T("update_offline"));
            Log("⚠️ " + L10n.T("update_offline"));
        }
        catch (Exception ex)
        {
            SetUpdateStatus(L10n.F("update_failed", ex.Message));
            Log("⚠️ " + L10n.F("update_failed", ex.Message));
        }
        finally
        {
            _updateBusy = false;
            UpdateCheckButton.IsEnabled = true;
            UpdateDownloadButton.IsEnabled = true;
            UpdateProgressBar.Visibility = Visibility.Collapsed;
        }
    }
}
