namespace DjnLink.Core;

/// <summary>
/// Pure feature-activation state (v0.4). The WPF layer supplies live
/// Windows/settings facts; this type turns them into the checklist the user
/// sees, so progress computation is unit-testable without Windows APIs.
/// </summary>
public sealed record ActivationSnapshot(
    bool FirewallReady,
    bool ExplorerMenuReady,
    bool StartWithWindowsReady,
    bool NotificationPopupsReady,
    bool RemoteInputReady,
    bool ClipboardSyncReady,
    bool SyncFolderChosen,
    // Laptop camera -> phone only; the phone-camera direction was removed.
    bool WebcamReady,
    bool ScannerReady,
    bool AutoConnectReady);

public sealed record ActivationItem(string Id, bool Done);

public static class ActivationChecklist
{
    public static IReadOnlyList<ActivationItem> Compute(ActivationSnapshot s) => new[]
    {
        new ActivationItem("firewall", s.FirewallReady),
        new ActivationItem("explorer", s.ExplorerMenuReady),
        new ActivationItem("start_windows", s.StartWithWindowsReady),
        new ActivationItem("notification_popups", s.NotificationPopupsReady),
        new ActivationItem("remote_input", s.RemoteInputReady),
        new ActivationItem("clipboard_sync", s.ClipboardSyncReady),
        new ActivationItem("sync_folder", s.SyncFolderChosen),
        new ActivationItem("webcam", s.WebcamReady),
        new ActivationItem("scanner", s.ScannerReady),
        new ActivationItem("auto_connect", s.AutoConnectReady),
    };

    public static (int Done, int Total) Progress(IEnumerable<ActivationItem> items)
    {
        var list = items.ToList();
        return (list.Count(i => i.Done), list.Count);
    }

    public static bool IsComplete(ActivationSnapshot s) =>
        Compute(s).All(i => i.Done);
}

/// <summary>
/// Backoff for auto-connecting to a trusted discovered device. Pure logic:
/// first retry after 5s, doubling to a 60s ceiling, reset on success.
/// </summary>
public static class AutoConnectPolicy
{
    public static TimeSpan DelayAfterFailure(int consecutiveFailures)
    {
        int failures = Math.Max(1, consecutiveFailures);
        double seconds = Math.Min(60, 5 * Math.Pow(2, failures - 1));
        return TimeSpan.FromSeconds(seconds);
    }

    public static bool ShouldAttempt(
        bool trusted, bool alreadyConnected, bool attemptInFlight,
        bool manuallyDisconnected, DateTimeOffset now, DateTimeOffset nextAttemptAt) =>
        trusted && !alreadyConnected && !attemptInFlight &&
        !manuallyDisconnected && now >= nextAttemptAt;
}
