using System.ComponentModel;
using System.Runtime.CompilerServices;
using System.Windows.Media.Imaging;

namespace DjnLink.App;

public abstract class Vm : INotifyPropertyChanged
{
    public event PropertyChangedEventHandler? PropertyChanged;
    protected void Raise([CallerMemberName] string? name = null) =>
        PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(name));
}

public sealed class DeviceVm : Vm
{
    public required string DeviceId { get; init; }
    public required string Name { get; init; }
    public string Ip { get; init; } = "";
    public int Port { get; init; }
    private string _display = "";
    public string Display { get => _display; set { _display = value; Raise(); } }
    public bool IsTrusted { get; init; }
    public bool IsConnected { get; init; }
    public string ConnectLabel => IsConnected
        ? L10n.T("connected_badge")
        : IsTrusted ? L10n.T("discovered_connect") : L10n.T("connect");
    public void RefreshLabels() => Raise(nameof(ConnectLabel));
}

public sealed class ClipVm : Vm
{
    public required string Body { get; init; }
    public DateTimeOffset CreatedAt { get; init; } = DateTimeOffset.Now;
    private bool _pinned;
    public bool Pinned { get => _pinned; set { _pinned = value; Raise(); Raise(nameof(Display)); } }
    public string Display => $"{(Pinned ? "📌 " : "")}{Body.Replace("\n", " ")}";
}

public sealed class TransferVm : Vm
{
    public required string TransferId { get; init; }
    public required string Name { get; init; }
    public bool Incoming { get; init; }
    public string PeerName { get; init; } = "";
    public string Kind { get; set; } = "file";
    public string DeviceId { get; set; } = "";
    private bool _canCancel = true;
    public bool CanCancel { get => _canCancel; set { _canCancel = value; Raise(); } }
    public string CancelLabel => L10n.T("cancel");
    private long _transferred;
    private long _total = 1;
    private string _state = "";
    public long Transferred { get => _transferred; set { _transferred = value; Raise(); Raise(nameof(Fraction)); Raise(nameof(Detail)); } }
    public long Total { get => _total; set { _total = Math.Max(1, value); Raise(); Raise(nameof(Fraction)); Raise(nameof(Detail)); } }
    public string State { get => _state; set { _state = value; Raise(); Raise(nameof(Detail)); } }
    public double Fraction => Math.Clamp((double)Transferred / Total, 0, 1);
    public string Display => $"{(Incoming ? "⬇" : "⬆")} {Name}";
    public string Detail =>
        $"{FormatBytes(Transferred)} / {FormatBytes(Total)}  ({Fraction:P0})  {State}";

    public static string FormatBytes(long bytes)
    {
        string[] units = { "B", "KB", "MB", "GB" };
        double v = bytes;
        int i = 0;
        while (v >= 1024 && i < units.Length - 1) { v /= 1024; i++; }
        return $"{v:0.#} {units[i]}";
    }
}

public sealed class ReceivedVm
{
    public required string Path { get; init; }
    public required string Name { get; init; }
    public string Kind { get; init; } = "file";
    public string Display => Name;
}

/// <summary>One photo/document/file that arrived from the phone, shown
/// prominently in the camera tab with open actions (v0.5).</summary>
public sealed class ArrivalVm
{
    public required string Path { get; init; }
    public required string Name { get; init; }
    public string Kind { get; init; } = "file";
    public string KindLabel { get; init; } = "";
    public string TimeText { get; init; } = "";
    public BitmapImage? Thumb { get; init; }
    public string Folder => System.IO.Path.GetDirectoryName(Path) ?? "";
    public string Display => $"{KindLabel} • {Name} • {TimeText}";
}

public sealed class NotificationVm : Vm
{
    public required string Id { get; init; }
    public required string DeviceId { get; init; }
    public required string Package { get; init; }
    public required string AppName { get; init; }
    public required string Title { get; init; }
    public required string Body { get; init; }
    public bool CanReply { get; init; }
    public DateTimeOffset Time { get; init; } = DateTimeOffset.Now;
    private bool _muted;
    public bool Muted { get => _muted; set { _muted = value; Raise(); Raise(nameof(Header)); } }
    public string Header => $"{AppName}  •  {Time:HH:mm}{(Muted ? "  •  🔕" : "")}";
    public string ReplyText { get; set; } = "";
    // Template buttons cannot use the Tag="L:key" tree walk, so labels bind.
    public string ReplyLabel => L10n.T("reply");
    public string DismissLabel => L10n.T("dismiss");
    public string MuteLabel => L10n.T("mute_app");
    public void RefreshLabels()
    {
        Raise(nameof(ReplyLabel)); Raise(nameof(DismissLabel)); Raise(nameof(MuteLabel));
        Raise(nameof(Header));
    }
}

/// <summary>Recent scan (image converted to PDF).</summary>
public sealed class ScanVm
{
    public required string PdfPath { get; init; }
    public required string Name { get; init; }
    public string Display => $"📄 {Name}";
}

/// <summary>v0.4 activation checklist row.</summary>
public sealed class ActivationVm : Vm
{
    public required string Id { get; init; }
    public required string Title { get; init; }
    public required string Hint { get; init; }
    private bool _done;
    public bool Done
    {
        get => _done;
        set { _done = value; Raise(); Raise(nameof(Status)); Raise(nameof(ActionLabel)); Raise(nameof(CanEnable)); }
    }
    public string Status => Done ? L10n.T("activation_done") : L10n.T("activation_needs");
    public string ActionLabel => Done ? L10n.T("activation_done") : L10n.T("activation_enable");
    public bool CanEnable => !Done;
    public void RefreshLabels()
    {
        Raise(nameof(Status)); Raise(nameof(ActionLabel));
    }
}
