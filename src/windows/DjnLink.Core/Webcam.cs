namespace DjnLink.Core;

public enum WebcamStreamState
{
    Idle,
    Starting,
    Streaming,
    Stopping,
}

/// <summary>Which side owns the camera. Phone = phone camera shown on the
/// PC (v0.3), Pc = laptop camera shown on the phone (v0.5, the lead
/// direction after phone→PC proved unreliable on real hardware).</summary>
public enum WebcamDirection
{
    Phone,
    Pc,
}

public static class WebcamDirectionWire
{
    public static string ToWire(this WebcamDirection d) =>
        d == WebcamDirection.Pc ? "pc" : "phone";

    /// <summary>Missing/unknown direction means the legacy phone camera,
    /// so v0.3/v0.4 peers keep working unchanged.</summary>
    public static WebcamDirection Parse(string? wire) =>
        string.Equals(wire, "pc", StringComparison.OrdinalIgnoreCase)
            ? WebcamDirection.Pc
            : WebcamDirection.Phone;
}

/// <summary>Point-in-time webcam counters for UI diagnostics.</summary>
public sealed record WebcamDiagnostics(
    WebcamStreamState State,
    string? DeviceId,
    long FramesReceived,
    long FramesDecoded,
    long FramesDropped,
    long FramesCoalesced,
    long DecodeFailures,
    DateTimeOffset? RequestedAt,
    DateTimeOffset? LastFrameAt,
    DateTimeOffset? LastDecodedAt,
    int Width,
    int Height,
    double FramesPerSecond,
    bool Verified,
    WebcamDirection Direction = WebcamDirection.Phone,
    long FramesSent = 0,
    long BytesSent = 0,
    DateTimeOffset? LastSentAt = null);

/// <summary>
/// Thread-safe webcam start gate + diagnostics, per direction.
///
/// The old UI sent a fresh webcam_start on every click/re-check. On the
/// phone that restarted Camera2 again and again, while the PC showed a
/// black preview and the user naturally clicked Start again. This gate is
/// the single source of truth: one outstanding start per device AND
/// direction, explicit stop/retry only, and counters that explain a black
/// preview. The two directions have independent channels so a stop/ack for
/// the phone camera can never kill (or resurrect) the laptop-camera
/// stream, and vice versa — that cross-talk is exactly how start/stop
/// loops start.
/// </summary>
public sealed class WebcamSessionGate
{
    private sealed class Channel
    {
        public readonly Queue<DateTimeOffset> FrameTimes = new();
        public WebcamStreamState State = WebcamStreamState.Idle;
        public string? DeviceId;
        public long FramesReceived;
        public long FramesDecoded;
        public long FramesSent;
        public long BytesSent;
        public long FramesDropped;
        public long FramesCoalesced;
        public long DecodeFailures;
        public DateTimeOffset? RequestedAt;
        public DateTimeOffset? LastFrameAt;
        public DateTimeOffset? LastDecodedAt;
        public DateTimeOffset? LastSentAt;
        public int Width;
        public int Height;
        public bool Verified;
    }

    private readonly object _lock = new();
    private readonly Channel _phone = new();
    private readonly Channel _pc = new();

    private Channel For(WebcamDirection direction) =>
        direction == WebcamDirection.Pc ? _pc : _phone;

    /// <returns>true only when the caller should actually start/send.</returns>
    public bool TryBeginStart(string deviceId, DateTimeOffset now,
        bool force = false, WebcamDirection direction = WebcamDirection.Phone)
    {
        lock (_lock)
        {
            var ch = For(direction);
            bool sameDevice = ch.DeviceId == deviceId;
            // Force is same-device retry only; it must never hijack
            // another device's active channel.
            if (!sameDevice && ch.DeviceId is not null &&
                ch.State is WebcamStreamState.Starting or WebcamStreamState.Streaming
                    or WebcamStreamState.Stopping)
                return false;
            if (!force && sameDevice &&
                ch.State is WebcamStreamState.Starting or WebcamStreamState.Streaming)
                return false;
            if (!force && ch.State == WebcamStreamState.Stopping && sameDevice)
                return false;

            ch.DeviceId = deviceId;
            ch.State = WebcamStreamState.Starting;
            ch.RequestedAt = now;
            return true;
        }
    }

    public bool TryBeginStop(string deviceId,
        WebcamDirection direction = WebcamDirection.Phone)
    {
        lock (_lock)
        {
            var ch = For(direction);
            if (ch.DeviceId != deviceId || ch.State == WebcamStreamState.Idle)
                return false;
            ch.State = WebcamStreamState.Stopping;
            return true;
        }
    }

    public bool IsActive(string deviceId,
        WebcamDirection direction = WebcamDirection.Phone)
    {
        lock (_lock)
        {
            var ch = For(direction);
            return ch.DeviceId == deviceId &&
                   ch.State is WebcamStreamState.Starting or WebcamStreamState.Streaming;
        }
    }

    public void MarkStreaming(string deviceId,
        WebcamDirection direction = WebcamDirection.Phone,
        int width = 0, int height = 0)
    {
        lock (_lock)
        {
            var ch = For(direction);
            // Exact device binding: streaming can only be marked for the
            // device that began the start, never adopted from null.
            if (ch.DeviceId != deviceId) return;
            if (width > 0) ch.Width = width;
            if (height > 0) ch.Height = height;
            if (ch.State != WebcamStreamState.Stopping)
                ch.State = WebcamStreamState.Streaming;
        }
    }

    public void MarkStopped(string? deviceId = null,
        WebcamDirection direction = WebcamDirection.Phone)
    {
        lock (_lock)
        {
            var ch = For(direction);
            if (deviceId is not null && ch.DeviceId is not null && ch.DeviceId != deviceId)
                return;
            ch.State = WebcamStreamState.Idle;
            ch.DeviceId = null;
            ch.RequestedAt = null;
        }
    }

    /// <summary>Disconnect resets BOTH directions: no stream survives its
    /// session, and neither side may keep a stale "streaming" state that
    /// blocks the next start.</summary>
    public void MarkDisconnected(string deviceId)
    {
        MarkStopped(deviceId, WebcamDirection.Phone);
        MarkStopped(deviceId, WebcamDirection.Pc);
    }

    public void ResetAll()
    {
        lock (_lock)
        {
            foreach (var ch in new[] { _phone, _pc })
            {
                ch.State = WebcamStreamState.Idle;
                ch.DeviceId = null;
                ch.RequestedAt = null;
            }
        }
    }

    public void MarkFrameReceived(DateTimeOffset now)
    {
        lock (_lock)
        {
            _phone.FramesReceived++;
            _phone.LastFrameAt = now;
            if (_phone.State == WebcamStreamState.Starting)
                _phone.State = WebcamStreamState.Streaming;
        }
    }

    public void MarkDecoded(DateTimeOffset now, int width, int height)
    {
        lock (_lock)
        {
            _phone.FramesDecoded++;
            _phone.LastDecodedAt = now;
            _phone.Width = width;
            _phone.Height = height;
            _phone.Verified = true;
            if (_phone.State == WebcamStreamState.Starting)
                _phone.State = WebcamStreamState.Streaming;
            _phone.FrameTimes.Enqueue(now);
            TrimTimes(_phone, now);
        }
    }

    /// <summary>One laptop-camera JPEG actually written to the session.
    /// First sent frame verifies the PC direction for the checklist.</summary>
    public void MarkFrameSent(DateTimeOffset now, int bytes, int width, int height)
    {
        lock (_lock)
        {
            _pc.FramesSent++;
            _pc.BytesSent += bytes;
            _pc.LastSentAt = now;
            _pc.LastFrameAt = now;
            if (width > 0) _pc.Width = width;
            if (height > 0) _pc.Height = height;
            _pc.Verified = true;
            if (_pc.State == WebcamStreamState.Starting)
                _pc.State = WebcamStreamState.Streaming;
            _pc.FrameTimes.Enqueue(now);
            TrimTimes(_pc, now);
        }
    }

    public void MarkDropped(WebcamDirection direction = WebcamDirection.Phone)
    {
        lock (_lock) For(direction).FramesDropped++;
    }

    public void MarkCoalesced()
    {
        lock (_lock) _phone.FramesCoalesced++;
    }

    public void MarkDecodeFailure()
    {
        lock (_lock) _phone.DecodeFailures++;
    }

    /// <summary>True when a start/stream has produced no frame for long
    /// enough that an explicit user retry is reasonable.</summary>
    public bool NeedsRetry(DateTimeOffset now,
        WebcamDirection direction = WebcamDirection.Phone)
    {
        lock (_lock)
        {
            var ch = For(direction);
            if (ch.State == WebcamStreamState.Starting)
                return ch.RequestedAt is { } at && now - at > TimeSpan.FromSeconds(5);
            if (ch.State == WebcamStreamState.Streaming)
            {
                var last = direction == WebcamDirection.Pc
                    ? ch.LastSentAt ?? ch.RequestedAt
                    : ch.LastDecodedAt ?? ch.LastFrameAt ?? ch.RequestedAt;
                return last is { } at && now - at > TimeSpan.FromSeconds(5);
            }
            return false;
        }
    }

    public WebcamDiagnostics Snapshot(DateTimeOffset now,
        WebcamDirection direction = WebcamDirection.Phone)
    {
        lock (_lock)
        {
            var ch = For(direction);
            TrimTimes(ch, now);
            double fps = 0;
            if (ch.FrameTimes.Count > 1)
                fps = (ch.FrameTimes.Count - 1) /
                      Math.Max(0.1, (ch.FrameTimes.Last() - ch.FrameTimes.Peek()).TotalSeconds);
            return new WebcamDiagnostics(
                ch.State, ch.DeviceId, ch.FramesReceived, ch.FramesDecoded,
                ch.FramesDropped, ch.FramesCoalesced, ch.DecodeFailures,
                ch.RequestedAt, ch.LastFrameAt, ch.LastDecodedAt,
                ch.Width, ch.Height, fps, ch.Verified,
                direction, ch.FramesSent, ch.BytesSent, ch.LastSentAt);
        }
    }

    private static void TrimTimes(Channel ch, DateTimeOffset now)
    {
        while (ch.FrameTimes.Count > 0 &&
               now - ch.FrameTimes.Peek() > TimeSpan.FromSeconds(2))
            ch.FrameTimes.Dequeue();
    }
}

/// <summary>
/// Small JPEG helpers for webcam frames. Camera2 buffers can carry trailing
/// padding after EOI; WPF's decoder is happier with an exact SOI..EOI slice.
/// EXIF orientation is parsed here (pure logic, unit-tested) so the app can
/// rotate portrait phone frames correctly instead of showing them sideways.
/// </summary>
public static class JpegFrame
{
    public static byte[]? Normalize(ReadOnlySpan<byte> data)
    {
        int soi = -1;
        for (int i = 0; i + 1 < data.Length; i++)
        {
            if (data[i] == 0xFF && data[i + 1] == 0xD8) { soi = i; break; }
        }
        if (soi < 0) return null;

        int eoi = -1;
        for (int i = data.Length - 2; i > soi; i--)
        {
            if (data[i] == 0xFF && data[i + 1] == 0xD9) { eoi = i + 2; break; }
        }
        if (eoi <= soi + 4) return null;
        return data[soi..eoi].ToArray();
    }

    public static bool TryReadInfo(ReadOnlySpan<byte> jpeg,
        out int width, out int height, out int orientation)
    {
        width = 0;
        height = 0;
        orientation = 1;
        if (jpeg.Length < 4 || jpeg[0] != 0xFF || jpeg[1] != 0xD8)
            return false;

        int pos = 2;
        while (pos + 4 <= jpeg.Length)
        {
            if (jpeg[pos] != 0xFF) return width > 0 && height > 0;
            byte marker = jpeg[pos + 1];
            if (marker == 0xD9) break;                 // EOI
            if (marker == 0xDA) break;                 // SOS: scan data follows
            if (marker is >= 0xD0 and <= 0xD7) { pos += 2; continue; }
            int length = (jpeg[pos + 2] << 8) | jpeg[pos + 3];
            if (length < 2 || pos + 2 + length > jpeg.Length)
                return width > 0 && height > 0;
            var segment = jpeg.Slice(pos + 4, length - 2);

            if (marker == 0xE1 && segment.Length > 6 &&
                segment[..6].SequenceEqual("Exif\0\0"u8))
            {
                orientation = ReadExifOrientation(segment[6..]);
            }
            else if (marker is 0xC0 or 0xC1 or 0xC2 && segment.Length >= 5)
            {
                height = (segment[1] << 8) | segment[2];
                width = (segment[3] << 8) | segment[4];
            }
            pos += 2 + length;
        }
        return width > 0 && height > 0;
    }

    private static int ReadExifOrientation(ReadOnlySpan<byte> tiff)
    {
        try
        {
            if (tiff.Length < 8) return 1;
            bool little = tiff[0] == (byte)'I' && tiff[1] == (byte)'I';
            bool big = tiff[0] == (byte)'M' && tiff[1] == (byte)'M';
            if (!little && !big) return 1;

            if (ReadU16(tiff, 2, little) != 42) return 1;
            int ifd = (int)ReadU32(tiff, 4, little);
            if (ifd < 0 || ifd + 2 > tiff.Length) return 1;
            int entries = ReadU16(tiff, ifd, little);
            for (int i = 0; i < entries; i++)
            {
                int entry = ifd + 2 + i * 12;
                if (entry + 12 > tiff.Length) break;
                if (ReadU16(tiff, entry, little) != 0x0112) continue; // Orientation
                int value = ReadU16(tiff, entry + 8, little);
                return value is >= 1 and <= 8 ? value : 1;
            }
        }
        catch
        {
            // Malformed EXIF must never break frame display.
        }
        return 1;
    }

    private static ushort ReadU16(ReadOnlySpan<byte> data, int offset, bool little) =>
        little
            ? (ushort)(data[offset] | (data[offset + 1] << 8))
            : (ushort)((data[offset] << 8) | data[offset + 1]);

    private static uint ReadU32(ReadOnlySpan<byte> data, int offset, bool little) =>
        little
            ? (uint)(data[offset] | (data[offset + 1] << 8) |
                     (data[offset + 2] << 16) | (data[offset + 3] << 24))
            : (uint)((data[offset] << 24) | (data[offset + 1] << 16) |
                     (data[offset + 2] << 8) | data[offset + 3]);
}
