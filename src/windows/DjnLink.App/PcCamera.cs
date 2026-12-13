using System.Runtime.InteropServices;
using Windows.Devices.Enumeration;
using Windows.Graphics.Imaging;
using Windows.Media.Capture;
using Windows.Media.Capture.Frames;
using Windows.Media.MediaProperties;
using Windows.Security.Authorization.AppCapabilityAccess;
using Windows.Storage.Streams;

namespace DjnLink.App;

public enum PcCameraErrorKind
{
    NoCamera,
    PrivacyBlocked,
    InUse,
    Failed,
}

/// <summary>Camera start failure with a classified reason, so the UI can
/// show exact Arabic guidance instead of a raw COM message.</summary>
public sealed class PcCameraException : Exception
{
    public PcCameraErrorKind Kind { get; }

    public PcCameraException(PcCameraErrorKind kind, string message,
        Exception? inner = null) : base(message, inner) => Kind = kind;
}

public sealed record PcCameraInfo(string Id, string Name);

/// <summary>
/// Laptop camera capture via WinRT MediaCapture + MediaFrameReader
/// (in-box, no extra driver/package). Frames are JPEG-encoded at up to
/// 1280x720 / 15 fps and handed to the caller, which sends them as kind V
/// frames. Encoding happens off the UI thread; while one frame is being
/// encoded/sent, newer camera frames are dropped and counted rather than
/// queued — stale video is worthless and queueing it is how streams lag
/// further and further behind reality.
/// </summary>
public sealed class PcCameraCapture : IDisposable
{
    private MediaCapture? _capture;
    private MediaFrameReader? _reader;
    private int _busy;
    private int _stopped;
    private DateTimeOffset _lastFrameAt = DateTimeOffset.MinValue;
    private TimeSpan _frameInterval = TimeSpan.FromMilliseconds(1000.0 / 15);
    private int _maxWidth = 1280;
    private int _maxHeight = 720;

    public string CameraName { get; private set; } = "";
    public int Width { get; private set; }
    public int Height { get; private set; }
    public int Fps { get; private set; } = 15;
    public long FramesCaptured;
    public long FramesEncodeDropped;

    /// <summary>JPEG bytes + pixel size, raised off the UI thread.</summary>
    public event Action<byte[], int, int>? FrameJpeg;
    /// <summary>Capture died mid-stream (camera unplugged, driver reset).</summary>
    public event Action<PcCameraException>? Failed;

    public static async Task<IReadOnlyList<PcCameraInfo>> EnumerateAsync()
    {
        var devices = await DeviceInformation.FindAllAsync(DeviceClass.VideoCapture);
        return devices.Select(d => new PcCameraInfo(d.Id, d.Name)).ToList();
    }

    /// <summary>Windows camera-privacy gate. For unpackaged desktop apps
    /// this can report Allowed while the real block only surfaces as
    /// UnauthorizedAccessException from InitializeAsync, so both are
    /// checked and mapped to the same clear guidance.</summary>
    public static bool PrivacyBlocked()
    {
        try
        {
            var status = AppCapability.Create("webcam").CheckAccess();
            return status is AppCapabilityAccessStatus.DeniedByUser
                or AppCapabilityAccessStatus.DeniedBySystem;
        }
        catch
        {
            return false; // capability API unavailable: let Initialize decide
        }
    }

    public async Task StartAsync(int maxWidth = 1280, int maxHeight = 720,
        int fps = 15)
    {
        _maxWidth = Math.Clamp(maxWidth, 160, 1280);
        _maxHeight = Math.Clamp(maxHeight, 120, 720);
        Fps = Math.Clamp(fps, 1, 15);
        _frameInterval = TimeSpan.FromMilliseconds(1000.0 / Fps);

        if (PrivacyBlocked())
            throw new PcCameraException(PcCameraErrorKind.PrivacyBlocked,
                "Windows camera privacy is blocking desktop apps");

        var cameras = await EnumerateAsync();
        if (cameras.Count == 0)
            throw new PcCameraException(PcCameraErrorKind.NoCamera,
                "No video capture device found");
        // Enumeration order puts the system default first on Windows.
        var camera = cameras[0];
        CameraName = camera.Name;

        _capture = new MediaCapture();
        _capture.Failed += (_, args) =>
        {
            if (Volatile.Read(ref _stopped) == 0)
                Failed?.Invoke(Classify(new COMException(args.Message),
                    "camera failed mid-stream"));
        };
        try
        {
            await _capture.InitializeAsync(new MediaCaptureInitializationSettings
            {
                VideoDeviceId = camera.Id,
                StreamingCaptureMode = StreamingCaptureMode.Video,
                PhotoCaptureSource = PhotoCaptureSource.VideoPreview,
                MemoryPreference = MediaCaptureMemoryPreference.Cpu,
            }).AsTask().WaitAsync(TimeSpan.FromSeconds(15));
        }
        catch (Exception ex)
        {
            throw Classify(ex, "camera initialize failed");
        }

        await PickPreviewFormatAsync();

        var source = _capture.FrameSources.Values
            .FirstOrDefault(s => s.Info.MediaStreamType == MediaStreamType.VideoPreview)
            ?? _capture.FrameSources.Values.FirstOrDefault()
            ?? throw new PcCameraException(PcCameraErrorKind.Failed,
                "Camera exposes no video frame source");

        try
        {
            _reader = await _capture.CreateFrameReaderAsync(
                source, MediaEncodingSubtypes.Bgra8)
                .AsTask().WaitAsync(TimeSpan.FromSeconds(15));
        }
        catch (Exception ex)
        {
            throw Classify(ex, "frame reader creation failed");
        }
        if (Width <= 0) Width = _maxWidth;
        if (Height <= 0) Height = _maxHeight;
        _reader.AcquisitionMode = MediaFrameReaderAcquisitionMode.Realtime;
        _reader.FrameArrived += OnFrameArrived;
        var status = await _reader.StartAsync().AsTask()
            .WaitAsync(TimeSpan.FromSeconds(15));
        if (status != MediaFrameReaderStartStatus.Success)
            throw new PcCameraException(
                status == MediaFrameReaderStartStatus.ExclusiveControlNotAvailable
                    ? PcCameraErrorKind.InUse
                    : PcCameraErrorKind.Failed,
                $"Frame reader start status: {status}");
    }

    /// <summary>Choose the largest preview format at or under the cap so
    /// the encoder rarely has to downscale.</summary>
    private async Task PickPreviewFormatAsync()
    {
        try
        {
            var controller = _capture!.VideoDeviceController;
            var formats = controller
                .GetAvailableMediaStreamProperties(MediaStreamType.VideoPreview)
                .OfType<VideoEncodingProperties>()
                .Where(f => f.Width > 0 && f.Height > 0)
                .ToList();
            if (formats.Count == 0) return;
            var best = formats
                .Where(f => f.Width <= _maxWidth && f.Height <= _maxHeight)
                .OrderByDescending(f => (long)f.Width * f.Height)
                .FirstOrDefault()
                ?? formats.OrderBy(f => (long)f.Width * f.Height).First();
            await controller.SetMediaStreamPropertiesAsync(
                MediaStreamType.VideoPreview, best);
            Width = (int)best.Width;
            Height = (int)best.Height;
        }
        catch
        {
            // Format selection is an optimization; the default format plus
            // encoder downscaling still produces correct frames.
        }
    }

    private void OnFrameArrived(MediaFrameReader sender,
        MediaFrameArrivedEventArgs args)
    {
        if (Volatile.Read(ref _stopped) != 0) return;
        var now = DateTimeOffset.Now;
        if (now - _lastFrameAt < _frameInterval) return; // fps cap
        if (Interlocked.Exchange(ref _busy, 1) == 1)
        {
            Interlocked.Increment(ref FramesEncodeDropped);
            return;
        }
        _lastFrameAt = now;
        _ = EncodeLatestAsync(sender);
    }

    private async Task EncodeLatestAsync(MediaFrameReader reader)
    {
        SoftwareBitmap? converted = null;
        try
        {
            using var frame = reader.TryAcquireLatestFrame();
            var bitmap = frame?.VideoMediaFrame?.SoftwareBitmap;
            if (bitmap is null)
            {
                Interlocked.Increment(ref FramesEncodeDropped);
                return;
            }
            if (bitmap.BitmapPixelFormat != BitmapPixelFormat.Bgra8 ||
                bitmap.BitmapAlphaMode == BitmapAlphaMode.Straight)
            {
                converted = SoftwareBitmap.Convert(bitmap,
                    BitmapPixelFormat.Bgra8, BitmapAlphaMode.Premultiplied);
                bitmap = converted;
            }

            int srcW = bitmap.PixelWidth;
            int srcH = bitmap.PixelHeight;
            double scale = Math.Min(1.0,
                Math.Min((double)_maxWidth / srcW, (double)_maxHeight / srcH));
            int outW = Math.Max(2, (int)Math.Round(srcW * scale));
            int outH = Math.Max(2, (int)Math.Round(srcH * scale));
            Width = outW;
            Height = outH;

            using var stream = new InMemoryRandomAccessStream();
            var encoder = await BitmapEncoder.CreateAsync(
                BitmapEncoder.JpegEncoderId, stream);
            encoder.SetSoftwareBitmap(bitmap);
            if (scale < 1.0)
            {
                encoder.BitmapTransform.ScaledWidth = (uint)outW;
                encoder.BitmapTransform.ScaledHeight = (uint)outH;
                encoder.BitmapTransform.InterpolationMode =
                    BitmapInterpolationMode.Linear;
            }
            encoder.IsThumbnailGenerated = false;
            try
            {
                // ~0.72 quality keeps 720p frames well under the 1 MiB
                // frame cap and kind on LAN bandwidth at 15 fps.
                var props = new BitmapPropertySet
                {
                    ["ImageQuality"] = new BitmapTypedValue(0.72f,
                        Windows.Foundation.PropertyType.Single),
                };
                await encoder.BitmapProperties.SetPropertiesAsync(props);
            }
            catch { /* default quality is acceptable */ }
            await encoder.FlushAsync();

            if (stream.Size > 900 * 1024)
            {
                Interlocked.Increment(ref FramesEncodeDropped);
                return;
            }
            var bytes = new byte[stream.Size];
            stream.Seek(0);
            using var reader2 = new DataReader(stream);
            await reader2.LoadAsync((uint)stream.Size)
                .AsTask().WaitAsync(TimeSpan.FromSeconds(5));
            reader2.ReadBytes(bytes);

            Interlocked.Increment(ref FramesCaptured);
            if (Volatile.Read(ref _stopped) == 0)
                FrameJpeg?.Invoke(bytes, outW, outH);
        }
        catch (Exception ex)
        {
            Interlocked.Increment(ref FramesEncodeDropped);
            if (Volatile.Read(ref _stopped) == 0 &&
                ex is UnauthorizedAccessException)
                Failed?.Invoke(Classify(ex, "camera access lost"));
        }
        finally
        {
            converted?.Dispose();
            Volatile.Write(ref _busy, 0);
        }
    }

    public async Task StopAsync()
    {
        if (Interlocked.Exchange(ref _stopped, 1) == 1) return;
        if (_reader is not null)
        {
            _reader.FrameArrived -= OnFrameArrived;
            try
            {
                await _reader.StopAsync().AsTask()
                    .WaitAsync(TimeSpan.FromSeconds(5));
            }
            catch { }
            _reader.Dispose();
            _reader = null;
        }
        _capture?.Dispose();
        _capture = null;
    }

    public void Dispose()
    {
        // Fire-and-forget stop for shutdown paths; StopAsync is idempotent.
        _ = StopAsync();
    }

    internal static PcCameraException Classify(Exception ex, string context)
    {
        if (ex is PcCameraException already) return already;
        if (ex is UnauthorizedAccessException ||
            ex.HResult == unchecked((int)0x80070005)) // E_ACCESSDENIED
            return new PcCameraException(PcCameraErrorKind.PrivacyBlocked,
                $"{context}: {ex.Message}", ex);
        string message = ex.Message ?? "";
        int hr = ex.HResult;
        // Common Media Foundation "device busy / exclusive control" codes
        // plus message matching for localized drivers.
        bool inUse = hr is unchecked((int)0xC00D3704)   // MF_E_HW_MFT_FAILED_START_STREAMING
                          or unchecked((int)0xC00D36B2) // MF_E_VIDEO_RECORDING_DEVICE_INVALIDATED-ish
                          or unchecked((int)0x800700AA) // ERROR_BUSY
                     || message.Contains("in use", StringComparison.OrdinalIgnoreCase)
                     || message.Contains("being used", StringComparison.OrdinalIgnoreCase)
                     || message.Contains("exclusive", StringComparison.OrdinalIgnoreCase);
        return new PcCameraException(
            inUse ? PcCameraErrorKind.InUse : PcCameraErrorKind.Failed,
            $"{context}: {message} (0x{hr:X8})", ex);
    }
}
