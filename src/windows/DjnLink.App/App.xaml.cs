using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using System.Windows;
using MessageBox = System.Windows.MessageBox;

namespace DjnLink.App;

/// <summary>
/// Crash/startup log at %AppData%\DjnLink\crash.log. The app must never
/// fail silently: every unhandled exception is written here and surfaced
/// to the user with the log path.
/// </summary>
public static class CrashLog
{
    public static string LogPath => Path.Combine(AppSettings.DataDir, "crash.log");

    public static void Write(string context, Exception? ex)
    {
        try
        {
            Directory.CreateDirectory(Path.GetDirectoryName(LogPath)!);
            try
            {
                var info = new FileInfo(LogPath);
                if (info.Exists && info.Length > 1024 * 1024)
                    File.Move(LogPath, LogPath + ".1", overwrite: true);
            }
            catch { }
            // Never follow a pre-planted symlink/junction at the log path.
            if (File.Exists(LogPath) &&
                (File.GetAttributes(LogPath) & FileAttributes.ReparsePoint) != 0)
                return;
            var sb = new StringBuilder();
            sb.AppendLine($"==== {DateTime.Now:yyyy-MM-dd HH:mm:ss} [{context}] " +
                          $"DjnLink {typeof(App).Assembly.GetName().Version}");
            string detail = ex?.ToString() ?? "(no exception object)";
            // Redact home paths/usernames: users are told to send this file.
            string home = Environment.GetFolderPath(
                Environment.SpecialFolder.UserProfile);
            if (home.Length > 0)
                detail = detail.Replace(home, "%USERPROFILE%",
                    StringComparison.OrdinalIgnoreCase);
            if (Environment.UserName.Length > 0)
                detail = detail.Replace(Environment.UserName, "<user>",
                    StringComparison.OrdinalIgnoreCase);
            detail = new string(detail.Select(c =>
                (char.IsControl(c) && c is not ('\n' or '\r' or '\t')) ||
                c is '\u202A' or '\u202B' or '\u202C' or '\u202D' or '\u202E' or
                     '\u2066' or '\u2067' or '\u2068' or '\u2069'
                    ? '?' : c).ToArray());
            if (detail.Length > 16 * 1024) detail = detail[..(16 * 1024)] + "…";
            sb.AppendLine(detail);
            sb.AppendLine();
            File.AppendAllText(LogPath, sb.ToString());
        }
        catch { /* logging itself must never throw */ }
    }

    public static void ShowArabicError(string context, Exception? ex)
    {
        Write(context, ex);
        try
        {
            MessageBox.Show(
                "حصلت مشكلة أثناء تشغيل دجن لينك.\n\n" +
                (ex is null ? "" : ex.Message + "\n\n") +
                "تفاصيل الخطأ اتسجلت في:\n" + LogPath + "\n\n" +
                "ابعت الملف ده للمطور لو المشكلة اتكررت.\n\n" +
                "(Djn Link hit a startup problem. Details were written to the log above.)",
                "دجن لينك — Djn Link",
                MessageBoxButton.OK, MessageBoxImage.Error);
        }
        catch { /* last resort: the log file already has it */ }
    }
}

public partial class App : System.Windows.Application
{
    private Mutex? _mutex;
    private bool _errorShown;

    public App()
    {
        // Registered before anything else can throw.
        AppDomain.CurrentDomain.UnhandledException += (_, args) =>
        {
            var ex = args.ExceptionObject as Exception;
            if (!_errorShown)
            {
                _errorShown = true;
                CrashLog.ShowArabicError("AppDomain.UnhandledException", ex);
            }
            else
            {
                CrashLog.Write("AppDomain.UnhandledException", ex);
            }
        };
        DispatcherUnhandledException += (_, args) =>
        {
            if (!_errorShown)
            {
                _errorShown = true;
                CrashLog.ShowArabicError("DispatcherUnhandledException", args.Exception);
            }
            else CrashLog.Write("DispatcherUnhandledException", args.Exception);
            args.Handled = true; // stay alive if we can; never die silently
        };
        TaskScheduler.UnobservedTaskException += (_, args) =>
        {
            CrashLog.Write("UnobservedTaskException", args.Exception);
            args.SetObserved();
        };
    }

    private static void ApplyUpdateAndRelaunch(string targetExe, int oldPid)
    {
        string? backup = null;
        try
        {
            string self = Environment.ProcessPath
                ?? throw new InvalidOperationException("No process path");
            string selfDir = Path.GetDirectoryName(Path.GetFullPath(self))!;
            string targetFull = Path.GetFullPath(targetExe);
            // Only the exact binary the updater downloaded, in its random
            // temp folder, with its one-time token, may self-replace.
            if (!string.Equals(Path.GetFileName(self), "DjnLink.new.exe",
                    StringComparison.OrdinalIgnoreCase) ||
                !Path.GetFileName(selfDir).StartsWith("DjnLink-update-",
                    StringComparison.OrdinalIgnoreCase) ||
                !string.Equals(Path.GetFileName(targetFull), "DjnLink.exe",
                    StringComparison.OrdinalIgnoreCase) ||
                string.Equals(self, targetFull, StringComparison.OrdinalIgnoreCase) ||
                oldPid <= 0)
                throw new InvalidOperationException("Invalid update invocation");
            string tokenPath = Path.Combine(selfDir, "update-token.json");
            using var tokenDoc = JsonDocument.Parse(File.ReadAllText(tokenPath));
            var token = tokenDoc.RootElement;
            if (!string.Equals(token.GetProperty("target").GetString(), targetFull,
                    StringComparison.OrdinalIgnoreCase) ||
                token.GetProperty("pid").GetInt32() != oldPid)
                throw new InvalidOperationException("Update token mismatch");
            // Token expiry + version binding: a copied token/exe must not
            // replay indefinitely or downgrade to a vulnerable version.
            string tokenVersion = token.TryGetProperty("version", out var tv)
                ? tv.GetString() ?? "" : "";
            DateTimeOffset expires = token.TryGetProperty("expiresUtc", out var te) &&
                DateTimeOffset.TryParse(te.GetString(), out var parsed)
                ? parsed : DateTimeOffset.MinValue;
            if (expires < DateTimeOffset.UtcNow)
                throw new InvalidOperationException("Update token expired");
            string selfVersion = typeof(App).Assembly.GetName().Version
                ?.ToString(3) ?? "0.0.0";
            if (DjnLink.Core.UpdateLogic.CompareVersions(selfVersion, tokenVersion) != 0)
                throw new InvalidOperationException("Update version mismatch");
            string? targetVersion = null;
            try { targetVersion = FileVersionInfo.GetVersionInfo(targetFull).FileVersion; }
            catch { }
            if (targetVersion is not null &&
                !DjnLink.Core.UpdateLogic.IsNewer(selfVersion, targetVersion))
                throw new InvalidOperationException("Refusing update downgrade");
            string expectedSha = token.GetProperty("sha256").GetString() ?? "";
            string actualSha;
            using (var fs = File.OpenRead(self))
                actualSha = Convert.ToHexString(SHA256.HashData(fs)).ToLowerInvariant();
            if (!string.Equals(actualSha, expectedSha, StringComparison.OrdinalIgnoreCase))
                throw new InvalidOperationException("Update binary hash mismatch");
            try { File.Delete(tokenPath); } catch { }
            // Stage + hash BEFORE waiting: a running exe can be renamed
            // aside during the wait and replaced; the staged copy is the
            // exact bytes that were verified.
            string staged = targetFull + ".new-" + Guid.NewGuid().ToString("N");
            File.Copy(self, staged, overwrite: false);
            string stagedSha;
            using (var fs = new FileStream(staged, FileMode.Open,
                       FileAccess.ReadWrite, FileShare.None))
            {
                fs.Flush(flushToDisk: true);
                fs.Position = 0;
                stagedSha = Convert.ToHexString(
                    SHA256.HashData(fs)).ToLowerInvariant();
            }
            if (!string.Equals(stagedSha, expectedSha,
                    StringComparison.OrdinalIgnoreCase))
            {
                try { File.Delete(staged); } catch { }
                throw new InvalidOperationException("Staged update hash mismatch");
            }
            try
            {
                using var old = Process.GetProcessById(oldPid);
                string? oldPath = null;
                try { oldPath = old.MainModule?.FileName; } catch { }
                if (oldPath is not null &&
                    !string.Equals(Path.GetFullPath(oldPath), targetFull,
                        StringComparison.OrdinalIgnoreCase))
                    throw new InvalidOperationException("Update pid does not match target");
                if (!old.WaitForExit(30_000))
                    throw new InvalidOperationException("Old version did not exit");
            }
            catch (ArgumentException) { /* already exited */ }

            backup = targetFull + ".bak-" + Guid.NewGuid().ToString("N");
            string? backupSha = null;
            if (File.Exists(targetFull))
            {
                File.Copy(targetFull, backup, overwrite: false);
                using var bfs = File.OpenRead(backup);
                backupSha = Convert.ToHexString(
                    SHA256.HashData(bfs)).ToLowerInvariant();
            }
            else backup = null;
            void Rollback()
            {
                if (backup is null || backupSha is null ||
                    !File.Exists(backup)) return;
                using var bfs = File.OpenRead(backup);
                string nowSha = Convert.ToHexString(
                    SHA256.HashData(bfs)).ToLowerInvariant();
                if (string.Equals(nowSha, backupSha,
                        StringComparison.OrdinalIgnoreCase))
                    File.Copy(backup, targetFull, overwrite: true);
            }
            // Re-hash immediately before the move: the staged file sat in
            // a user-writable folder during the wait.
            using (var sfs = File.OpenRead(staged))
            {
                string nowSha = Convert.ToHexString(
                    SHA256.HashData(sfs)).ToLowerInvariant();
                if (!string.Equals(nowSha, expectedSha,
                        StringComparison.OrdinalIgnoreCase))
                    throw new InvalidOperationException(
                        "Staged update changed during wait");
            }
            try
            {
                File.Move(staged, targetFull, overwrite: true);
                Process.Start(new ProcessStartInfo(targetFull)
                    { UseShellExecute = true });
            }
            catch
            {
                try { File.Delete(staged); } catch { }
                Rollback();
                throw;
            }
            // Backup is kept until the new version's first successful
            // start cleans it up (see CleanupUpdateLeftovers): a crashing
            // new version must not brick the install.
        }
        catch (Exception ex)
        {
            CrashLog.Write("ApplyUpdate", ex);
            try
            {
                MessageBox.Show(
                    "التحديث ما اتثبتش: " + ex.Message,
                    "دجن لينك — Djn Link",
                    MessageBoxButton.OK, MessageBoxImage.Warning);
            }
            catch { }
            // Never execute the target after a failed update.
        }
    }

    /// <summary>First successful start after an update: remove the kept
    /// backup and any orphan staged files beside the exe.</summary>
    private static void CleanupUpdateLeftovers()
    {
        try
        {
            string? exe = Environment.ProcessPath;
            if (exe is null) return;
            string dir = Path.GetDirectoryName(exe)!;
            string name = Path.GetFileName(exe);
            foreach (string pattern in new[] { name + ".bak-*", name + ".new-*" })
                foreach (string file in Directory.GetFiles(dir, pattern))
                    try { File.Delete(file); } catch { }
            // Habitual elevation gives a trusted phone admin-level remote
            // input; warn once in the log + dialog.
            using var identity = WindowsIdentity.GetCurrent();
            if (new WindowsPrincipal(identity).IsInRole(
                    WindowsBuiltInRole.Administrator))
                CrashLog.Write("ElevationWarning", new InvalidOperationException(
                    "Djn Link is running as administrator. A trusted phone " +
                    "then has admin-level remote input and file access. " +
                    "Run it normally instead."));
        }
        catch { /* cleanup/warning is best-effort */ }
    }

    protected override void OnStartup(StartupEventArgs e)
    {
        try
        {
            // In-app update swap: the downloaded exe runs with
            // --apply-update "<targetExe>" <oldPid>, waits for the old
            // process to exit, copies itself over the target, relaunches.
            if (e.Args.Length >= 3 && e.Args[0] == "--apply-update")
            {
                ApplyUpdateAndRelaunch(e.Args[1],
                    int.TryParse(e.Args[2], out int oldPid) ? oldPid : 0);
                Shutdown();
                return;
            }
            if (e.Args.Length >= 1 && e.Args[0] == "--ensure-firewall")
            {
                // Elevated helper: only creates the two program-scoped
                // private-profile rules via absolute-path netsh.
                bool ok = FirewallManager.EnsureRulesElevated();
                Shutdown(ok ? 0 : 1);
                return;
            }
            // Explorer verb / CLI: --send "<path>" (repeatable).
            var sendPaths = new List<string>();
            for (int i = 0; i < e.Args.Length - 1; i++)
                if (e.Args[i] == "--send") sendPaths.Add(e.Args[i + 1]);

            // Single instance: a second launch forwards its --send paths to
            // the running instance and brings its window to front. It must
            // NEVER exit silently — that reads as "double-click does
            // nothing" when the first instance is hidden in the tray.
            // Stable per-user name: string.GetHashCode() is randomized per
            // process in .NET, which made single-instance never trigger.
            string sid = WindowsIdentity.GetCurrent().User?.Value ?? Environment.UserName;
            string mutexName = "Local\\DjnLink.SingleInstance." +
                Convert.ToHexString(SHA256.HashData(
                    Encoding.UTF8.GetBytes(sid)))[..16];
            try
            {
                var mutexSecurity = new MutexSecurity();
                mutexSecurity.AddAccessRule(new MutexAccessRule(
                    new SecurityIdentifier(sid),
                    MutexRights.FullControl, AccessControlType.Allow));
                _mutex = MutexAcl.Create(true, mutexName, out bool createdNew,
                    mutexSecurity);
                if (!createdNew)
                {
                    // Abandoned mutex from a crashed instance: try to own it.
                    try { createdNew = _mutex.WaitOne(0); }
                    catch (AbandonedMutexException) { createdNew = true; }
                }
                if (!createdNew)
                {
                foreach (var path in sendPaths) SendPipe.TryForward(path);
                // Pipe 'show' works when the running instance is this
                // version; Win32 window restore also surfaces an older
                // version hidden in the tray. Try both.
                bool shown = SendPipe.TryShow();
                shown = ExistingWindow.BringToFront() || shown;
                if (!shown)
                {
                    MessageBox.Show(
                        "دجن لينك شغال أصلاً، غالباً مستخبي جنب الساعة.\n\n" +
                        "دوس على أيقونته هناك عشان يظهر، أو اقفله من قائمة الأيقونة (خروج) " +
                        "وبعدين شغّل النسخة دي تاني.\n\n" +
                        "(Djn Link is already running, probably hidden in the system tray. " +
                        "Click its tray icon to show it, or exit it there and launch again.)",
                        "دجن لينك — Djn Link",
                        MessageBoxButton.OK, MessageBoxImage.Information);
                }
                    Shutdown();
                    return;
                }
            }
            catch (Exception ex) { CrashLog.Write("SingleInstanceMutex", ex); }
            CleanupUpdateLeftovers();
            ShutdownMode = ShutdownMode.OnExplicitShutdown; // closing hides to tray
            var window = new MainWindow(sendPaths);
            MainWindow = window;
            window.Show();
            window.Activate();
            base.OnStartup(e);
        }
        catch (Exception ex)
        {
            CrashLog.ShowArabicError("OnStartup", ex);
            Shutdown(1);
        }
    }
}

/// <summary>
/// Finds another DjnLink process's main window (any version, including an
/// older build hidden in the tray whose pipe does not know the 'show'
/// message) and restores/foregrounds it via Win32.
/// </summary>
public static class ExistingWindow
{
    private delegate bool EnumWindowsProc(IntPtr hwnd, IntPtr lParam);

    [DllImport("user32.dll")]
    private static extern bool EnumWindows(EnumWindowsProc callback, IntPtr lParam);
    [DllImport("user32.dll")]
    private static extern uint GetWindowThreadProcessId(IntPtr hwnd, out uint processId);
    [DllImport("user32.dll")]
    private static extern bool ShowWindow(IntPtr hwnd, int command);
    [DllImport("user32.dll")]
    private static extern bool SetForegroundWindow(IntPtr hwnd);
    [DllImport("user32.dll")]
    private static extern bool BringWindowToTop(IntPtr hwnd);
    [DllImport("user32.dll")]
    private static extern bool IsIconic(IntPtr hwnd);

    private const int SwShow = 5;
    private const int SwRestore = 9;

    public static bool BringToFront()
    {
        try
        {
            int currentPid = Environment.ProcessId;
            var otherPids = new HashSet<int>();
            foreach (var process in Process.GetProcessesByName("DjnLink"))
            {
                using (process)
                {
                    if (process.Id != currentPid) otherPids.Add(process.Id);
                }
            }
            if (otherPids.Count == 0) return false;

            IntPtr found = IntPtr.Zero;
            EnumWindows((hwnd, _) =>
            {
                GetWindowThreadProcessId(hwnd, out uint pid);
                if (otherPids.Contains((int)pid))
                {
                    found = hwnd;
                    return false; // stop enumerating
                }
                return true;
            }, IntPtr.Zero);
            if (found == IntPtr.Zero) return false;

            ShowWindow(found, IsIconic(found) ? SwRestore : SwShow);
            BringWindowToTop(found);
            SetForegroundWindow(found);
            return true;
        }
        catch (Exception ex)
        {
            CrashLog.Write("ExistingWindow.BringToFront", ex);
            return false;
        }
    }
}
