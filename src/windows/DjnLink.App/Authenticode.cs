using System.Runtime.InteropServices;
using System.Security.Cryptography.X509Certificates;

namespace DjnLink.App;

/// <summary>
/// Authenticode check for downloaded updates. Current releases are not
/// code-signed yet, so an unsigned file is allowed (the GitHub digest
/// check still applies). A file that carries a signature must verify:
/// a broken or untrusted signature is worse than none.
/// </summary>
internal static class Authenticode
{
    private static readonly Guid GenericVerifyV2 =
        new("00AAC56B-CD44-11d0-8CC2-00C04FC295EE");

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct WinTrustFileInfo
    {
        public uint StructSize;
        public string FilePath;
        public IntPtr FileHandle;
        public IntPtr KnownSubject;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct WinTrustData
    {
        public uint StructSize;
        public IntPtr PolicyCallbackData;
        public IntPtr SipClientData;
        public uint UiChoice;
        public uint RevocationChecks;
        public uint UnionChoice;
        public IntPtr FileInfo;
        public uint StateAction;
        public IntPtr StateData;
        public string? UrlReference;
        public uint ProvFlags;
        public uint UiContext;
        public IntPtr SignatureSettings;
    }

    [DllImport("wintrust.dll", ExactSpelling = true, CharSet = CharSet.Unicode)]
    private static extern int WinVerifyTrust(
        IntPtr hwnd, ref Guid actionId, ref WinTrustData data);

    public static bool IsAcceptable(string path)
    {
        try
        {
            using var cert = X509Certificate.CreateFromSignedFile(path);
        }
        catch
        {
            return true; // unsigned: digest check is the gate for now
        }
        var fileInfo = new WinTrustFileInfo
        {
            StructSize = (uint)Marshal.SizeOf<WinTrustFileInfo>(),
            FilePath = path,
        };
        IntPtr fileInfoPtr = Marshal.AllocHGlobal(
            Marshal.SizeOf<WinTrustFileInfo>());
        try
        {
            Marshal.StructureToPtr(fileInfo, fileInfoPtr, false);
            var data = new WinTrustData
            {
                StructSize = (uint)Marshal.SizeOf<WinTrustData>(),
                UiChoice = 2,        // WTD_UI_NONE
                RevocationChecks = 0, // WTD_REVOKE_NONE
                UnionChoice = 1,     // WTD_CHOICE_FILE
                FileInfo = fileInfoPtr,
                StateAction = 0,     // WTD_STATEACTION_IGNORE
                ProvFlags = 0x1000,  // WTD_CACHE_ONLY_URL_RETRIEVAL
            };
            Guid action = GenericVerifyV2;
            return WinVerifyTrust(IntPtr.Zero, ref action, ref data) == 0;
        }
        catch
        {
            return false;
        }
        finally
        {
            Marshal.FreeHGlobal(fileInfoPtr);
        }
    }
}
