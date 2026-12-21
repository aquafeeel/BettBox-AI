// A disposable desktop for an ordinary credentialed process in the offline lab.
// It does not create an AppContainer or alter an existing window station.
using System;
using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text.RegularExpressions;
using System.Threading;

public sealed class BettBoxAILabUserDesktop : IDisposable
{
    private IntPtr station;
    private IntPtr desktop;
    public Process Process { get; private set; }

    public static BettBoxAILabUserDesktop Start(ProcessStartInfo info, string userSid)
    {
        if (Environment.GetEnvironmentVariable("COMPUTERNAME") != "AI-GUARD-PRO" ||
            !Regex.IsMatch(info.UserName ?? "", "^BettBoxAILab[0-9a-f]{8}$") ||
            info.FileName != @"C:\Program Files\BettBox-AI Lab Acceptance\claudeguard\claudeguard-cli.exe" ||
            (info.Arguments != "--managed-status" && info.Arguments != "--managed-launch") ||
            !Regex.IsMatch(userSid ?? "", "^S-1-5-21-[0-9]+-[0-9]+-[0-9]+-[0-9]+$"))
            throw new InvalidOperationException("Unexpected ordinary-user desktop fixture");
        BettBoxAILabUserDesktop owned = new BettBoxAILabUserDesktop();
        Exception failure = null;
        Thread worker = new Thread(delegate()
        {
            IntPtr originalStation = GetProcessWindowStation();
            IntPtr originalDesktop = GetThreadDesktop(GetCurrentThreadId());
            IntPtr descriptor = IntPtr.Zero;
            bool stationSelected = false;
            bool desktopSelected = false;
            try
            {
                string caller = WindowsIdentity.GetCurrent().User.Value;
                string sddl = "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;" + caller + ")(A;;GA;;;" + userSid + ")";
                uint size;
                if (!ConvertStringSecurityDescriptorToSecurityDescriptor(sddl, 1, out descriptor, out size)) throw new Win32Exception();
                SecurityAttributes attributes = new SecurityAttributes();
                attributes.Length = (uint)Marshal.SizeOf(typeof(SecurityAttributes));
                attributes.Descriptor = descriptor;
                string name = "BettBoxAIUserLab-" + Guid.NewGuid().ToString("N");
                owned.station = CreateWindowStation(name, 0, 0x000f037f, ref attributes);
                if (owned.station == IntPtr.Zero) throw new Win32Exception();
                if (!SetProcessWindowStation(owned.station)) throw new Win32Exception();
                stationSelected = true;
                owned.desktop = CreateDesktop("Default", IntPtr.Zero, IntPtr.Zero, 0, 0x000f01ff, ref attributes);
                if (owned.desktop == IntPtr.Zero) throw new Win32Exception();
                if (!SetThreadDesktop(owned.desktop)) throw new Win32Exception();
                desktopSelected = true;
                // ProcessStartInfo credentials remain SecureString. A null
                // STARTUPINFO desktop inherits these newly owned objects.
                owned.Process = Process.Start(info);
                if (owned.Process == null) throw new InvalidOperationException("The ordinary-user fixture did not start");
            }
            catch (Exception error) { failure = error; }
            finally
            {
                if (stationSelected && !SetProcessWindowStation(originalStation)) failure = new Win32Exception();
                if (desktopSelected && !SetThreadDesktop(originalDesktop)) failure = new Win32Exception();
                if (descriptor != IntPtr.Zero) LocalFree(descriptor);
            }
        });
        worker.IsBackground = true;
        worker.Start();
        worker.Join();
        if (failure != null)
        {
            if (owned.Process != null)
            {
                try { if (!owned.Process.HasExited) { owned.Process.Kill(); owned.Process.WaitForExit(); } }
                finally { owned.Process.Dispose(); }
            }
            owned.Dispose();
            throw new InvalidOperationException("The disposable ordinary-user desktop could not start the fixed process", failure);
        }
        return owned;
    }

    public void Dispose()
    {
        if (desktop != IntPtr.Zero)
        {
            IntPtr value = desktop;
            desktop = IntPtr.Zero;
            if (!CloseDesktop(value)) throw new Win32Exception();
        }
        if (station != IntPtr.Zero)
        {
            IntPtr value = station;
            station = IntPtr.Zero;
            if (!CloseWindowStation(value)) throw new Win32Exception();
        }
    }

    [StructLayout(LayoutKind.Sequential)] private struct SecurityAttributes { public uint Length; public IntPtr Descriptor; [MarshalAs(UnmanagedType.Bool)] public bool Inherit; }
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)] private static extern bool ConvertStringSecurityDescriptorToSecurityDescriptor(string text, uint revision, out IntPtr descriptor, out uint size);
    [DllImport("kernel32.dll")] private static extern IntPtr LocalFree(IntPtr memory);
    [DllImport("kernel32.dll")] private static extern uint GetCurrentThreadId();
    [DllImport("user32.dll", EntryPoint = "CreateWindowStationW", CharSet = CharSet.Unicode, SetLastError = true)] private static extern IntPtr CreateWindowStation(string name, uint flags, uint access, ref SecurityAttributes attributes);
    [DllImport("user32.dll", SetLastError = true)] private static extern bool SetProcessWindowStation(IntPtr value);
    [DllImport("user32.dll")] private static extern IntPtr GetProcessWindowStation();
    [DllImport("user32.dll")] private static extern IntPtr GetThreadDesktop(uint thread);
    [DllImport("user32.dll", SetLastError = true)] private static extern bool SetThreadDesktop(IntPtr value);
    [DllImport("user32.dll", EntryPoint = "CreateDesktopW", CharSet = CharSet.Unicode, SetLastError = true)] private static extern IntPtr CreateDesktop(string name, IntPtr device, IntPtr mode, uint flags, uint access, ref SecurityAttributes attributes);
    [DllImport("user32.dll", SetLastError = true)] private static extern bool CloseDesktop(IntPtr value);
    [DllImport("user32.dll", SetLastError = true)] private static extern bool CloseWindowStation(IntPtr value);
}
