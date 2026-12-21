// Credentialed process creation only for the fixed offline test guest.
// This fixture neither creates an AppContainer nor changes existing desktop ACLs.
using System;
using System.Collections;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Security;
using System.Security.Principal;
using System.Text;
using System.Text.RegularExpressions;
using Microsoft.Win32.SafeHandles;

public sealed class BettBoxAILabUserDesktop : IDisposable
{
    private IntPtr station;
    private IntPtr desktop;
    public BettBoxAILabCredentialProcess Process { get; private set; }

    public static BettBoxAILabUserDesktop Start(ProcessStartInfo info, string userSid)
    {
        if (Environment.GetEnvironmentVariable("COMPUTERNAME") != "AI-GUARD-PRO" ||
            !Regex.IsMatch(info.UserName ?? "", "^BettBoxAILab[0-9a-f]{8}$") ||
            info.Domain != "AI-GUARD-PRO" || info.Password == null || info.Password.Length == 0 ||
            info.FileName != @"C:\Program Files\BettBox-AI Lab Acceptance\claudeguard\claudeguard-cli.exe" ||
            (info.Arguments != "--managed-status" && info.Arguments != "--managed-launch") ||
            !Regex.IsMatch(userSid ?? "", "^S-1-5-21-[0-9]+-[0-9]+-[0-9]+-[0-9]+$"))
            throw new InvalidOperationException("Unexpected ordinary-user desktop fixture");

        BettBoxAILabUserDesktop owned = new BettBoxAILabUserDesktop();
        IntPtr descriptor = IntPtr.Zero;
        IntPtr password = IntPtr.Zero;
        IntPtr environment = IntPtr.Zero;
        IntPtr inputRead = IntPtr.Zero, inputWrite = IntPtr.Zero;
        IntPtr outputRead = IntPtr.Zero, outputWrite = IntPtr.Zero;
        IntPtr errorRead = IntPtr.Zero, errorWrite = IntPtr.Zero;
        ProcessInformation child = new ProcessInformation();
        try
        {
            string caller = WindowsIdentity.GetCurrent().User.Value;
            string sddl = "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;" + caller + ")(A;;GA;;;" + userSid + ")";
            uint size;
            if (!ConvertStringSecurityDescriptorToSecurityDescriptor(sddl, 1, out descriptor, out size)) throw new Win32Exception();
            SecurityAttributes attributes = new SecurityAttributes();
            attributes.Length = (uint)Marshal.SizeOf(typeof(SecurityAttributes));
            attributes.Descriptor = descriptor;
            string stationName = "BettBoxAIUserLab-" + Guid.NewGuid().ToString("N");
            owned.station = CreateWindowStation(stationName, 0, 0x000f037f, ref attributes);
            if (owned.station == IntPtr.Zero) throw new Win32Exception();
            IntPtr previous = GetProcessWindowStation();
            if (!SetProcessWindowStation(owned.station)) throw new Win32Exception();
            try
            {
                // Only desktop creation needs the station selected. The remoting
                // thread keeps its original desktop throughout the fixture.
                owned.desktop = CreateDesktop("Default", IntPtr.Zero, IntPtr.Zero, 0, 0x000f01ff, ref attributes);
                if (owned.desktop == IntPtr.Zero) throw new Win32Exception();
            }
            finally { if (!SetProcessWindowStation(previous)) throw new Win32Exception(); }

            SecurityAttributes pipeAttributes = new SecurityAttributes();
            pipeAttributes.Length = (uint)Marshal.SizeOf(typeof(SecurityAttributes));
            pipeAttributes.Inherit = true;
            if (!CreatePipe(out inputRead, out inputWrite, ref pipeAttributes, 0) ||
                !CreatePipe(out outputRead, out outputWrite, ref pipeAttributes, 0) ||
                !CreatePipe(out errorRead, out errorWrite, ref pipeAttributes, 0)) throw new Win32Exception();
            foreach (IntPtr handle in new IntPtr[] { inputWrite, outputRead, errorRead })
                if (!SetHandleInformation(handle, 1, 0)) throw new Win32Exception();

            SortedDictionary<string, string> values = new SortedDictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            foreach (DictionaryEntry item in info.EnvironmentVariables)
            {
                string key = (string)item.Key;
                string value = (string)item.Value ?? "";
                if (key.IndexOf('\0') >= 0 || value.IndexOf('\0') >= 0) throw new InvalidOperationException("Invalid lab environment");
                values.Add(key, value);
            }
            StringBuilder block = new StringBuilder();
            foreach (KeyValuePair<string, string> pair in values) block.Append(pair.Key).Append('=').Append(pair.Value).Append('\0');
            block.Append('\0');
            environment = Marshal.StringToHGlobalUni(block.ToString());
            password = Marshal.SecureStringToGlobalAllocUnicode(info.Password);
            StartupInfo startup = new StartupInfo();
            startup.Size = (uint)Marshal.SizeOf(typeof(StartupInfo));
            startup.Desktop = stationName + "\\Default";
            startup.Flags = 0x00000101; // STARTF_USESTDHANDLES | STARTF_USESHOWWINDOW
            startup.StandardInput = inputRead;
            startup.StandardOutput = outputWrite;
            startup.StandardError = errorWrite;
            StringBuilder command = new StringBuilder("\"" + info.FileName + "\" " + info.Arguments);
            if (!CreateProcessWithLogonW(info.UserName, info.Domain, password, 1, info.FileName,
                command, 0x08000400, environment, info.WorkingDirectory, ref startup, out child)) throw new Win32Exception();
            CloseOwnedHandle(ref child.Thread);
            owned.Process = new BettBoxAILabCredentialProcess(child.Process, child.ProcessId, inputWrite, outputRead, errorRead);
            child.Process = inputWrite = outputRead = errorRead = IntPtr.Zero;
            return owned;
        }
        catch
        {
            if (child.Process != IntPtr.Zero) { TerminateProcess(child.Process, 125); WaitForSingleObject(child.Process, 5000); }
            owned.Dispose();
            throw;
        }
        finally
        {
            if (password != IntPtr.Zero) Marshal.ZeroFreeGlobalAllocUnicode(password);
            if (environment != IntPtr.Zero) Marshal.FreeHGlobal(environment);
            if (descriptor != IntPtr.Zero) LocalFree(descriptor);
            CloseOwnedHandle(ref child.Thread); CloseOwnedHandle(ref child.Process);
            CloseOwnedHandle(ref inputRead); CloseOwnedHandle(ref inputWrite);
            CloseOwnedHandle(ref outputRead); CloseOwnedHandle(ref outputWrite);
            CloseOwnedHandle(ref errorRead); CloseOwnedHandle(ref errorWrite);
        }
    }

    public void Dispose()
    {
        if (Process != null) { Process.Dispose(); Process = null; }
        Exception failure = null;
        if (desktop != IntPtr.Zero)
        {
            IntPtr value = desktop; desktop = IntPtr.Zero;
            if (!CloseDesktop(value)) failure = new Win32Exception();
        }
        if (station != IntPtr.Zero)
        {
            IntPtr value = station; station = IntPtr.Zero;
            if (!CloseWindowStation(value) && failure == null) failure = new Win32Exception();
        }
        if (failure != null) throw failure;
    }

    private static void CloseOwnedHandle(ref IntPtr handle)
    {
        IntPtr value = handle; handle = IntPtr.Zero;
        if (value != IntPtr.Zero) CloseHandle(value);
    }

    [StructLayout(LayoutKind.Sequential)] private struct SecurityAttributes { public uint Length; public IntPtr Descriptor; [MarshalAs(UnmanagedType.Bool)] public bool Inherit; }
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)] private struct StartupInfo
    {
        public uint Size; public string Reserved; public string Desktop; public string Title;
        public uint X, Y, XSize, YSize, XCountChars, YCountChars, FillAttribute, Flags;
        public ushort ShowWindow, ReservedSize; public IntPtr ReservedPointer, StandardInput, StandardOutput, StandardError;
    }
    [StructLayout(LayoutKind.Sequential)] private struct ProcessInformation { public IntPtr Process, Thread; public int ProcessId, ThreadId; }
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)] private static extern bool ConvertStringSecurityDescriptorToSecurityDescriptor(string text, uint revision, out IntPtr descriptor, out uint size);
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)] private static extern bool CreateProcessWithLogonW(string user, string domain, IntPtr password, uint logonFlags, string application, StringBuilder command, uint flags, IntPtr environment, string directory, ref StartupInfo startup, out ProcessInformation process);
    [DllImport("kernel32.dll")] private static extern IntPtr LocalFree(IntPtr memory);
    [DllImport("kernel32.dll", SetLastError = true)] private static extern bool CreatePipe(out IntPtr read, out IntPtr write, ref SecurityAttributes attributes, uint size);
    [DllImport("kernel32.dll", SetLastError = true)] private static extern bool SetHandleInformation(IntPtr handle, uint mask, uint flags);
    [DllImport("kernel32.dll")] private static extern bool CloseHandle(IntPtr handle);
    [DllImport("kernel32.dll")] private static extern uint WaitForSingleObject(IntPtr handle, uint milliseconds);
    [DllImport("kernel32.dll", SetLastError = true)] private static extern bool TerminateProcess(IntPtr handle, uint code);
    [DllImport("user32.dll", EntryPoint = "CreateWindowStationW", CharSet = CharSet.Unicode, SetLastError = true)] private static extern IntPtr CreateWindowStation(string name, uint flags, uint access, ref SecurityAttributes attributes);
    [DllImport("user32.dll", SetLastError = true)] private static extern bool SetProcessWindowStation(IntPtr value);
    [DllImport("user32.dll")] private static extern IntPtr GetProcessWindowStation();
    [DllImport("user32.dll", EntryPoint = "CreateDesktopW", CharSet = CharSet.Unicode, SetLastError = true)] private static extern IntPtr CreateDesktop(string name, IntPtr device, IntPtr mode, uint flags, uint access, ref SecurityAttributes attributes);
    [DllImport("user32.dll", SetLastError = true)] private static extern bool CloseDesktop(IntPtr value);
    [DllImport("user32.dll", SetLastError = true)] private static extern bool CloseWindowStation(IntPtr value);
}

public sealed class BettBoxAILabCredentialProcess : IDisposable
{
    private IntPtr handle;
    public int Id { get; private set; }
    public StreamWriter StandardInput { get; private set; }
    public StreamReader StandardOutput { get; private set; }
    public StreamReader StandardError { get; private set; }

    internal BettBoxAILabCredentialProcess(IntPtr process, int id, IntPtr input, IntPtr output, IntPtr error)
    {
        handle = process; Id = id;
        StandardInput = new StreamWriter(new FileStream(new SafeFileHandle(input, true), FileAccess.Write), new UTF8Encoding(false));
        StandardOutput = new StreamReader(new FileStream(new SafeFileHandle(output, true), FileAccess.Read), new UTF8Encoding(false, true));
        StandardError = new StreamReader(new FileStream(new SafeFileHandle(error, true), FileAccess.Read), new UTF8Encoding(false, true));
    }

    public int ExitCode
    {
        get
        {
            uint value;
            if (!GetExitCodeProcess(handle, out value)) throw new Win32Exception();
            return unchecked((int)value);
        }
    }

    public bool WaitForExit(int milliseconds)
    {
        uint result = WaitForSingleObject(handle, (uint)milliseconds);
        if (result == 0) return true;
        if (result == 258) return false;
        throw new Win32Exception();
    }

    public void WaitForExit() { if (!WaitForExit(120000)) throw new InvalidOperationException("The terminated lab process did not exit"); }
    public void Kill() { if (!TerminateProcess(handle, 125)) throw new Win32Exception(); }

    public void Dispose()
    {
        if (handle == IntPtr.Zero) return;
        try
        {
            if (!WaitForExit(0)) { Kill(); WaitForExit(); }
            if (StandardInput != null) StandardInput.Dispose();
            if (StandardOutput != null) StandardOutput.Dispose();
            if (StandardError != null) StandardError.Dispose();
        }
        finally { CloseHandle(handle); handle = IntPtr.Zero; }
    }

    [DllImport("kernel32.dll", SetLastError = true)] private static extern bool GetExitCodeProcess(IntPtr handle, out uint code);
    [DllImport("kernel32.dll", SetLastError = true)] private static extern uint WaitForSingleObject(IntPtr handle, uint milliseconds);
    [DllImport("kernel32.dll", SetLastError = true)] private static extern bool TerminateProcess(IntPtr handle, uint code);
    [DllImport("kernel32.dll")] private static extern bool CloseHandle(IntPtr handle);
}
