// Disposable-guest experiment. This is not a production application launcher.
using System;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Text.RegularExpressions;

internal static class ManagedAppContainerProbe
{
    private static string Name;
    private static string Root;
    private static string Executable;

    private static int Main(string[] args)
    {
        IntPtr sid = IntPtr.Zero;
        try
        {
            if (Environment.GetEnvironmentVariable("COMPUTERNAME") != "AI-GUARD-PRO")
                throw new InvalidOperationException("This experiment requires the disposable protected guest");
            if (args.Length != 3 || !Regex.IsMatch(args[1], "^[0-9]{8}T[0-9]{6}Z$") ||
                !Regex.IsMatch(args[2], "^[a-z][a-z0-9-]{0,55}$"))
                throw new ArgumentException("Expected a fixed operation, run ID and label");
            Name = "BettBoxAI.Lab." + args[1];
            Root = @"C:\BettBox-AI-Acceptance\Protocol\" + args[1];
            string binaryRoot = @"C:\BettBox-AI-Acceptance\AppContainer\" + args[1];
            Executable = Path.Combine(binaryRoot, "Probe.exe");
            if (args[0] == "prepare")
            {
                if (!File.Exists(Executable) || File.Exists(Path.Combine(Root, "appcontainer.owned")))
                    throw new InvalidOperationException("Unexpected experiment input or existing ownership marker");
                Check(CreateAppContainerProfile(Name, Name, "BettBox-AI offline network experiment", IntPtr.Zero, 0, out sid));
                try
                {
                    SecurityIdentifier identity = new SecurityIdentifier(sid);
                    Grant(binaryRoot, identity, FileSystemRights.ReadAndExecute);
                    Grant(Root, identity, FileSystemRights.Modify);
                    File.WriteAllText(Path.Combine(Root, "appcontainer.owned"), Name);
                    Console.WriteLine("created=" + identity.Value);
                }
                catch
                {
                    SecurityIdentifier identity = new SecurityIdentifier(sid);
                    try { RemoveGrant(binaryRoot, identity); } catch (Exception cleanup) { Console.Error.WriteLine(cleanup.Message); }
                    try { RemoveGrant(Root, identity); } catch (Exception cleanup) { Console.Error.WriteLine(cleanup.Message); }
                    Check(DeleteAppContainerProfile(Name));
                    throw;
                }
                return 0;
            }
            if (!File.Exists(Path.Combine(Root, "appcontainer.owned")) ||
                File.ReadAllText(Path.Combine(Root, "appcontainer.owned")) != Name)
                throw new InvalidOperationException("The current run does not own this profile");
            if (args[0] == "loopback-enable" || args[0] == "cleanup")
            {
                bool enable = args[0] == "loopback-enable";
                int code = Loopback(enable);
                if (code != 0) throw new InvalidOperationException("Loopback configuration exit=" + code);
                if (!enable)
                {
                    Check(DeriveAppContainerSidFromAppContainerName(Name, out sid));
                    Check(DeleteAppContainerProfile(Name));
                    RemoveGrant(binaryRoot, new SecurityIdentifier(sid));
                    RemoveGrant(Root, new SecurityIdentifier(sid));
                    File.Delete(Path.Combine(Root, "appcontainer.owned"));
                    Console.WriteLine("profile_deleted=true");
                }
                return 0;
            }
            if (!Regex.IsMatch(args[0], "^(tcp[46]|udp[46]|system-dns|local-tcp|local-udp|proxy|child-same|child-other|child-proxy|control-probe)$"))
                throw new ArgumentException("Unknown fixed network operation");
            Check(DeriveAppContainerSidFromAppContainerName(Name, out sid));
            return Launch(sid, args[0] + " " + args[1] + " " + args[2]);
        }
        catch (Exception error)
        {
            Console.Error.WriteLine(error.GetType().Name + " " + error.Message);
            return 20;
        }
        finally { if (sid != IntPtr.Zero) FreeSid(sid); }
    }

    private static void Grant(string path, SecurityIdentifier sid, FileSystemRights rights)
    {
        DirectorySecurity acl = Directory.GetAccessControl(path);
        acl.AddAccessRule(new FileSystemAccessRule(sid, rights,
            InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
            PropagationFlags.None, AccessControlType.Allow));
        Directory.SetAccessControl(path, acl);
    }

    private static int Loopback(bool enable)
    {
        ProcessStartInfo start = new ProcessStartInfo(
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "CheckNetIsolation.exe"),
            "LoopbackExempt " + (enable ? "-a" : "-d") + " -n=" + Name);
        start.UseShellExecute = false;
        start.CreateNoWindow = true;
        start.RedirectStandardOutput = true;
        start.RedirectStandardError = true;
        StringBuilder output = new StringBuilder();
        StringBuilder errors = new StringBuilder();
        using (Process process = new Process())
        {
            process.StartInfo = start;
            process.OutputDataReceived += delegate(object sender, DataReceivedEventArgs data) { if (data.Data != null) lock (output) output.AppendLine(data.Data); };
            process.ErrorDataReceived += delegate(object sender, DataReceivedEventArgs data) { if (data.Data != null) lock (errors) errors.AppendLine(data.Data); };
            process.Start();
            process.BeginOutputReadLine();
            process.BeginErrorReadLine();
            if (!process.WaitForExit(5000)) { process.Kill(); process.WaitForExit(1000); throw new TimeoutException("Loopback configuration timed out"); }
            lock (output) Console.WriteLine(output.ToString().Trim());
            lock (errors) Console.Error.Write(errors.ToString());
            return process.ExitCode;
        }
    }

    private static void RemoveGrant(string path, SecurityIdentifier sid)
    {
        DirectorySecurity acl = Directory.GetAccessControl(path);
        acl.PurgeAccessRules(sid);
        Directory.SetAccessControl(path, acl);
    }

    private static int Launch(IntPtr sid, string arguments)
    {
        IntPtr size = IntPtr.Zero;
        InitializeProcThreadAttributeList(IntPtr.Zero, 1, 0, ref size);
        IntPtr attributes = Marshal.AllocHGlobal(size);
        IntPtr capabilities = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(SecurityCapabilities)));
        ProcessInformation process = new ProcessInformation();
        IntPtr job = CreateJobObject(IntPtr.Zero, null);
        bool initialized = false;
        try
        {
            if (job == IntPtr.Zero) throw new Win32Exception();
            JobExtendedLimits limits = new JobExtendedLimits();
            limits.Basic.LimitFlags = 0x2000; // JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
            int length = Marshal.SizeOf(typeof(JobExtendedLimits));
            IntPtr data = Marshal.AllocHGlobal(length);
            try
            {
                Marshal.StructureToPtr(limits, data, false);
                if (!SetInformationJobObject(job, 9, data, (uint)length)) throw new Win32Exception();
            }
            finally { Marshal.FreeHGlobal(data); }
            if (!InitializeProcThreadAttributeList(attributes, 1, 0, ref size)) throw new Win32Exception();
            initialized = true;
            SecurityCapabilities caps = new SecurityCapabilities();
            caps.AppContainerSid = sid; // Deliberately no network capabilities.
            Marshal.StructureToPtr(caps, capabilities, false);
            if (!UpdateProcThreadAttribute(attributes, 0, new IntPtr(0x20009), capabilities,
                new IntPtr(Marshal.SizeOf(typeof(SecurityCapabilities))), IntPtr.Zero, IntPtr.Zero)) throw new Win32Exception();
            StartupInformationEx startup = new StartupInformationEx();
            startup.Startup.cb = (uint)Marshal.SizeOf(typeof(StartupInformationEx));
            startup.Attributes = attributes;
            StringBuilder command = new StringBuilder("\"" + Executable + "\" " + arguments);
            if (!CreateProcess(Executable, command, IntPtr.Zero, IntPtr.Zero, false,
                0x08080004, IntPtr.Zero, Path.GetDirectoryName(Executable), ref startup, out process)) throw new Win32Exception();
            if (!AssignProcessToJobObject(job, process.Process))
            {
                TerminateProcess(process.Process, 20);
                throw new Win32Exception();
            }
            if (ResumeThread(process.Thread) == uint.MaxValue) throw new Win32Exception();
            if (WaitForSingleObject(process.Process, 10000) != 0) throw new TimeoutException("Contained probe timed out");
            uint exit;
            if (!GetExitCodeProcess(process.Process, out exit)) throw new Win32Exception();
            Console.WriteLine("contained_exit=" + exit);
            return (int)exit;
        }
        finally
        {
            if (job != IntPtr.Zero) CloseHandle(job);
            if (process.Thread != IntPtr.Zero) CloseHandle(process.Thread);
            if (process.Process != IntPtr.Zero) CloseHandle(process.Process);
            if (initialized) DeleteProcThreadAttributeList(attributes);
            Marshal.FreeHGlobal(capabilities);
            Marshal.FreeHGlobal(attributes);
        }
    }

    private static void Check(int result) { if (result < 0) Marshal.ThrowExceptionForHR(result); }
    [StructLayout(LayoutKind.Sequential)] private struct SecurityCapabilities { public IntPtr AppContainerSid, Capabilities; public uint Count, Reserved; }
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)] private struct StartupInformation
    {
        public uint cb; public string Reserved, Desktop, Title;
        public uint X, Y, XSize, YSize, XCountChars, YCountChars, FillAttribute, Flags;
        public ushort ShowWindow, ReservedBytes; public IntPtr ReservedData, Input, Output, Error;
    }
    [StructLayout(LayoutKind.Sequential)] private struct StartupInformationEx { public StartupInformation Startup; public IntPtr Attributes; }
    [StructLayout(LayoutKind.Sequential)] private struct ProcessInformation { public IntPtr Process, Thread; public uint ProcessId, ThreadId; }
    [StructLayout(LayoutKind.Sequential)] private struct JobBasicLimits
    {
        public long ProcessTime, JobTime; public uint LimitFlags;
        public UIntPtr MinimumWorkingSet, MaximumWorkingSet; public uint ActiveProcessLimit;
        public UIntPtr Affinity; public uint Priority, Scheduling;
    }
    [StructLayout(LayoutKind.Sequential)] private struct IoCounters { public ulong ReadOperations, WriteOperations, OtherOperations, ReadBytes, WriteBytes, OtherBytes; }
    [StructLayout(LayoutKind.Sequential)] private struct JobExtendedLimits { public JobBasicLimits Basic; public IoCounters Io; public UIntPtr ProcessMemory, JobMemory, PeakProcessMemory, PeakJobMemory; }
    [DllImport("userenv.dll", CharSet = CharSet.Unicode)] private static extern int CreateAppContainerProfile(string name, string display, string description, IntPtr capabilities, uint count, out IntPtr sid);
    [DllImport("userenv.dll", CharSet = CharSet.Unicode)] private static extern int DeriveAppContainerSidFromAppContainerName(string name, out IntPtr sid);
    [DllImport("userenv.dll", CharSet = CharSet.Unicode)] private static extern int DeleteAppContainerProfile(string name);
    [DllImport("advapi32.dll")] private static extern IntPtr FreeSid(IntPtr sid);
    [DllImport("kernel32.dll", SetLastError = true)] private static extern bool InitializeProcThreadAttributeList(IntPtr list, int count, uint flags, ref IntPtr size);
    [DllImport("kernel32.dll", SetLastError = true)] private static extern bool UpdateProcThreadAttribute(IntPtr list, uint flags, IntPtr attribute, IntPtr value, IntPtr size, IntPtr previous, IntPtr returnedSize);
    [DllImport("kernel32.dll")] private static extern void DeleteProcThreadAttributeList(IntPtr list);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)] private static extern bool CreateProcess(string application, StringBuilder command, IntPtr processAttributes, IntPtr threadAttributes, bool inherit, uint flags, IntPtr environment, string directory, ref StartupInformationEx startup, out ProcessInformation process);
    [DllImport("kernel32.dll", SetLastError = true)] private static extern IntPtr CreateJobObject(IntPtr security, string name);
    [DllImport("kernel32.dll", SetLastError = true)] private static extern bool SetInformationJobObject(IntPtr job, int information, IntPtr data, uint size);
    [DllImport("kernel32.dll", SetLastError = true)] private static extern bool AssignProcessToJobObject(IntPtr job, IntPtr process);
    [DllImport("kernel32.dll", SetLastError = true)] private static extern uint ResumeThread(IntPtr thread);
    [DllImport("kernel32.dll")] private static extern uint WaitForSingleObject(IntPtr handle, uint milliseconds);
    [DllImport("kernel32.dll", SetLastError = true)] private static extern bool GetExitCodeProcess(IntPtr process, out uint code);
    [DllImport("kernel32.dll", SetLastError = true)] private static extern bool TerminateProcess(IntPtr process, uint code);
    [DllImport("kernel32.dll")] private static extern bool CloseHandle(IntPtr handle);
}
