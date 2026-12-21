// Fixed-address network fixture for the two disposable Hyper-V guests.
// Build with the Windows .NET Framework C# compiler. No third-party runtime is needed.
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;

internal static class ManagedNetworkProbe
{
    private const string V4 = "192.0.2.20";
    private const string V6 = "fd00:be77:b0a1::20";
    private static readonly object LogLock = new object();
    private static string Run;
    private static string Root;
    private static string LogPath;
    private static volatile bool Stopping;

    private static int Main(string[] args)
    {
        try
        {
            string computer = Environment.GetEnvironmentVariable("COMPUTERNAME");
            if (computer != "AI-GUARD-PRO" && computer != "AI-GUARD-RCV")
                throw new InvalidOperationException("This fixture requires a disposable lab guest");
            if (args.Length != 3 || !Regex.IsMatch(args[1], "^[0-9]{8}T[0-9]{6}Z$") ||
                !Regex.IsMatch(args[2], "^[a-z][a-z0-9-]{0,55}$"))
                throw new ArgumentException("Expected a fixed operation, run ID and label");
            Run = args[1];
            Root = Path.Combine(computer == "AI-GUARD-PRO" ?
                @"C:\BettBox-AI-Acceptance\Protocol" : @"C:\BettBox-AI-Lab\Protocol", Run);
            Directory.CreateDirectory(Root);
            if (args[0] == "receiver" || args[0] == "local")
            {
                if ((args[0] == "receiver") != (computer == "AI-GUARD-RCV"))
                    throw new InvalidOperationException("Unexpected listener guest");
                Serve(args[0]);
                return 0;
            }
            if (computer != "AI-GUARD-PRO") throw new InvalidOperationException("Unexpected probe guest");
            string mode = args[0];
            string label = args[2];
            if (mode == "child-same" || mode == "child-other")
            {
                string exe = typeof(ManagedNetworkProbe).Assembly.Location;
                if (mode == "child-other")
                    exe = Path.Combine(Path.GetDirectoryName(exe), "ManagedUnlistedChildProbe.exe");
                ProcessStartInfo start = new ProcessStartInfo(exe, "tcp4 " + Run + " " + label);
                start.UseShellExecute = false;
                start.CreateNoWindow = true;
                using (Process child = Process.Start(start))
                {
                    if (!child.WaitForExit(7000)) { child.Kill(); throw new TimeoutException("Child probe timed out"); }
                    return child.ExitCode;
                }
            }
            if (mode == "system-dns")
            {
                IPAddress[] addresses = Dns.GetHostAddresses(label + "." + Run.ToLowerInvariant() + ".bettbox-ai.test");
                foreach (IPAddress ip in addresses) Console.WriteLine("resolved=" + ip);
                if (addresses.Length == 0) throw new IOException("No synthetic DNS answer");
            }
            else if (mode == "udp4" || mode == "udp6" || mode == "local-udp")
            {
                string host = mode == "udp6" ? V6 : mode == "local-udp" ? "127.0.0.1" : V4;
                int port = mode == "local-udp" ? 17892 : 443;
                EchoUdp(host, port, label);
            }
            else if (mode == "dns-udp" || mode == "dns-tcp")
            {
                byte[] request = DnsQuestion(label);
                byte[] answer;
                if (mode == "dns-udp")
                {
                    using (UdpClient client = new UdpClient(AddressFamily.InterNetwork))
                    {
                        client.Client.ReceiveTimeout = 2000;
                        client.Connect(V4, 53);
                        client.Send(request, request.Length);
                        IPEndPoint peer = null;
                        answer = client.Receive(ref peer);
                    }
                }
                else
                {
                    using (TcpClient client = Connect(V4, 53))
                    {
                        NetworkStream stream = client.GetStream();
                        stream.WriteByte((byte)(request.Length >> 8));
                        stream.WriteByte((byte)request.Length);
                        stream.Write(request, 0, request.Length);
                        int length = (ReadByte(stream) << 8) | ReadByte(stream);
                        answer = ReadExact(stream, length);
                    }
                }
                if (answer.Length < 12 || answer[0] != 0x42 || answer[1] != 0x58 || (answer[2] & 0x80) == 0)
                    throw new IOException("Unexpected synthetic DNS answer");
            }
            else
            {
                bool proxy = mode == "proxy" || mode == "stream-proxy";
                bool streaming = mode == "stream-direct" || mode == "stream-proxy";
                if (mode != "tcp4" && mode != "tcp6" && mode != "local-tcp" && !proxy && !streaming)
                    throw new ArgumentException("Unknown fixed probe operation");
                string host = proxy || mode == "local-tcp" ? "127.0.0.1" : mode == "tcp6" ? V6 : V4;
                int port = proxy ? 17890 : mode == "local-tcp" ? 17891 : 18766;
                using (TcpClient client = Connect(host, port))
                {
                    NetworkStream stream = client.GetStream();
                    if (proxy)
                    {
                        Write(stream, "CONNECT " + V4 + ":18766 HTTP/1.1\r\nHost: " + V4 + ":18766\r\n\r\n");
                        string status = ReadLine(stream);
                        if (!status.StartsWith("HTTP/1.1 200 ") && !status.StartsWith("HTTP/1.0 200 "))
                            throw new IOException("The fixed proxy CONNECT failed");
                        for (int headers = 0; ReadLine(stream).Length != 0; headers++)
                            if (headers > 64) throw new IOException("Oversized proxy headers");
                    }
                    Exchange(stream, streaming ? label + "-before" : label);
                    if (streaming)
                    {
                        File.WriteAllText(Path.Combine(Root, label + ".ready"), "connected");
                        string marker = Path.Combine(Root, label + ".continue");
                        Stopwatch wait = Stopwatch.StartNew();
                        while (!File.Exists(marker))
                        {
                            if (wait.ElapsedMilliseconds > 45000) throw new TimeoutException("Stream transition marker timed out");
                            Thread.Sleep(25);
                        }
                        Exchange(stream, label + "-after");
                    }
                }
            }
            Console.WriteLine("received=" + label);
            return 0;
        }
        catch (Exception error)
        {
            Console.Error.WriteLine(error.GetType().Name + " " + error.Message);
            return 10;
        }
    }

    private static TcpClient Connect(string host, int port)
    {
        TcpClient client = new TcpClient(IPAddress.Parse(host).AddressFamily);
        IAsyncResult pending = client.BeginConnect(IPAddress.Parse(host), port, null, null);
        if (!pending.AsyncWaitHandle.WaitOne(2000)) { client.Close(); throw new TimeoutException("Connect timed out"); }
        try { client.EndConnect(pending); }
        catch { client.Close(); throw; }
        finally { pending.AsyncWaitHandle.Close(); }
        client.ReceiveTimeout = 2500;
        client.SendTimeout = 2500;
        return client;
    }

    private static void EchoUdp(string host, int port, string label)
    {
        using (UdpClient client = new UdpClient(IPAddress.Parse(host).AddressFamily))
        {
            client.Client.ReceiveTimeout = 2000;
            client.Connect(IPAddress.Parse(host), port);
            byte[] data = Encoding.ASCII.GetBytes(label);
            client.Send(data, data.Length);
            IPEndPoint peer = null;
            if (Encoding.ASCII.GetString(client.Receive(ref peer)) != "OK:" + label)
                throw new IOException("Unexpected echo response");
        }
    }

    private static void Write(Stream stream, string text)
    {
        byte[] bytes = Encoding.ASCII.GetBytes(text);
        stream.Write(bytes, 0, bytes.Length);
        stream.Flush();
    }

    private static int ReadByte(Stream stream)
    {
        int value = stream.ReadByte();
        if (value < 0) throw new EndOfStreamException("Peer closed the stream");
        return value;
    }

    private static byte[] ReadExact(Stream stream, int length)
    {
        if (length < 1 || length > 4096) throw new IOException("Invalid fixture frame length");
        byte[] bytes = new byte[length];
        int offset = 0;
        while (offset < bytes.Length)
        {
            int count = stream.Read(bytes, offset, bytes.Length - offset);
            if (count == 0) throw new EndOfStreamException();
            offset += count;
        }
        return bytes;
    }

    private static string ReadLine(Stream stream)
    {
        StringBuilder line = new StringBuilder();
        while (line.Length < 4096)
        {
            int value = ReadByte(stream);
            if (value == 10) return line.ToString().TrimEnd('\r');
            line.Append((char)value);
        }
        throw new IOException("Oversized fixture line");
    }

    private static void Exchange(Stream stream, string label)
    {
        Write(stream, label + "\n");
        if (ReadLine(stream) != "OK:" + label) throw new IOException("Unexpected stream echo response");
    }

    private static void Log(string channel, string label, string peer)
    {
        if (!Regex.IsMatch(label, "^[a-z0-9.-]{1,200}$")) return;
        string row = "{\"Channel\":\"" + channel + "\",\"Label\":\"" + label +
            "\",\"Peer\":\"" + peer + "\",\"Time\":\"" + DateTime.UtcNow.ToString("o") + "\"}\n";
        lock (LogLock) File.AppendAllText(LogPath, row, new UTF8Encoding(false));
    }

    private static byte[] DnsQuestion(string label)
    {
        List<byte> packet = new List<byte>(new byte[] { 0x42, 0x58, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0 });
        foreach (string part in (label + "." + Run.ToLowerInvariant() + ".bettbox-ai.test").Split('.'))
        {
            packet.Add((byte)part.Length);
            packet.AddRange(Encoding.ASCII.GetBytes(part));
        }
        packet.AddRange(new byte[] { 0, 0, 1, 0, 1 });
        return packet.ToArray();
    }

    private static byte[] DnsAnswer(byte[] query, string peer)
    {
        if (query.Length < 17 || query[4] != 0 || query[5] != 1) throw new IOException("Unexpected DNS question count");
        int offset = 12;
        List<string> parts = new List<string>();
        while (offset < query.Length && query[offset] != 0)
        {
            int length = query[offset++];
            if (length > 63 || offset + length > query.Length) throw new IOException("Invalid DNS label");
            parts.Add(Encoding.ASCII.GetString(query, offset, length));
            offset += length;
        }
        if (offset + 5 > query.Length) throw new IOException("Truncated DNS question");
        string name = String.Join(".", parts.ToArray()).ToLowerInvariant();
        if (!name.EndsWith("." + Run.ToLowerInvariant() + ".bettbox-ai.test")) throw new IOException("Unexpected DNS domain");
        int type = (query[offset + 1] << 8) | query[offset + 2];
        int end = offset + 5;
        bool answer = type == 1 || type == 28;
        List<byte> result = new List<byte>(query);
        result.RemoveRange(end, result.Count - end);
        result[2] = 0x81;
        result[3] = 0x80;
        result[6] = 0;
        result[7] = (byte)(answer ? 1 : 0);
        result[8] = result[9] = result[10] = result[11] = 0;
        if (answer)
        {
            byte[] address = IPAddress.Parse(type == 1 ? V4 : V6).GetAddressBytes();
            result.AddRange(new byte[] { 0xc0, 0x0c, 0, (byte)type, 0, 1, 0, 0, 0, 0, 0, (byte)address.Length });
            result.AddRange(address);
        }
        Log("dns", name, peer);
        return result.ToArray();
    }

    private static void TcpServer(string host, int port, string channel, bool dns)
    {
        TcpListener listener = new TcpListener(IPAddress.Parse(host), port);
        listener.Start();
        StartThread(delegate {
            try
            {
                while (!Stopping)
                {
                    if (!listener.Pending()) { Thread.Sleep(20); continue; }
                    TcpClient client = listener.AcceptTcpClient();
                    ThreadPool.QueueUserWorkItem(delegate {
                        using (client)
                        {
                            try
                            {
                                client.ReceiveTimeout = 60000;
                                client.SendTimeout = 2000;
                                NetworkStream stream = client.GetStream();
                                string peer = client.Client.RemoteEndPoint.ToString();
                                if (dns)
                                {
                                    int size = (ReadByte(stream) << 8) | ReadByte(stream);
                                    byte[] answer = DnsAnswer(ReadExact(stream, size), peer);
                                    stream.WriteByte((byte)(answer.Length >> 8));
                                    stream.WriteByte((byte)answer.Length);
                                    stream.Write(answer, 0, answer.Length);
                                }
                                else while (!Stopping)
                                {
                                    string label = ReadLine(stream);
                                    Log(channel, label, peer);
                                    Write(stream, "OK:" + label + "\n");
                                }
                            }
                            catch (IOException) { }
                            catch (SocketException) { }
                        }
                    });
                }
            }
            finally { listener.Stop(); }
        });
    }

    private static void UdpServer(string host, int port, string channel, bool dns)
    {
        UdpClient listener = new UdpClient(new IPEndPoint(IPAddress.Parse(host), port));
        listener.Client.ReceiveTimeout = 200;
        StartThread(delegate {
            using (listener)
            {
                while (!Stopping)
                {
                    try
                    {
                        IPEndPoint peer = null;
                        byte[] data = listener.Receive(ref peer);
                        byte[] response;
                        if (dns) response = DnsAnswer(data, peer.ToString());
                        else
                        {
                            string label = Encoding.ASCII.GetString(data);
                            Log(channel, label, peer.ToString());
                            response = Encoding.ASCII.GetBytes("OK:" + label);
                        }
                        listener.Send(response, response.Length, peer);
                    }
                    catch (SocketException error) { if (error.SocketErrorCode != SocketError.TimedOut) throw; }
                    catch (IOException) { }
                }
            }
        });
    }

    private static void StartThread(ThreadStart action)
    {
        Thread thread = new Thread(action);
        thread.IsBackground = true;
        thread.Start();
    }

    private static void Serve(string role)
    {
        LogPath = Path.Combine(Root, role + ".jsonl");
        if (File.Exists(LogPath)) throw new IOException("Listener evidence already exists");
        File.WriteAllText(LogPath, "", new UTF8Encoding(false));
        if (role == "receiver")
        {
            TcpServer(V4, 18766, "tcp4", false);
            TcpServer(V6, 18766, "tcp6", false);
            UdpServer(V4, 443, "udp4-443", false);
            UdpServer(V6, 443, "udp6-443", false);
            UdpServer(V4, 53, "dns", true);
            TcpServer(V4, 53, "dns", true);
        }
        else
        {
            TcpServer("127.0.0.1", 17891, "local-tcp", false);
            UdpServer("127.0.0.1", 17892, "local-udp", false);
        }
        File.WriteAllText(Path.Combine(Root, role + ".ready"), "listening");
        Stopwatch lifetime = Stopwatch.StartNew();
        while (!File.Exists(Path.Combine(Root, role + ".stop")) && lifetime.Elapsed.TotalMinutes < 25)
            Thread.Sleep(50);
        Stopping = true;
        Thread.Sleep(400);
    }
}
