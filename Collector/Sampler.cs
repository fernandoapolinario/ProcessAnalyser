using System.ComponentModel;
using System.Diagnostics;
using System.Net.NetworkInformation;
using System.Runtime.InteropServices;

namespace ProcessAnalyser.Collector;

/// <summary>Produz um Snapshot por segundo, em uma thread própria.</summary>
public sealed class Sampler : IDisposable
{
    private const string
        CpuUtility = @"\Processor Information(_Total)\% Processor Utility",
        PagesInput = @"\Memory\Pages Input/sec",
        DiskIdle = @"\PhysicalDisk(*)\% Idle Time",
        DiskRead = @"\PhysicalDisk(*)\Disk Read Bytes/sec",
        DiskWrite = @"\PhysicalDisk(*)\Disk Write Bytes/sec",
        DiskLatency = @"\PhysicalDisk(*)\Avg. Disk sec/Transfer",
        DiskQueue = @"\PhysicalDisk(*)\Current Disk Queue Length",
        GpuEngine = @"\GPU Engine(*)\Utilization Percentage",
        GpuMemory = @"\GPU Process Memory(*)\Dedicated Usage";

    [StructLayout(LayoutKind.Sequential)]
    private struct MemoryStatus
    {
        public uint Length, Load;
        public ulong TotalPhys, AvailPhys, TotalPageFile, AvailPageFile, TotalVirtual, AvailVirtual, AvailExtended;
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GlobalMemoryStatusEx(ref MemoryStatus status);

    private readonly CancellationTokenSource _stop = new();
    private readonly Stopwatch _clock = new();
    private Dictionary<(int Pid, long CreateTime), TimeSpan> _cpuTimes = [];
    private (string Id, long Sent, long Received)? _lastNet;
    private int _tick;

    public KernelTrace Trace { get; } = new();

    /// <summary>Disparado na thread de coleta.</summary>
    public event Action<Snapshot>? Sampled;

    public void Start() => new Thread(Run) { IsBackground = true, Name = "sampler" }.Start();

    private void Run()
    {
        Hardware.Start();
        Trace.Start();
        using var pdh = new Pdh(CpuUtility, PagesInput, DiskIdle, DiskRead, DiskWrite, DiskLatency, DiskQueue,
            GpuEngine, GpuMemory);
        _clock.Start();
        ReadProcesses(1, [], []); // referência inicial para calcular as diferenças
        ReadNetwork(1);
        Trace.Drain();

        while (!_stop.Token.WaitHandle.WaitOne(1000))
        {
            try
            {
                Sampled?.Invoke(Sample(pdh));
            }
            catch (Exception ex) when (ex is Win32Exception or InvalidOperationException or NetworkInformationException)
            {
                Debug.WriteLine(ex); // falha transitória: tenta de novo no próximo ciclo
            }
        }
    }

    private Snapshot Sample(Pdh pdh)
    {
        var seconds = Math.Max(0.001, _clock.Elapsed.TotalSeconds);
        _clock.Restart();
        pdh.Collect();
        var (diskIo, netIo) = Trace.Drain();
        if (++_tick % 30 == 0)
            Trace.RefreshLocalAddresses();

        var memory = new MemoryStatus { Length = (uint)Marshal.SizeOf<MemoryStatus>() };
        GlobalMemoryStatusEx(ref memory);

        var engines = pdh.Read(GpuEngine);
        var (gpuTotal, gpuByPid) = SummarizeGpu(engines);
        var gpuMemory = pdh.Read(GpuMemory)
            .GroupBy(x => ParsePid(x.Instance))
            .ToDictionary(g => g.Key, g => (long)g.Sum(x => x.Value));
        var net = ReadNetwork(seconds);

        return new Snapshot
        {
            Time = DateTime.Now,
            Seconds = seconds,
            CpuPercent = Math.Clamp(pdh.ReadSingle(CpuUtility), 0, 100),
            MemoryTotal = memory.TotalPhys,
            MemoryAvailable = memory.AvailPhys,
            CommitLimit = memory.TotalPageFile,
            CommitUsed = memory.TotalPageFile - memory.AvailPageFile,
            PagesInputPerSec = pdh.ReadSingle(PagesInput),
            Disks = ReadDisks(pdh),
            HasGpu = engines.Count > 0,
            GpuPercent = gpuTotal,
            AdapterName = net.Name,
            LinkBps = net.LinkBps,
            NetSentBps = net.Sent,
            NetReceivedBps = net.Received,
            Processes = ReadProcesses(seconds, gpuByPid, gpuMemory),
            DiskIo = diskIo,
            NetIo = netIo,
        };
    }

    private static List<DiskStat> ReadDisks(Pdh pdh)
    {
        Dictionary<string, double> Map(string path) =>
            pdh.Read(path).GroupBy(x => x.Instance).ToDictionary(g => g.Key, g => g.First().Value);

        Dictionary<string, double> read = Map(DiskRead), write = Map(DiskWrite), latency = Map(DiskLatency), queue = Map(DiskQueue);
        var disks = new List<DiskStat>();
        foreach (var (instance, idle) in Map(DiskIdle))
        {
            // Instância no formato "0 C: D:"
            var parts = instance.Split(' ', 2);
            if (!int.TryParse(parts[0], out var number))
                continue;
            disks.Add(new DiskStat(number, parts.Length > 1 ? parts[1] : $"Disco {number}",
                Math.Clamp(100 - idle, 0, 100),
                read.GetValueOrDefault(instance), write.GetValueOrDefault(instance),
                latency.GetValueOrDefault(instance) * 1000, queue.GetValueOrDefault(instance)));
        }
        return disks.OrderBy(d => d.Number).ToList();
    }

    /// <summary>Como no Gerenciador de Tarefas, o uso da GPU é o do mecanismo mais ocupado, não a soma.</summary>
    private static (double Total, Dictionary<int, (double Percent, string Engine)> ByPid) SummarizeGpu(
        List<(string Instance, double Value)> engines)
    {
        // Instância: pid_123_luid_0x0_0x1_phys_0_eng_3_engtype_3D
        var parsed = engines.Select(x =>
        {
            var luid = x.Instance.IndexOf("_luid_", StringComparison.Ordinal);
            var type = x.Instance.IndexOf("_engtype_", StringComparison.Ordinal);
            return (Pid: ParsePid(x.Instance),
                Engine: luid < 0 ? x.Instance : x.Instance[luid..],
                Type: type < 0 ? "" : x.Instance[(type + 9)..],
                x.Value);
        }).ToList();

        var total = parsed.GroupBy(x => x.Engine).Select(g => g.Sum(x => x.Value)).DefaultIfEmpty(0).Max();
        var byPid = parsed.GroupBy(x => x.Pid).ToDictionary(g => g.Key, g =>
        {
            var top = g.MaxBy(x => x.Value);
            return (Math.Min(100, top.Value), top.Type);
        });
        return (Math.Clamp(total, 0, 100), byPid);
    }

    private static int ParsePid(string instance)
    {
        var parts = instance.Split('_', 3);
        return parts.Length > 1 && int.TryParse(parts[1], out var pid) ? pid : -1;
    }

    private Dictionary<int, ProcStat> ReadProcesses(
        double seconds, Dictionary<int, (double Percent, string Engine)> gpu, Dictionary<int, long> gpuMemory)
    {
        var result = new Dictionary<int, ProcStat>();
        var times = new Dictionary<(int, long), TimeSpan>();
        foreach (var p in ProcessList.Read())
        {
            // A hora de criação evita confundir processos quando o Windows reutiliza um PID.
            var key = (p.Pid, p.CreateTime);
            times[key] = p.CpuTime;
            var cpu = _cpuTimes.TryGetValue(key, out var previous) && p.CpuTime > previous
                ? Math.Min(100, (p.CpuTime - previous).TotalSeconds / seconds / Environment.ProcessorCount * 100)
                : 0;
            var (gpuPercent, engine) = gpu.GetValueOrDefault(p.Pid, (0, ""));
            result[p.Pid] = new ProcStat(p.Pid, p.Name, cpu, p.PrivateWorkingSet, p.PrivateBytes,
                gpuPercent, engine, gpuMemory.GetValueOrDefault(p.Pid));
        }
        _cpuTimes = times;
        return result;
    }
    private (string Name, double LinkBps, double Sent, double Received) ReadNetwork(double seconds)
    {
        // Adaptador principal: ativo e com gateway. Sem gateway não há rede externa para analisar.
        var adapter = NetworkInterface.GetAllNetworkInterfaces()
            .Where(n => n.OperationalStatus == OperationalStatus.Up
                && n.NetworkInterfaceType is not (NetworkInterfaceType.Loopback or NetworkInterfaceType.Tunnel)
                && n.GetIPProperties().GatewayAddresses.Count > 0)
            .MaxBy(n => n.GetIPStatistics().BytesReceived);
        if (adapter is null)
        {
            _lastNet = null;
            return ("Sem conexão", 0, 0, 0);
        }

        var stats = adapter.GetIPStatistics();
        double sent = 0, received = 0;
        if (_lastNet is { } last && last.Id == adapter.Id)
        {
            sent = Math.Max(0, stats.BytesSent - last.Sent) / seconds;
            received = Math.Max(0, stats.BytesReceived - last.Received) / seconds;
        }
        _lastNet = (adapter.Id, stats.BytesSent, stats.BytesReceived);
        return (adapter.Name, adapter.Speed, sent, received);
    }

    public void Dispose()
    {
        _stop.Cancel();
        Trace.Dispose();
    }
}
