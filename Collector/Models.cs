namespace ProcessAnalyser.Collector;

public enum ResourceKind { Cpu, Memory, Disk, Gpu, Network }

/// <summary>Recurso exibido no painel esquerdo. DiskNumber só é usado para discos.</summary>
public readonly record struct ResourceId(ResourceKind Kind, int DiskNumber = -1);

public sealed record DiskStat(
    int Number, string Name, double BusyPercent, double ReadBps, double WriteBps, double LatencyMs, double Queue);

/// <param name="WorkingSet">RAM exclusiva do processo, sem páginas compartilhadas; pode ser somada entre processos.</param>
public sealed record ProcStat(
    int Pid, string Name, double CpuPercent, long WorkingSet, long PrivateBytes,
    double GpuPercent, string GpuEngine, long GpuMemory);

/// <summary>E/S física de um processo em um arquivo, durante um intervalo de coleta.</summary>
/// <param name="ViaCache">Gravação feita pelo kernel (cache) e atribuída ao último processo que escreveu no arquivo.</param>
public sealed record DiskIo(
    int Pid, int Disk, string File, bool ViaCache, long ReadBytes, long WriteBytes, double ServiceMs, int Operations);

public sealed record NetIo(int Pid, string Remote, long Sent, long Received);

public sealed class Snapshot
{
    public DateTime Time { get; init; }
    public double Seconds { get; init; }

    public double CpuPercent { get; init; }

    public ulong MemoryTotal { get; init; }
    public ulong MemoryAvailable { get; init; }
    public ulong CommitLimit { get; init; }
    public ulong CommitUsed { get; init; }
    public double PagesInputPerSec { get; init; }
    public double MemoryPercent => MemoryTotal == 0 ? 0 : 100.0 * (MemoryTotal - MemoryAvailable) / MemoryTotal;

    public IReadOnlyList<DiskStat> Disks { get; init; } = [];

    public bool HasGpu { get; init; }
    public double GpuPercent { get; init; }

    public string AdapterName { get; init; } = "";
    public double LinkBps { get; init; }
    public double NetSentBps { get; init; }
    public double NetReceivedBps { get; init; }
    /// <summary>Uso do link em full-duplex: vale a direção mais carregada.</summary>
    public double NetPercent => LinkBps <= 0 ? 0 : Math.Min(100, Math.Max(NetSentBps, NetReceivedBps) * 8 / LinkBps * 100);

    public IReadOnlyDictionary<int, ProcStat> Processes { get; init; } = new Dictionary<int, ProcStat>();
    public IReadOnlyList<DiskIo> DiskIo { get; init; } = [];
    public IReadOnlyList<NetIo> NetIo { get; init; } = [];

    public double PercentOf(ResourceId id) => id.Kind switch
    {
        ResourceKind.Cpu => CpuPercent,
        ResourceKind.Memory => MemoryPercent,
        ResourceKind.Gpu => GpuPercent,
        ResourceKind.Network => NetPercent,
        _ => Disks.FirstOrDefault(d => d.Number == id.DiskNumber)?.BusyPercent ?? 0,
    };
}
