using System.Collections.Concurrent;
using System.Net;
using System.Net.NetworkInformation;
using Microsoft.Diagnostics.Tracing.Parsers;
using Microsoft.Diagnostics.Tracing.Parsers.Kernel;
using Microsoft.Diagnostics.Tracing.Session;

namespace ProcessAnalyser.Collector;

/// <summary>
/// Sessão ETW do kernel: informa qual processo acessou qual arquivo no disco físico
/// e com qual endereço cada processo trafegou na rede. Exige administrador.
/// </summary>
public sealed class KernelTrace : IDisposable
{
    private const int SystemPid = 4;

    private sealed class DiskTotals { public long Read, Write; public double Ms; public int Count; }
    private sealed class NetTotals { public long Sent, Received; }

    private readonly Lock _gate = new();
    private Dictionary<(int Pid, int Disk, string File, bool ViaCache), DiskTotals> _disk = [];
    private Dictionary<(int Pid, string Remote), NetTotals> _net = [];

    private readonly ConcurrentDictionary<ulong, string> _fileNames = new();
    private readonly ConcurrentDictionary<ulong, int> _lastWriter = new();
    private volatile HashSet<IPAddress> _localAddresses = [];
    private TraceEventSession? _session;

    public string? Error { get; private set; }
    public bool IsRunning => _session is not null && Error is null;

    public void Start()
    {
        if (TraceEventSession.IsElevated() != true)
        {
            Error = "Sem privilégios de administrador";
            return;
        }

        try
        {
            RefreshLocalAddresses();
            _session = new TraceEventSession("ProcessAnalyser-Kernel") { StopOnDispose = true, BufferSizeMB = 64 };
            _session.EnableKernelProvider(
                KernelTraceEventParser.Keywords.Process |
                KernelTraceEventParser.Keywords.Thread |      // necessário para ligar a E/S ao processo
                KernelTraceEventParser.Keywords.DiskIO |
                KernelTraceEventParser.Keywords.DiskFileIO |  // nomes de arquivos
                KernelTraceEventParser.Keywords.FileIOInit |  // quem escreveu, antes de passar pelo cache
                KernelTraceEventParser.Keywords.NetworkTCPIP);

            Subscribe(_session.Source.Kernel);
            var session = _session;
            RunThread("etw-kernel", () => session.Source.Process());
            RunThread("etw-rundown", LoadOpenFileNames);
        }
        catch (Exception ex)
        {
            Error = ex.Message;
            _session?.Dispose();
            _session = null;
        }
    }

    private void RunThread(string name, Action action) => new Thread(() =>
    {
        try { action(); }
        catch (Exception ex) when (name == "etw-kernel") { Error = ex.Message; }
        catch (Exception) { /* sem o rundown, só arquivos já abertos ficam sem nome */ }
    })
    { IsBackground = true, Name = name }.Start();

    private void Subscribe(KernelTraceEventParser kernel)
    {
        kernel.ProcessStart += e => ProcessDetails.RememberName(e.ProcessID, e.ImageFileName);
        kernel.FileIOName += RememberName;
        kernel.FileIOFileCreate += RememberName;
        kernel.FileIOFileDelete += e =>
        {
            _fileNames.TryRemove(e.FileKey, out _);
            _lastWriter.TryRemove(e.FileKey, out _);
        };
        kernel.FileIOWrite += e =>
        {
            if (e.ProcessID > SystemPid)
                _lastWriter[e.FileKey] = e.ProcessID;
        };

        kernel.DiskIORead += e => AddDisk(e, isWrite: false);
        kernel.DiskIOWrite += e => AddDisk(e, isWrite: true);

        kernel.TcpIpSend += e => AddNet(e.ProcessID, e.saddr, e.daddr, e.sport, e.dport, e.size, sent: true);
        kernel.TcpIpRecv += e => AddNet(e.ProcessID, e.saddr, e.daddr, e.sport, e.dport, e.size, sent: false);
        kernel.TcpIpSendIPV6 += e => AddNet(e.ProcessID, e.saddr, e.daddr, e.sport, e.dport, e.size, sent: true);
        kernel.TcpIpRecvIPV6 += e => AddNet(e.ProcessID, e.saddr, e.daddr, e.sport, e.dport, e.size, sent: false);
        kernel.UdpIpSend += e => AddNet(e.ProcessID, e.saddr, e.daddr, e.sport, e.dport, e.size, sent: true);
        kernel.UdpIpRecv += e => AddNet(e.ProcessID, e.saddr, e.daddr, e.sport, e.dport, e.size, sent: false);
        kernel.UdpIpSendIPV6 += e => AddNet(e.ProcessID, e.saddr, e.daddr, e.sport, e.dport, e.size, sent: true);
        kernel.UdpIpRecvIPV6 += e => AddNet(e.ProcessID, e.saddr, e.daddr, e.sport, e.dport, e.size, sent: false);
    }

    private void RememberName(FileIONameTraceData e)
    {
        if (!string.IsNullOrEmpty(e.FileName))
            _fileNames[e.FileKey] = e.FileName;
    }

    /// <summary>
    /// O kernel só lista os arquivos já abertos quando uma sessão termina. Por isso abrimos
    /// uma segunda sessão curta apenas para receber essa lista.
    /// </summary>
    private void LoadOpenFileNames()
    {
        using var session = new TraceEventSession("ProcessAnalyser-Rundown") { StopOnDispose = true, BufferSizeMB = 64 };
        session.EnableKernelProvider(KernelTraceEventParser.Keywords.DiskFileIO);
        session.Source.Kernel.FileIOFileRundown += e =>
        {
            if (!string.IsNullOrEmpty(e.FileName))
                _fileNames.TryAdd(e.FileKey, e.FileName);
        };
        using var stop = new Timer(_ => session.Stop(noThrow: true), null, 500, Timeout.Infinite);
        session.Source.Process();
    }

    private void AddDisk(DiskIOTraceData e, bool isWrite)
    {
        var file = _fileNames.TryGetValue(e.FileKey, out var known) ? known
            : string.IsNullOrEmpty(e.FileName) ? "(arquivo não identificado)" : e.FileName;

        // Gravações comuns ficam no cache e quem grava no disco é o processo System.
        // Apontamos o processo que de fato escreveu no arquivo.
        var pid = e.ProcessID;
        var viaCache = false;
        // Metadados do NTFS ($Mft, $LogFile...) servem a todos os processos e continuam como System.
        var isNtfsMetadata = file.AsSpan().Contains(@":\$", StringComparison.Ordinal);
        if (isWrite && pid <= SystemPid && !isNtfsMetadata && _lastWriter.TryGetValue(e.FileKey, out var writer))
        {
            pid = writer;
            viaCache = true;
        }

        lock (_gate)
        {
            var key = (pid, e.DiskNumber, file, viaCache);
            if (!_disk.TryGetValue(key, out var totals))
                _disk[key] = totals = new DiskTotals();
            if (isWrite) totals.Write += e.TransferSize; else totals.Read += e.TransferSize;
            totals.Ms += Math.Max(0, e.DiskServiceTimeMSec);
            totals.Count++;
        }
    }

    private void AddNet(int pid, IPAddress source, IPAddress destination, int sourcePort, int destinationPort, int size, bool sent)
    {
        if (IPAddress.IsLoopback(source) || IPAddress.IsLoopback(destination))
            return;
        // Em alguns eventos de recebimento a origem é a máquina remota.
        var destinationIsLocal = _localAddresses.Contains(destination);
        if (destinationIsLocal && _localAddresses.Contains(source))
            return;
        var remote = destinationIsLocal
            ? new IPEndPoint(source, sourcePort).ToString()
            : new IPEndPoint(destination, destinationPort).ToString();

        lock (_gate)
        {
            if (!_net.TryGetValue((pid, remote), out var totals))
                _net[(pid, remote)] = totals = new NetTotals();
            if (sent) totals.Sent += size; else totals.Received += size;
        }
    }

    public void RefreshLocalAddresses()
    {
        try
        {
            _localAddresses = NetworkInterface.GetAllNetworkInterfaces()
                .SelectMany(n => n.GetIPProperties().UnicastAddresses)
                // Sem o scope id, para comparar com os endereços vindos do ETW.
                .Select(a => new IPAddress(a.Address.GetAddressBytes()))
                .ToHashSet();
        }
        catch (NetworkInformationException) { /* mantém a lista anterior */ }
    }

    /// <summary>Retorna o que foi acumulado desde a última chamada e zera os totais.</summary>
    public (List<DiskIo> Disk, List<NetIo> Net) Drain()
    {
        Dictionary<(int Pid, int Disk, string File, bool ViaCache), DiskTotals> disk;
        Dictionary<(int Pid, string Remote), NetTotals> net;
        lock (_gate)
        {
            (disk, _disk) = (_disk, []);
            (net, _net) = (_net, []);
        }
        return (
            disk.Select(x => new DiskIo(x.Key.Pid, x.Key.Disk, x.Key.File, x.Key.ViaCache,
                x.Value.Read, x.Value.Write, x.Value.Ms, x.Value.Count)).ToList(),
            net.Select(x => new NetIo(x.Key.Pid, x.Key.Remote, x.Value.Sent, x.Value.Received)).ToList());
    }

    public void Dispose() => _session?.Dispose();
}
