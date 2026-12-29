using System.Diagnostics;
using System.Management;
using System.Runtime.InteropServices;
using Microsoft.Win32;

namespace ProcessAnalyser.Collector;

/// <param name="Model">Nome curto, para o painel.</param>
/// <param name="Details">Descrição completa, uma linha por dispositivo.</param>
/// <param name="TemperatureLimit">A partir daqui a temperatura merece atenção.</param>
public sealed record HardwareInfo(
    string Model, string Details, double? Celsius = null, double TemperatureLimit = 0, string HealthProblem = "")
{
    public static readonly HardwareInfo Unknown = new("", "");
    public string TemperatureText => Celsius is { } c ? $"{c:0} °C" : "";
}

/// <summary>
/// Modelos e temperaturas dos componentes. Roda em thread própria: a consulta a um disco
/// travado pode demorar e não deve atrasar a coleta principal.
/// </summary>
public static class Hardware
{
    private sealed record Disk(string Model, string Type, double Limit, string HealthProblem);
    private sealed record Gpu(string Name, string Details);
    private sealed record Models(string Cpu, string CpuDetails, string Memory, Dictionary<int, Disk> Disks, List<Gpu> Gpus,
        Dictionary<string, string> Adapters);

    private const double GpuLimit = 85;
    private static readonly TimeSpan TemperatureInterval = TimeSpan.FromSeconds(5);
    private const int ModelsEvery = 60; // a cada 5 minutos: discos USB e estado de saúde mudam

    private static volatile Models _models = new("", "", "", [], [], []);
    private static volatile Dictionary<int, double> _diskTemperatures = [];
    private static volatile List<(string Name, double Celsius)> _gpuTemperatures = [];
    private static int _started;

    public static void Start()
    {
        if (Interlocked.Exchange(ref _started, 1) == 0)
            new Thread(Run) { IsBackground = true, Name = "hardware" }.Start();
    }

    private static void Run()
    {
        for (var tick = 0; ; tick++)
        {
            if (tick % ModelsEvery == 0)
                _models = ReadModels();
            _gpuTemperatures = Temperatures.ReadGpus();
            _diskTemperatures = _models.Disks.Keys
                .Select(n => (Number: n, Celsius: Temperatures.ReadDisk(n)))
                .Where(x => x.Celsius is not null)
                .ToDictionary(x => x.Number, x => x.Celsius!.Value);
            Thread.Sleep(TemperatureInterval);
        }
    }

    public static HardwareInfo Get(ResourceId id, Snapshot snapshot)
    {
        var models = _models;
        switch (id.Kind)
        {
            case ResourceKind.Cpu:
                return new(models.Cpu, models.CpuDetails);
            case ResourceKind.Memory:
                return new(models.Memory, models.Memory);
            case ResourceKind.Network:
                var adapter = models.Adapters.GetValueOrDefault(snapshot.AdapterName, "");
                return new(adapter, adapter);
            case ResourceKind.Disk:
                if (!models.Disks.TryGetValue(id.DiskNumber, out var disk))
                    return HardwareInfo.Unknown;
                double? celsius = _diskTemperatures.TryGetValue(id.DiskNumber, out var value) ? value : null;
                return new(disk.Model, $"{disk.Model} · {disk.Type}" + Suffix(celsius), celsius, disk.Limit, disk.HealthProblem);
            default:
                var temperatures = _gpuTemperatures;
                double? Of(string name) => temperatures.Where(t => t.Name == name).Select(t => (double?)t.Celsius).Max();
                return new(string.Join(" + ", models.Gpus.Select(g => g.Name)),
                    string.Join("\n", models.Gpus.Select(g => g.Details + Suffix(Of(g.Name)))),
                    models.Gpus.Select(g => Of(g.Name)).Max(), GpuLimit);
        }
    }

    private static string Suffix(double? celsius) => celsius is { } c ? $" · {c:0} °C" : "";

    private static Models ReadModels()
    {
        var cpu = Query("SELECT Name, NumberOfCores, NumberOfLogicalProcessors, MaxClockSpeed FROM Win32_Processor", x =>
            (Name: Text(x, "Name"), Details: $"{Text(x, "Name")} · {x["NumberOfCores"]} núcleos, {x["NumberOfLogicalProcessors"]} threads · " +
                $"{Number(x, "MaxClockSpeed") / 1000:0.0} GHz")).FirstOrDefault();

        var sticks = Query("SELECT Capacity, ConfiguredClockSpeed, SMBIOSMemoryType FROM Win32_PhysicalMemory", x =>
            (Bytes: Number(x, "Capacity"), Speed: Number(x, "ConfiguredClockSpeed"), Type: Number(x, "SMBIOSMemoryType") switch
            {
                24 => "DDR3", 26 => "DDR4", 30 => "LPDDR4", 34 => "DDR5", 35 => "LPDDR5", _ => "RAM",
            }));
        var memory = sticks.Count == 0 ? ""
            : $"{sticks.Sum(s => s.Bytes) / (1L << 30):0} GB {sticks[0].Type} · {sticks[0].Speed:0} MT/s · {sticks.Count} módulo(s)";

        var disks = Query("SELECT DeviceId, FriendlyName, MediaType, BusType, Size, HealthStatus FROM MSFT_PhysicalDisk", x =>
        {
            var isHdd = Number(x, "MediaType") == 3;
            var isNvme = Number(x, "BusType") == 17;
            var bus = Number(x, "BusType") switch { 7 => "USB", 8 => "RAID", 11 => "SATA", 17 => "NVMe", _ => "" };
            var media = isHdd ? "HD" : Number(x, "MediaType") == 4 ? "SSD" : "Disco";
            var size = Number(x, "Size");
            var health = Number(x, "HealthStatus") switch
            {
                1 => "O Windows indica um alerta na saúde deste disco. Faça backup.",
                2 => "O Windows indica que este disco está com defeito. Faça backup imediatamente.",
                _ => "",
            };
            return (Number: int.TryParse(Text(x, "DeviceId"), out var n) ? n : -1, Disk: new Disk(Text(x, "FriendlyName"),
                $"{media} {bus}".Trim() + (size >= 1e12 ? $" · {size / 1e12:0.#} TB" : $" · {size / 1e9:0} GB"),
                isHdd ? 55 : isNvme ? 75 : 65, health));
        }, @"root\microsoft\windows\storage");

        var videoMemory = ReadVideoMemory();
        var gpus = Query("SELECT Name, DriverVersion FROM Win32_VideoController", x =>
        {
            var name = Text(x, "Name");
            var bytes = videoMemory.GetValueOrDefault(name);
            return new Gpu(name, name + (bytes > 0 ? $" · {bytes / (double)(1L << 30):0.#} GB" : "") + $" · driver {Text(x, "DriverVersion")}");
        });

        var adapters = Query("SELECT Name, NetConnectionID FROM Win32_NetworkAdapter WHERE NetConnectionID IS NOT NULL",
            x => (Connection: Text(x, "NetConnectionID"), Name: Text(x, "Name")));

        return new Models(cpu.Name ?? "", cpu.Details ?? "", memory,
            disks.Where(d => d.Number >= 0).GroupBy(d => d.Number).ToDictionary(g => g.Key, g => g.First().Disk),
            gpus, adapters.GroupBy(a => a.Connection).ToDictionary(g => g.Key, g => g.First().Name));
    }

    /// <summary>O WMI limita a memória de vídeo a 4 GB; o registro tem o valor real.</summary>
    private static Dictionary<string, long> ReadVideoMemory()
    {
        var result = new Dictionary<string, long>();
        using var root = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Control\Class\{4d36e968-e325-11ce-bfc1-08002be10318}");
        foreach (var name in root?.GetSubKeyNames().Where(n => n.All(char.IsAsciiDigit)) ?? [])
        {
            using var key = root!.OpenSubKey(name);
            if (key?.GetValue("DriverDesc") is string description && key.GetValue("HardwareInformation.qwMemorySize") is long bytes)
                result[description] = bytes;
        }
        return result;
    }

    private static List<T> Query<T>(string query, Func<ManagementBaseObject, T> read, string scope = @"root\cimv2")
    {
        try
        {
            using var searcher = new ManagementObjectSearcher(scope, query);
            using var results = searcher.Get();
            return results.Cast<ManagementBaseObject>().Select(read).ToList();
        }
        catch (Exception ex) when (ex is ManagementException or COMException or UnauthorizedAccessException)
        {
            Debug.WriteLine(ex); // sem WMI, o app segue sem os modelos
            return [];
        }
    }

    private static string Text(ManagementBaseObject item, string property) => item[property]?.ToString()?.Trim() ?? "";
    private static double Number(ManagementBaseObject item, string property) =>
        item[property] is { } value ? Convert.ToDouble(value) : 0;
}
