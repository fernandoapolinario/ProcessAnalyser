using System.Runtime.InteropServices;

namespace ProcessAnalyser.Collector;

/// <summary>
/// Contadores de desempenho via PDH. Usa nomes em inglês (PdhAddEnglishCounter),
/// que funcionam em qualquer idioma do Windows.
/// </summary>
public sealed class Pdh : IDisposable
{
    private const uint FormatDouble = 0x200, NoCap100 = 0x8000, MoreData = 0x800007D2;

    [StructLayout(LayoutKind.Sequential)]
    private struct Item
    {
        public IntPtr Name;
        public uint Status;
        public double Value;
    }

    [DllImport("pdh.dll", CharSet = CharSet.Unicode)]
    private static extern uint PdhOpenQueryW(string? source, IntPtr userData, out IntPtr query);
    [DllImport("pdh.dll", CharSet = CharSet.Unicode)]
    private static extern uint PdhAddEnglishCounterW(IntPtr query, string path, IntPtr userData, out IntPtr counter);
    [DllImport("pdh.dll")]
    private static extern uint PdhCollectQueryData(IntPtr query);
    [DllImport("pdh.dll")]
    private static extern uint PdhCloseQuery(IntPtr query);
    [DllImport("pdh.dll", CharSet = CharSet.Unicode)]
    private static extern uint PdhGetFormattedCounterArrayW(
        IntPtr counter, uint format, ref uint bufferSize, out uint itemCount, IntPtr buffer);

    private readonly IntPtr _query;
    private readonly Dictionary<string, IntPtr> _counters = [];

    public Pdh(params string[] paths)
    {
        if (PdhOpenQueryW(null, IntPtr.Zero, out _query) != 0)
            return;
        // Contador inexistente (ex.: máquina sem GPU) é ignorado e lido como vazio.
        foreach (var path in paths)
            if (PdhAddEnglishCounterW(_query, path, IntPtr.Zero, out var counter) == 0)
                _counters[path] = counter;
        PdhCollectQueryData(_query);
    }

    public void Collect() => PdhCollectQueryData(_query);

    public List<(string Instance, double Value)> Read(string path)
    {
        var result = new List<(string, double)>();
        if (!_counters.TryGetValue(path, out var counter))
            return result;

        uint size = 0;
        if (PdhGetFormattedCounterArrayW(counter, FormatDouble | NoCap100, ref size, out _, IntPtr.Zero) != MoreData)
            return result;

        var buffer = Marshal.AllocHGlobal((int)size);
        try
        {
            if (PdhGetFormattedCounterArrayW(counter, FormatDouble | NoCap100, ref size, out var count, buffer) != 0)
                return result;
            var itemSize = Marshal.SizeOf<Item>();
            for (var i = 0; i < count; i++)
            {
                var item = Marshal.PtrToStructure<Item>(buffer + i * itemSize);
                if (item.Status <= 1) // PDH_CSTATUS_VALID_DATA ou NEW_DATA
                    result.Add((Marshal.PtrToStringUni(item.Name) ?? "", item.Value));
            }
        }
        finally
        {
            Marshal.FreeHGlobal(buffer);
        }
        return result;
    }

    public double ReadSingle(string path) => Read(path) is [var first, ..] ? first.Value : 0;

    public void Dispose()
    {
        if (_query != IntPtr.Zero)
            PdhCloseQuery(_query);
    }
}
