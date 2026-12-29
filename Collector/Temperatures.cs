using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace ProcessAnalyser.Collector;

/// <summary>
/// Temperaturas que o Windows fornece sem administrador e sem driver próprio: discos e GPUs.
/// A da CPU exige acesso a registradores por um driver de kernel e por isso não é lida.
/// </summary>
public static class Temperatures
{
    private const uint QueryProperty = 0x2D1400; // IOCTL_STORAGE_QUERY_PROPERTY
    private const uint ShareReadWrite = 3, OpenExisting = 3;
    private const int AdapterRegistryInfo = 8, AdapterPerfData = 62;

    [StructLayout(LayoutKind.Sequential)]
    private struct AdapterInfo { public uint Handle; public uint LuidLow; public int LuidHigh; public uint Sources; public int Move; }

    [StructLayout(LayoutKind.Sequential)]
    private struct EnumAdapters { public uint Count; public IntPtr Adapters; }

    [StructLayout(LayoutKind.Sequential)]
    private struct QueryAdapter { public uint Handle; public int Type; public IntPtr Data; public uint Size; }

    [StructLayout(LayoutKind.Sequential)]
    private struct CloseAdapter { public uint Handle; }

    [StructLayout(LayoutKind.Sequential)]
    private struct PerfData
    {
        public uint PhysicalAdapterIndex;
        public ulong MemoryFrequency, MaxMemoryFrequency, MaxMemoryFrequencyOC, MemoryBandwidth, PcieBandwidth;
        public uint FanRpm, Power, Temperature; // temperatura em décimos de grau
        public byte PowerStateOverride;
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern SafeFileHandle CreateFileW(
        string name, uint access, uint share, IntPtr security, uint disposition, uint flags, IntPtr template);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool DeviceIoControl(SafeFileHandle device, uint code, byte[] input, int inputSize,
        byte[] output, int outputSize, out int returned, IntPtr overlapped);
    [DllImport("gdi32.dll")]
    private static extern uint D3DKMTEnumAdapters2(ref EnumAdapters args);
    [DllImport("gdi32.dll")]
    private static extern uint D3DKMTQueryAdapterInfo(ref QueryAdapter args);
    [DllImport("gdi32.dll")]
    private static extern uint D3DKMTCloseAdapter(ref CloseAdapter args);

    public static double? ReadDisk(int number)
    {
        // Acesso 0 basta para consultar propriedades e dispensa administrador.
        using var disk = CreateFileW($@"\\.\PhysicalDrive{number}", 0, ShareReadWrite, IntPtr.Zero, OpenExisting, 0, IntPtr.Zero);
        return disk.IsInvalid ? null : ReadDiskProperty(disk) ?? ReadNvmeHealthLog(disk);
    }

    private static double? ReadDiskProperty(SafeFileHandle disk)
    {
        var query = new byte[12];
        BitConverter.GetBytes(52).CopyTo(query, 0); // StorageDeviceTemperatureProperty
        var output = new byte[512];
        if (!DeviceIoControl(disk, QueryProperty, query, query.Length, output, output.Length, out var returned, IntPtr.Zero)
            || returned < 28 || BitConverter.ToUInt16(output, 12) == 0)
            return null;
        return Plausible(BitConverter.ToInt16(output, 26));
    }

    private static double? ReadNvmeHealthLog(SafeFileHandle disk)
    {
        const int header = 8, protocolData = 40, logSize = 512;
        var buffer = new byte[header + protocolData + logSize];
        void Put(int offset, int value) => BitConverter.GetBytes(value).CopyTo(buffer, offset);
        Put(0, 50);                 // StorageDeviceProtocolSpecificProperty
        Put(header, 3);             // ProtocolTypeNvme
        Put(header + 4, 2);         // NVMeDataTypeLogPage
        Put(header + 8, 2);         // página SMART / Health Information
        Put(header + 16, protocolData);
        Put(header + 20, logSize);
        if (!DeviceIoControl(disk, QueryProperty, buffer, buffer.Length, buffer, buffer.Length, out var returned, IntPtr.Zero)
            || returned < header + protocolData + 3)
            return null;
        // Bytes 1 e 2 do log: temperatura composta, em kelvin.
        return Plausible(BitConverter.ToUInt16(buffer, header + protocolData + 1) - 273);
    }

    public static List<(string Name, double Celsius)> ReadGpus()
    {
        var result = new List<(string, double)>();
        var args = new EnumAdapters();
        if (D3DKMTEnumAdapters2(ref args) != 0 || args.Count == 0)
            return result;

        var itemSize = Marshal.SizeOf<AdapterInfo>();
        args.Adapters = Marshal.AllocHGlobal(itemSize * (int)args.Count);
        try
        {
            if (D3DKMTEnumAdapters2(ref args) != 0)
                return result;
            for (var i = 0; i < args.Count; i++)
            {
                var adapter = Marshal.PtrToStructure<AdapterInfo>(args.Adapters + i * itemSize);
                try
                {
                    var perf = Query(adapter.Handle, AdapterPerfData, Marshal.SizeOf<PerfData>(), Marshal.PtrToStructure<PerfData>);
                    // Quatro textos de 260 caracteres; o primeiro é o nome do adaptador.
                    var name = Query(adapter.Handle, AdapterRegistryInfo, 4 * 260 * 2, p => Marshal.PtrToStringUni(p));
                    if (!string.IsNullOrEmpty(name) && Plausible(perf.Temperature / 10.0) is { } celsius)
                        result.Add((name, celsius));
                }
                finally
                {
                    var close = new CloseAdapter { Handle = adapter.Handle };
                    D3DKMTCloseAdapter(ref close);
                }
            }
        }
        finally
        {
            Marshal.FreeHGlobal(args.Adapters);
        }
        return result;
    }

    private static T? Query<T>(uint adapter, int type, int size, Func<IntPtr, T> read)
    {
        var data = Marshal.AllocHGlobal(size);
        try
        {
            Marshal.Copy(new byte[size], 0, data, size);
            var args = new QueryAdapter { Handle = adapter, Type = type, Data = data, Size = (uint)size };
            return D3DKMTQueryAdapterInfo(ref args) == 0 ? read(data) : default;
        }
        finally
        {
            Marshal.FreeHGlobal(data);
        }
    }

    // Sensores ausentes costumam devolver 0 ou valores absurdos.
    private static double? Plausible(double celsius) => celsius is > 0 and < 130 ? celsius : null;
}
