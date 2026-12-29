using System.ComponentModel;
using System.Runtime.InteropServices;

namespace ProcessAnalyser.Collector;

public readonly record struct ProcessEntry(
    int Pid, string Name, long CreateTime, TimeSpan CpuTime, long PrivateWorkingSet, long PrivateBytes);

/// <summary>
/// Lista todos os processos em uma única consulta ao kernel. Não abre cada processo, então inclui
/// os protegidos e os de outros usuários mesmo sem administrador (a classe Process não consegue).
/// </summary>
public static class ProcessList
{
    private const int SystemProcessInformation = 5;
    private const uint InfoLengthMismatch = 0xC0000004;

    [DllImport("ntdll.dll")]
    private static extern uint NtQuerySystemInformation(int infoClass, IntPtr buffer, int length, out int needed);

    private static int _bufferSize = 1 << 20;

    public static List<ProcessEntry> Read()
    {
        while (true)
        {
            var buffer = Marshal.AllocHGlobal(_bufferSize);
            try
            {
                var status = NtQuerySystemInformation(SystemProcessInformation, buffer, _bufferSize, out var needed);
                if (status == 0)
                    return Parse(buffer);
                if (status != InfoLengthMismatch)
                    throw new Win32Exception($"NtQuerySystemInformation falhou: 0x{status:X8}");
                // Folga, pois processos podem surgir entre as duas chamadas.
                _bufferSize = Math.Max(_bufferSize * 2, needed + (64 << 10));
            }
            finally
            {
                Marshal.FreeHGlobal(buffer);
            }
        }
    }

    // Deslocamentos de SYSTEM_PROCESS_INFORMATION em x64 (o projeto compila só para x64).
    private static List<ProcessEntry> Parse(IntPtr entry)
    {
        var result = new List<ProcessEntry>();
        while (true)
        {
            var pid = (int)Marshal.ReadInt64(entry, 80);
            if (pid != 0) // 0 é o tempo ocioso
            {
                var nameLength = (ushort)Marshal.ReadInt16(entry, 56) / 2;
                var namePointer = Marshal.ReadIntPtr(entry, 64);
                var name = namePointer == IntPtr.Zero ? $"PID {pid}" : Marshal.PtrToStringUni(namePointer, nameLength);
                if (name.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
                    name = name[..^4];
                result.Add(new ProcessEntry(pid, name,
                    CreateTime: Marshal.ReadInt64(entry, 32),
                    CpuTime: TimeSpan.FromTicks(Marshal.ReadInt64(entry, 40) + Marshal.ReadInt64(entry, 48)),
                    PrivateWorkingSet: Marshal.ReadInt64(entry, 8),
                    PrivateBytes: Marshal.ReadInt64(entry, 200)));
            }
            var next = Marshal.ReadInt32(entry);
            if (next == 0)
                return result;
            entry += next;
        }
    }
}
