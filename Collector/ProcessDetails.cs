using System.Collections.Concurrent;
using System.Diagnostics;
using System.IO;
using System.Management;
using System.Runtime.InteropServices;
using System.Text;

namespace ProcessAnalyser.Collector;

/// <summary>Dados declarados pelo fabricante no próprio arquivo.</summary>
public sealed record FileIdentity(string Description, string Company, string Product, string Version);

/// <summary>De onde o processo veio. Textos vazios quando o Windows não permite ler.</summary>
public sealed record ProcessOrigin(string CommandLine, string OpenedBy, DateTime? Started);

/// <summary>Informações que ajudam a reconhecer um processo: caminho, descrição e serviços hospedados.</summary>
public static class ProcessDetails
{
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr OpenProcess(uint access, bool inherit, int pid);
    [DllImport("kernel32.dll")]
    private static extern bool CloseHandle(IntPtr handle);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool QueryFullProcessImageNameW(IntPtr process, uint flags, StringBuilder path, ref uint size);

    private static readonly ConcurrentDictionary<string, FileIdentity> Identities = new();
    private static readonly ConcurrentDictionary<(int, string), ProcessOrigin> Origins = new();
    private static readonly ConcurrentDictionary<(int, string), bool> LoadingOrigins = new();
    private static readonly FileIdentity NoIdentity = new("", "", "", "");
    private static volatile Dictionary<int, List<(string Name, string Description)>> _services = [];

    private static readonly ConcurrentDictionary<int, string> StartedNames = new();

    /// <summary>Guarda o nome de processos que podem encerrar antes da próxima coleta.</summary>
    public static void RememberName(int pid, string imageName) =>
        StartedNames[pid] = Path.GetFileNameWithoutExtension(imageName);

    public static string? GetRememberedName(int pid) => StartedNames.GetValueOrDefault(pid);

    public static string? GetPath(int pid)
    {
        var handle = OpenProcess(0x1000 /* PROCESS_QUERY_LIMITED_INFORMATION */, false, pid);
        if (handle == IntPtr.Zero)
            return null;
        try
        {
            var buffer = new StringBuilder(1024);
            var size = (uint)buffer.Capacity;
            return QueryFullProcessImageNameW(handle, 0, buffer, ref size) ? buffer.ToString() : null;
        }
        finally
        {
            CloseHandle(handle);
        }
    }

    public static FileIdentity GetIdentity(string? path) => path is null ? NoIdentity : Identities.GetOrAdd(path, static p =>
    {
        try
        {
            var info = FileVersionInfo.GetVersionInfo(p);
            return new(info.FileDescription?.Trim() ?? "", info.CompanyName?.Trim() ?? "",
                info.ProductName?.Trim() ?? "", info.ProductVersion?.Trim() ?? "");
        }
        catch (IOException) { return NoIdentity; }
    });

    /// <summary>
    /// Linha de comando e processo que o abriu. A consulta é lenta, então roda em segundo plano:
    /// retorna nulo na primeira vez e chama <paramref name="loaded"/> quando terminar.
    /// </summary>
    public static ProcessOrigin? GetOrigin(int pid, string name, Action loaded)
    {
        var key = (pid, name);
        if (Origins.TryGetValue(key, out var origin))
            return origin;
        if (LoadingOrigins.TryAdd(key, true))
            Task.Run(() =>
            {
                Origins[key] = ReadOrigin(pid);
                LoadingOrigins.TryRemove(key, out _);
                loaded();
            });
        return null;
    }

    private static ProcessOrigin ReadOrigin(int pid)
    {
        try
        {
            if (Find(pid) is not { } process)
                return new("", "", null);
            var parentPid = Convert.ToInt32(process["ParentProcessId"]);
            var started = Date(process);
            var openedBy = "";
            // O PID do pai pode ter sido reutilizado por um processo mais novo; nesse caso, não é o pai.
            if (parentPid > 0)
                openedBy = Find(parentPid) is { } parent && Date(parent) is var parentStarted && !(parentStarted > started)
                    ? $"{Path.GetFileNameWithoutExtension(parent["Name"]?.ToString())} (PID {parentPid})"
                    : "um processo que já foi encerrado";
            return new(process["CommandLine"]?.ToString()?.Trim() ?? "", openedBy, started);
        }
        catch (Exception ex) when (ex is ManagementException or COMException or UnauthorizedAccessException)
        {
            Debug.WriteLine(ex);
            return new("", "", null);
        }

        static ManagementBaseObject? Find(int id)
        {
            using var searcher = new ManagementObjectSearcher(
                $"SELECT Name, CommandLine, ParentProcessId, CreationDate FROM Win32_Process WHERE ProcessId = {id}");
            using var results = searcher.Get();
            return results.Cast<ManagementBaseObject>().FirstOrDefault();
        }

        static DateTime? Date(ManagementBaseObject item) =>
            item["CreationDate"] is string text ? ManagementDateTimeConverter.ToDateTime(text) : null;
    }

    /// <summary>Serviços do Windows hospedados pelo processo; essencial para distinguir os vários svchost.</summary>
    public static string GetServices(int pid) => string.Join(", ", GetServiceDetails(pid).Select(s => s.Name));

    public static IReadOnlyList<(string Name, string Description)> GetServiceDetails(int pid) =>
        _services.GetValueOrDefault(pid) ?? [];

    public static void RefreshServices()
    {
        try
        {
            using var searcher = new ManagementObjectSearcher(
                "SELECT ProcessId, DisplayName, Description FROM Win32_Service WHERE ProcessId > 0");
            using var results = searcher.Get();
            _services = results.Cast<ManagementObject>()
                .GroupBy(s => Convert.ToInt32(s["ProcessId"]))
                .ToDictionary(g => g.Key, g => g.Select(s => (s["DisplayName"]?.ToString() ?? "", s["Description"]?.ToString() ?? "")).ToList());
        }
        catch (Exception ex) when (ex is ManagementException or COMException or UnauthorizedAccessException)
        {
            Debug.WriteLine(ex);
        }
    }
}
