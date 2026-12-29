using ProcessAnalyser.Collector;

namespace ProcessAnalyser.Analysis;

/// <summary>Um processo no ranking. O significado de A e B depende do recurso (ver Analyzer.Headers).</summary>
public sealed record ProcessRow(int Pid, string Name, double Impact, string A, string B, string Detail)
{
    /// <summary>Quantidade de processos somados nesta linha.</summary>
    public int Count { get; init; } = 1;
    public bool IsChild { get; init; }
    public bool IsExpanded { get; init; }

    public bool IsGroup => Count > 1;
    public string NameText => IsGroup ? $"{Name} ({Count})" : Name;
    public string PidText => IsGroup ? "" : $"{Pid}";
    public string Label => IsGroup ? $"{Name} ({Count} processos)" : $"{Name} (PID {Pid})";
    public string Arrow => !IsGroup ? "" : IsExpanded ? "▾" : "▸";
    public string ImpactText => $"{Impact:0.0}%";
}

/// <summary>Processos do mesmo programa. Children fica vazio quando há um só.</summary>
public sealed record ProcessGroup(ProcessRow Header, List<ProcessRow> Children);

/// <summary>Um arquivo ou endereço remoto.</summary>
public sealed record ItemRow(string Item, string Process, double Impact, string A, string B, string Note)
{
    public string ImpactText => $"{Impact:0.0}%";
}

/// <summary>Coluna usada na ordenação, na mesma ordem das colunas da tabela.</summary>
public enum SortKey { Name, Pid, Impact, A, B, Detail }

public enum Severity { Ok, Warning, Critical }

public sealed record Diagnosis(Severity Severity, string Title, string Text);

public static class Analyzer
{
    public static (string Impact, string A, string B, string Detail) Headers(ResourceKind kind) => kind switch
    {
        ResourceKind.Cpu => ("CPU total", "Núcleos usados", "Memória", "Serviços hospedados"),
        ResourceKind.Memory => ("RAM total", "Em RAM", "Memória privada", "Variação no período"),
        ResourceKind.Disk => ("Tempo de disco", "Leitura", "Gravação", "Arquivo mais acessado"),
        ResourceKind.Gpu => ("GPU", "Memória de vídeo", "Mecanismo", "Serviços hospedados"),
        _ => ("Do tráfego", "Recebido", "Enviado", "Principal destino"),
    };

    /// <summary>Ordenações que fazem sentido para o recurso; a primeira é a padrão (mais onerosos).</summary>
    public static SortKey[] SortKeys(ResourceKind kind) => kind switch
    {
        ResourceKind.Memory => [SortKey.Impact, SortKey.B, SortKey.Detail, SortKey.Name, SortKey.Pid],
        ResourceKind.Gpu => [SortKey.Impact, SortKey.A, SortKey.Name, SortKey.Pid],
        ResourceKind.Cpu => [SortKey.Impact, SortKey.B, SortKey.Name, SortKey.Pid],
        _ => [SortKey.Impact, SortKey.A, SortKey.B, SortKey.Name, SortKey.Pid],
    };

    /// <summary>Valores numéricos de um processo; os textos só são montados para as linhas exibidas.</summary>
    private sealed record Candidate(int Pid, string Name, double Impact, double A, double B, double Growth = 0, string Engine = "");

    /// <param name="Detail">Texto da coluna de detalhe para um conjunto de processos (um processo ou o grupo inteiro).</param>
    private sealed record Source(List<Candidate> Items, Func<IReadOnlyList<Candidate>, string> Detail);

    /// <summary>Processos agrupados pelo nome do programa, já ordenados (grupos e processos de cada grupo).</summary>
    public static List<ProcessGroup> Rank(ResourceId id, IReadOnlyList<Snapshot> window, int limit = 40,
        SortKey sort = SortKey.Impact, bool descending = true)
    {
        if (window.Count == 0)
            return [];

        var source = Candidates(id, window);
        var groups = source.Items.GroupBy(c => c.Name).Select(g =>
        {
            var members = g.ToList();
            var total = members.Count == 1 ? members[0] : new Candidate(members.Min(c => c.Pid), g.Key,
                Math.Min(100, members.Sum(c => c.Impact)), members.Sum(c => c.A), members.Sum(c => c.B),
                members.Sum(c => c.Growth), members.MaxBy(c => c.Impact)!.Engine);
            return (Total: total, Members: members);
        });

        return Order(groups, g => g.Total, sort, descending).Take(limit).Select(g =>
        {
            var header = ToRow(id.Kind, g.Total, source.Detail(g.Members)) with { Count = g.Members.Count };
            var children = g.Members.Count == 1 ? [] : Order(g.Members, c => c, sort, descending)
                .Select(c => ToRow(id.Kind, c, source.Detail([c])) with { IsChild = true }).ToList();
            return new ProcessGroup(header, children);
        }).ToList();
    }

    private static IEnumerable<T> Order<T>(IEnumerable<T> items, Func<T, Candidate> get, SortKey sort, bool descending)
    {
        IOrderedEnumerable<T> By<TKey>(Func<Candidate, TKey> key, IComparer<TKey>? comparer = null) =>
            descending ? items.OrderByDescending(x => key(get(x)), comparer) : items.OrderBy(x => key(get(x)), comparer);

        var ordered = sort switch
        {
            SortKey.Name => By(c => c.Name, StringComparer.CurrentCultureIgnoreCase),
            SortKey.Pid => By(c => c.Pid),
            SortKey.A => By(c => c.A),
            SortKey.B => By(c => c.B),
            SortKey.Detail => By(c => c.Growth),
            _ => By(c => c.Impact),
        };
        return ordered.ThenByDescending(x => get(x).Impact).ThenByDescending(x => get(x).A);
    }

    private static ProcessRow ToRow(ResourceKind kind, Candidate c, string detail)
    {
        var (a, b) = kind switch
        {
            ResourceKind.Cpu => ($"{c.Impact * Environment.ProcessorCount / 100:0.0} de {Environment.ProcessorCount}", Size(c.B)),
            ResourceKind.Memory => (Size(c.A), Size(c.B)),
            ResourceKind.Gpu => (Size(c.A), c.Engine),
            _ => (Rate(c.A), Rate(c.B)),
        };
        return new ProcessRow(c.Pid, c.Name, c.Impact, a, b, detail);
    }

    private static Source Candidates(ResourceId id, IReadOnlyList<Snapshot> window)
    {
        var last = window[^1];
        var seconds = window.Sum(s => s.Seconds);

        // Em um grupo, a lista de serviços de todos os processos seria longa demais: aparece ao expandir.
        static string Services(IReadOnlyList<Candidate> members) =>
            members.Count == 1 ? ProcessDetails.GetServices(members[0].Pid) : "";

        switch (id.Kind)
        {
            case ResourceKind.Disk:
            {
                var byPid = DiskIoOf(id, window).ToLookup(x => x.Pid);
                var total = byPid.Sum(g => g.Sum(x => x.ServiceMs));
                return new(byPid.Select(g => new Candidate(g.Key, NameOf(g.Key, window), Share(g.Sum(x => x.ServiceMs), total),
                        g.Sum(x => x.ReadBytes) / seconds, g.Sum(x => x.WriteBytes) / seconds)).ToList(),
                    members => members.SelectMany(c => byPid[c.Pid]).GroupBy(x => x.File)
                        .MaxBy(f => f.Sum(x => x.ServiceMs))!.Key);
            }
            case ResourceKind.Network:
            {
                var byPid = window.SelectMany(s => s.NetIo).ToLookup(x => x.Pid);
                double total = byPid.Sum(g => g.Sum(x => x.Sent + x.Received));
                return new(byPid.Select(g => new Candidate(g.Key, NameOf(g.Key, window), Share(g.Sum(x => x.Sent + x.Received), total),
                        g.Sum(x => x.Received) / seconds, g.Sum(x => x.Sent) / seconds)).ToList(),
                    members => members.SelectMany(c => byPid[c.Pid]).GroupBy(x => x.Remote)
                        .MaxBy(f => f.Sum(x => x.Sent + x.Received))!.Key);
            }
            case ResourceKind.Memory:
                return new(last.Processes.Values.Select(p => new Candidate(p.Pid, p.Name, Share(p.WorkingSet, last.MemoryTotal),
                        p.WorkingSet, p.PrivateBytes, Growth(p, window))).ToList(),
                    members =>
                    {
                        var growth = members.Sum(c => c.Growth);
                        return Math.Abs(growth) < 1 << 20 ? "estável" : (growth > 0 ? "+" : "−") + Size(Math.Abs(growth));
                    });
            case ResourceKind.Gpu:
                return new(last.Processes.Values
                    .Select(p => new Candidate(p.Pid, p.Name, Average(p.Pid, window, x => x.GpuPercent), p.GpuMemory, 0, 0, p.GpuEngine))
                    .Where(c => c.Impact >= 0.05 || c.A > 0).ToList(), Services);
            default:
                return new(last.Processes.Values.Select(p =>
                {
                    var percent = Average(p.Pid, window, x => x.CpuPercent);
                    return new Candidate(p.Pid, p.Name, percent, percent, p.WorkingSet);
                }).ToList(), Services);
        }
    }
    /// <summary>Arquivos (disco) ou endereços (rede), de um processo ou de todos.</summary>
    public static List<ItemRow> Items(ResourceId id, IReadOnlyList<Snapshot> window, int? pid = null, string? name = null, int limit = 60)
    {
        // Sem PID, o nome seleciona todos os processos do programa.
        HashSet<int>? Selected(IEnumerable<int> pids) =>
            pid is { } one ? [one] : name is null ? null : pids.Distinct().Where(p => NameOf(p, window) == name).ToHashSet();

        var seconds = Math.Max(0.001, window.Sum(s => s.Seconds));
        if (id.Kind == ResourceKind.Disk)
        {
            var io = DiskIoOf(id, window);
            var total = io.Sum(x => x.ServiceMs);
            var pids = Selected(io.Select(x => x.Pid));
            return io.Where(x => pids is null || pids.Contains(x.Pid))
                .GroupBy(x => (x.Pid, x.File))
                .Select(g =>
                {
                    var hint = FileHints.Explain(g.Key.File);
                    var cache = g.Any(x => x.ViaCache) ? "Gravado pelo cache do Windows em nome deste processo." : "";
                    return new ItemRow(g.Key.File, NameOf(g.Key.Pid, window), Share(g.Sum(x => x.ServiceMs), total),
                        Rate(g.Sum(x => x.ReadBytes) / seconds), Rate(g.Sum(x => x.WriteBytes) / seconds),
                        $"{hint} {cache}".Trim());
                })
                .OrderByDescending(r => r.Impact).Take(limit).ToList();
        }
        if (id.Kind == ResourceKind.Network)
        {
            var io = window.SelectMany(s => s.NetIo).ToList();
            double total = io.Sum(x => x.Sent + x.Received);
            var pids = Selected(io.Select(x => x.Pid));
            return io.Where(x => pids is null || pids.Contains(x.Pid))
                .GroupBy(x => (x.Pid, x.Remote))
                .Select(g => new ItemRow(g.Key.Remote, NameOf(g.Key.Pid, window), Share(g.Sum(x => x.Sent + x.Received), total),
                    Rate(g.Sum(x => x.Received) / seconds), Rate(g.Sum(x => x.Sent) / seconds), ""))
                .OrderByDescending(r => r.Impact).Take(limit).ToList();
        }
        return [];
    }

    public static Diagnosis Diagnose(ResourceId id, IReadOnlyList<Snapshot> window, bool traceRunning)
    {
        var usage = DiagnoseUsage(id, window, traceRunning);
        if (window.Count == 0)
            return usage;

        var hardware = Hardware.Get(id, window[^1]);
        if (hardware.Celsius >= hardware.TemperatureLimit)
            usage = new(usage.Severity == Severity.Ok ? Severity.Warning : usage.Severity, usage.Title,
                $"{usage.Text}\nTemperatura alta: {hardware.TemperatureText}. O componente pode reduzir a velocidade para se proteger; confira a ventilação.".Trim());
        if (hardware.HealthProblem != "")
            usage = new(Severity.Critical, usage.Title, $"{hardware.HealthProblem}\n{usage.Text}".Trim());
        return usage;
    }

    private static Diagnosis DiagnoseUsage(ResourceId id, IReadOnlyList<Snapshot> window, bool traceRunning)
    {
        if (window.Count == 0)
            return new(Severity.Ok, "Coletando dados…", "");

        var last = window[^1];
        var percent = window.Average(s => s.PercentOf(id));
        var severity = id.Kind == ResourceKind.Memory
            ? percent >= 92 ? Severity.Critical : percent >= 80 ? Severity.Warning : Severity.Ok
            : percent >= 85 ? Severity.Critical : percent >= 60 ? Severity.Warning : Severity.Ok;
        var top = Rank(id, window, 1).Select(g => g.Header).ToList();
        var notes = new List<string>();

        switch (id.Kind)
        {
            case ResourceKind.Disk:
            {
                var name = last.Disks.FirstOrDefault(d => d.Number == id.DiskNumber)?.Name ?? "Disco";
                var samples = window.SelectMany(s => s.Disks).Where(d => d.Number == id.DiskNumber).ToList();
                if (!traceRunning)
                    notes.Add("Execute como administrador para ver o processo e o arquivo responsáveis.");
                else if (top.Count > 0)
                {
                    notes.Add($"Principal causa: {top[0].Label}, com {top[0].Impact:0}% do tempo de disco. " +
                              $"Arquivo mais acessado: {top[0].Detail}.");
                    if (FileHints.Explain(top[0].Detail) is { Length: > 0 } hint)
                        notes.Add(hint);
                }
                if (severity != Severity.Ok && samples.Count > 0)
                {
                    var throughput = samples.Average(d => d.ReadBps + d.WriteBps);
                    var active = samples.Where(d => d.LatencyMs > 0).ToList();
                    var latency = active.Count == 0 ? 0 : active.Average(d => d.LatencyMs);
                    if (latency > 50 && throughput < 20 << 20)
                        notes.Add($"O disco está ocupado, mas transfere só {Rate(throughput)}, com resposta de {latency:0} ms. " +
                                  "Isso é típico de muitos acessos pequenos em HD ou de disco com defeito: confira o estado SMART.");
                }
                return new(severity, $"{name} está {percent:0}% ocupado", string.Join("\n", notes));
            }
            case ResourceKind.Cpu:
            {
                if (top.Count > 0)
                    notes.Add($"Maior consumidor: {top[0].Label}, com {top[0].Impact:0.0}% da CPU." +
                              (top[0].Detail == "" ? "" : $" Serviços: {top[0].Detail}."));
                var oneCore = 100.0 / Environment.ProcessorCount;
                if (Environment.ProcessorCount > 2 && Candidates(id, window).Items.FirstOrDefault(r => r.Impact >= oneCore * 0.9 && r.Impact <= oneCore * 1.1) is { } stuck)
                {
                    notes.Add($"{stuck.Name} usa o equivalente a um núcleo inteiro. Pode ser um programa limitado a uma thread ou preso em " +
                              "um loop: ele fica lento mesmo com CPU total baixa.");
                    if (severity == Severity.Ok) severity = Severity.Warning;
                }
                return new(severity, $"CPU em {percent:0}%", string.Join("\n", notes));
            }
            case ResourceKind.Memory:
            {
                // Soma por programa: navegadores, por exemplo, dividem a memória em dezenas de processos.
                notes.Add("Maiores consumidores (memória privada): " + string.Join(", ", last.Processes.Values
                    .GroupBy(p => p.Name)
                    .Select(g => (Name: g.Key, Count: g.Count(), Bytes: g.Sum(p => p.PrivateBytes)))
                    .OrderByDescending(x => x.Bytes).Take(3)
                    .Select(x => $"{x.Name} ({Size(x.Bytes)}{(x.Count > 1 ? $" em {x.Count} processos" : "")})")) + ".");
                var commit = last.CommitLimit == 0 ? 0 : 100.0 * last.CommitUsed / last.CommitLimit;
                if (commit >= 90)
                {
                    notes.Add($"A memória confirmada está em {commit:0}% do limite. Ao chegar a 100%, programas começam a falhar.");
                    severity = Severity.Critical;
                }
                if (percent >= 80 && window.Average(s => s.PagesInputPerSec) > 500)
                    notes.Add("O Windows está lendo muitas páginas do disco. A falta de RAM pode estar causando também o uso alto de disco.");
                var growing = last.Processes.Values.Select(p => (p.Name, p.Pid, Bytes: Growth(p, window))).MaxBy(x => x.Bytes);
                if (growing.Bytes > 200L << 20)
                    notes.Add($"{growing.Name} (PID {growing.Pid}) cresceu {Size(growing.Bytes)} no período. Se isso não parar, pode ser vazamento de memória.");
                return new(severity,
                    $"Memória em {percent:0}% ({Size(last.MemoryTotal - last.MemoryAvailable)} de {Size(last.MemoryTotal)})",
                    string.Join("\n", notes));
            }
            case ResourceKind.Gpu:
                if (top.Count > 0 && top[0].Impact >= 0.5)
                    notes.Add($"Maior consumidor: {top[0].Label}, com {top[0].Impact:0}% no mecanismo {top[0].B}.");
                return new(severity, $"GPU em {percent:0}%", string.Join("\n", notes));
            default:
                if (!traceRunning)
                    notes.Add("Execute como administrador para ver o processo e o destino responsáveis.");
                else if (top.Count > 0)
                    notes.Add($"Maior tráfego: {top[0].Label}, com {top[0].Impact:0}% do total. Principal destino: {top[0].Detail}.");
                if (last.LinkBps > 0)
                    notes.Add($"O percentual é relativo à velocidade do adaptador ({last.LinkBps / 1e6:0} Mbps). " +
                              "Se sua internet for mais lenta que isso, ela pode saturar antes.");
                return new(severity,
                    $"{last.AdapterName}: ↓ {Rate(window.Average(s => s.NetReceivedBps))}  ↑ {Rate(window.Average(s => s.NetSentBps))}",
                    string.Join("\n", notes));
        }
    }

    private static List<DiskIo> DiskIoOf(ResourceId id, IReadOnlyList<Snapshot> window) =>
        window.SelectMany(s => s.DiskIo).Where(x => x.Disk == id.DiskNumber).ToList();

    private static double Average(int pid, IReadOnlyList<Snapshot> window, Func<ProcStat, double> value) =>
        window.Average(s => s.Processes.TryGetValue(pid, out var p) ? value(p) : 0);

    private static long Growth(ProcStat process, IReadOnlyList<Snapshot> window) =>
        window[0].Processes.TryGetValue(process.Pid, out var first) && first.Name == process.Name
            ? process.PrivateBytes - first.PrivateBytes : 0;

    /// <summary>O processo pode já ter encerrado; procura do mais recente para o mais antigo.</summary>
    private static string NameOf(int pid, IReadOnlyList<Snapshot> window)
    {
        for (var i = window.Count - 1; i >= 0; i--)
            if (window[i].Processes.TryGetValue(pid, out var p))
                return p.Name;
        if (pid <= 0)
            return "(não identificado)";
        return ProcessDetails.GetRememberedName(pid) is { } name ? $"{name} (encerrado)" : "(processo encerrado)";
    }

    private static double Share(double value, double total) => total <= 0 ? 0 : 100 * value / total;

    public static string Rate(double bytesPerSecond) => Size(bytesPerSecond) + "/s";

    public static string Size(double bytes)
    {
        string[] units = ["B", "KB", "MB", "GB", "TB"];
        var unit = 0;
        while (bytes >= 1024 && unit < units.Length - 1) { bytes /= 1024; unit++; }
        return unit == 0 ? $"{bytes:0} B" : $"{bytes:0.0} {units[unit]}";
    }
}
