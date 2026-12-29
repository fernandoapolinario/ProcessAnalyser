using System.Text;
using ProcessAnalyser.Collector;

namespace ProcessAnalyser.Analysis;

/// <summary>Relatório em texto para anexar a um chamado.</summary>
public static class Report
{
    public static string Build(IReadOnlyList<Snapshot> window, KernelTrace trace)
    {
        if (window.Count == 0)
            return "Nenhum dado coletado.";

        var text = new StringBuilder();
        text.AppendLine($"ProcessAnalyser - {window[^1].Time:dd/MM/yyyy HH:mm:ss} (média de {window.Sum(s => s.Seconds):0} s)");
        if (!trace.IsRunning)
            text.AppendLine($"Rastreamento de arquivos e rede indisponível: {trace.Error}");

        foreach (var id in Resources(window[^1]))
        {
            var diagnosis = Analyzer.Diagnose(id, window, trace.IsRunning);
            text.AppendLine().AppendLine($"== {diagnosis.Title} ==");
            if (Hardware.Get(id, window[^1]).Details is { Length: > 0 } hardware)
                text.AppendLine(hardware);
            if (diagnosis.Text != "")
                text.AppendLine(diagnosis.Text);

            var headers = Analyzer.Headers(id.Kind);
            // Nos grupos, lista também os três processos mais pesados, para o chamado ter os PIDs.
            foreach (var row in Analyzer.Rank(id, window, 8).SelectMany(g => g.Children.Take(3).Prepend(g.Header)))
                text.AppendLine($"  {(row.IsChild ? "    " : "")}{row.ImpactText,7}  {row.Label} | {headers.A}: {row.A} | {headers.B}: {row.B}" +
                                (row.Detail == "" ? "" : $" | {row.Detail}"));

            var items = Analyzer.Items(id, window, limit: 8);
            if (items.Count > 0)
                text.AppendLine(id.Kind == ResourceKind.Disk ? "  Arquivos:" : "  Destinos:");
            foreach (var item in items)
                text.AppendLine($"  {item.ImpactText,7}  {item.Item} [{item.Process}] {item.Note}".TrimEnd());
        }
        return text.ToString();
    }

    public static IEnumerable<ResourceId> Resources(Snapshot s)
    {
        yield return new(ResourceKind.Cpu);
        yield return new(ResourceKind.Memory);
        foreach (var disk in s.Disks)
            yield return new(ResourceKind.Disk, disk.Number);
        if (s.HasGpu)
            yield return new(ResourceKind.Gpu);
        yield return new(ResourceKind.Network);
    }
}
