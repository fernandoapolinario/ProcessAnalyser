using ProcessAnalyser.Collector;

namespace ProcessAnalyser.Analysis;

public sealed record ProfileRow(string Label, string Text, bool IsWarning = false);

/// <summary>Monta a ficha "O que é este processo".</summary>
public static class ProcessProfile
{
    /// <param name="pid">Nulo quando a seleção é um grupo.</param>
    /// <param name="members">Processos da seleção ainda em execução, do maior para o menor.</param>
    /// <param name="loaded">Chamado quando os dados lentos ficarem prontos.</param>
    public static List<ProfileRow> Build(string name, int? pid, IReadOnlyList<ProcStat> members, Action loaded)
    {
        var rows = new List<ProfileRow>();
        void Add(string label, string text, bool warning = false)
        {
            if (!string.IsNullOrWhiteSpace(text))
                rows.Add(new(label, text, warning));
        }

        var paths = members.Select(m => ProcessDetails.GetPath(m.Pid)).OfType<string>()
            .Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        var identity = ProcessDetails.GetIdentity(paths.FirstOrDefault());
        var known = ProcessKnowledge.Find(name);

        foreach (var path in paths.Where(p => ProcessKnowledge.IsOutOfPlace(name, p)))
            Add("Atenção", $"Este nome é de um componente do Windows, mas o programa está em {path}. " +
                           "Pode ser um programa malicioso disfarçado: verifique o arquivo com o antivírus.", warning: true);

        Add("O que é", known?.What
            ?? (identity.Description != "" ? $"{identity.Description} (descrição do fabricante)."
                : "Sem descrição conhecida. Confira o local do programa e quem o abriu, ou pesquise na web."));
        Add("Se o uso estiver alto", known?.HighUsage ?? "");
        Add("Posso finalizar?", known?.Ending ?? "");

        if (pid is { } single)
        {
            var services = ProcessDetails.GetServiceDetails(single);
            Add("Serviços", string.Join("\n", services.Select(s => s.Description == "" ? $"• {s.Name}" : $"• {s.Name}: {s.Description}")));
        }

        Add("Fabricante", string.Join(" · ", new[] { identity.Company, identity.Product, identity.Version }.Where(x => x != "")));
        Add("Local", paths.Count > 0 ? string.Join("\n", paths)
            : members.Count == 0 ? "" : Environment.IsPrivilegedProcess ? "Não informado pelo Windows" : "Requer administrador");

        if (pid is { } id && members.Count > 0)
        {
            if (ProcessDetails.GetOrigin(id, name, loaded) is { } origin)
            {
                Add("Aberto por", origin.OpenedBy);
                Add("Iniciado em", origin.Started?.ToString("dd/MM/yyyy HH:mm:ss") ?? "");
                Add("Linha de comando", origin.CommandLine);
            }
            else
                Add("Aberto por", "Consultando…");
        }

        if (members.Count == 0)
            Add("Uso agora", "Este processo já foi encerrado.");
        else
            Add("Uso agora", (members.Count > 1 ? $"{members.Count} processos somados. " : "") +
                $"CPU {members.Sum(p => p.CpuPercent):0.0}% · RAM {Analyzer.Size(members.Sum(p => p.WorkingSet))} · " +
                $"Memória privada {Analyzer.Size(members.Sum(p => p.PrivateBytes))} · " +
                $"GPU {Math.Min(100, members.Sum(p => p.GpuPercent)):0.0}% · Memória de vídeo {Analyzer.Size(members.Sum(p => p.GpuMemory))}");
        return rows;
    }
}