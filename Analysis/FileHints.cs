namespace ProcessAnalyser.Analysis;

/// <summary>Explica arquivos do sistema que costumam aparecer em investigações de disco.</summary>
public static class FileHints
{
    private static readonly (string Fragment, string Text)[] Hints =
    [
        ("pagefile.sys", "Arquivo de paginação: uso intenso costuma indicar falta de RAM. Veja a aba Memória."),
        ("swapfile.sys", "Arquivo de troca de aplicativos da Microsoft Store."),
        ("hiberfil.sys", "Arquivo de hibernação e inicialização rápida."),
        ("$mft", "Índice de arquivos do NTFS: muitos arquivos sendo criados, listados ou alterados."),
        ("$logfile", "Diário do NTFS: muitas alterações em arquivos e pastas."),
        ("windows.edb", "Banco do Windows Search: indexação em andamento."),
        ("windows.db", "Banco do Windows Search: indexação em andamento."),
        (@"\softwaredistribution\", "Download ou instalação do Windows Update."),
        (@"\windows defender\", "Arquivos do Microsoft Defender: possível verificação antivírus."),
        (@"\system volume information\", "Pontos de restauração ou cópias de sombra."),
        (@"\windows\prefetch\", "Otimização de inicialização de programas (SysMain)."),
        (@"\winevt\logs\", "Log de eventos do Windows: veja se há erros repetidos no Visualizador de Eventos."),
        (".vhdx", "Disco virtual: atividade dentro de WSL, Docker ou Hyper-V."),
    ];

    public static string Explain(string file) =>
        Hints.FirstOrDefault(h => file.Contains(h.Fragment, StringComparison.OrdinalIgnoreCase)).Text ?? "";
}
