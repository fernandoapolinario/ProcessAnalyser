namespace ProcessAnalyser.Analysis;

/// <param name="What">O que o processo faz.</param>
/// <param name="HighUsage">Causas comuns de uso alto e o que fazer.</param>
/// <param name="Ending">Consequência de finalizar.</param>
/// <param name="WindowsOnly">Só deveria ser executado a partir da pasta do Windows.</param>
public sealed record KnownProcess(string What, string HighUsage, string Ending, bool WindowsOnly = false);

/// <summary>Explicações dos processos mais comuns em investigações de desempenho.</summary>
public static class ProcessKnowledge
{
    private const string Critical = "Não. É essencial: finalizar trava ou reinicia o Windows.";
    private const string Restarts = "Pode, mas o Windows costuma abri-lo de novo.";
    private const string LosesWork = "Pode, mas o que não foi salvo será perdido.";
    private const string BrowserUsage = "Abas pesadas, vídeos e extensões. O gerenciador de tarefas do próprio navegador (Shift+Esc) mostra qual aba é a responsável.";
    private const string BrowserWhat = "Cada aba, extensão e função interna usa um processo separado, por isso há vários.";

    private static readonly Dictionary<string, KnownProcess> Known = new(StringComparer.OrdinalIgnoreCase)
    {
        // Núcleo do Windows
        ["System"] = new("O núcleo do Windows e os drivers de hardware. Também grava no disco dados que outros programas deixaram no cache.",
            "Normalmente é driver com problema (rede, armazenamento, vídeo) ou muita gravação de outros programas.", Critical),
        ["Registry"] = new("Mantém o Registro do Windows na memória.", "Raro. Algum programa pode estar lendo ou gravando no Registro sem parar.", Critical),
        ["Secure System"] = new("Área isolada que protege senhas e chaves do Windows (segurança baseada em virtualização).", "O consumo de memória é fixo e normal.", Critical),
        ["Memory Compression"] = new("Comprime páginas de memória pouco usadas para evitar o uso do disco.", "Indica que a RAM está ficando cheia. Feche programas pesados.", Critical),
        ["smss"] = new("Gerenciador de sessões: prepara o ambiente de cada usuário na inicialização.", "Não é esperado.", Critical, true),
        ["csrss"] = new("Componente básico do Windows que dá suporte a janelas e consoles.", "Não é esperado em CPU. Uso de GPU baixo é normal.", Critical, true),
        ["wininit"] = new("Inicia os serviços essenciais do Windows.", "Não é esperado.", Critical, true),
        ["winlogon"] = new("Cuida da entrada, da saída e do bloqueio de tela.", "Não é esperado.", Critical, true),
        ["services"] = new("Gerenciador que inicia e controla todos os serviços do Windows.", "Algum serviço pode estar falhando e reiniciando sem parar. Veja o Visualizador de Eventos.", Critical, true),
        ["lsass"] = new("Autoridade de segurança: valida senhas e permissões.", "Muitas autenticações, comum em servidores. Em PC doméstico, faça uma verificação antivírus.", Critical, true),
        ["svchost"] = new("Hospedeiro de serviços do Windows. Vários deles rodam ao mesmo tempo, cada um com um ou mais serviços.",
            "Quem consome é o serviço hospedado. Veja a lista de serviços abaixo (em um grupo, expanda e escolha um processo).",
            "Evite. Os serviços hospedados param. Prefira reiniciar o serviço específico em services.msc.", true),
        ["dwm"] = new("Gerenciador de janelas: desenha a área de trabalho, transparências e animações.",
            "Muitas janelas, vários monitores, alta taxa de atualização ou driver de vídeo desatualizado.", "Evite. A tela pisca e janelas podem fechar.", true),
        ["explorer"] = new("O Explorador de Arquivos, a barra de tarefas e a área de trabalho.",
            "Pastas com muitas fotos ou vídeos, ou extensões de outros programas no menu do botão direito.", "Pode. A barra de tarefas some e costuma voltar sozinha.", true),
        ["sihost"] = new("Dá suporte à interface do Windows, como o menu Iniciar e a central de notificações.", "Não é esperado.", Restarts, true),
        ["fontdrvhost"] = new("Processa fontes em um ambiente isolado.", "Uma fonte corrompida pode causar isso.", Restarts, true),
        ["ctfmon"] = new("Entrada de texto: idioma do teclado, emojis e escrita à mão.", "Não é esperado.", "Evite. A digitação pode parar em alguns programas.", true),
        ["conhost"] = new("Janela usada por programas de linha de comando.", "O responsável é o programa de linha de comando ligado a ele.", "Pode, mas fecha o programa de linha de comando.", true),
        ["dllhost"] = new("Executa componentes do Windows em separado, como a geração de miniaturas.", "Um vídeo ou imagem corrompida pode travar a geração de miniaturas.", Restarts, true),
        ["rundll32"] = new("Executa uma função de uma biblioteca (DLL). O que importa é qual: veja a linha de comando abaixo.",
            "Depende da DLL. Desconfie se ela estiver em uma pasta temporária.", "Depende da DLL.", true),
        ["taskhostw"] = new("Executa tarefas agendadas do Windows.", "Uma tarefa agendada está em andamento; costuma terminar sozinha.", Restarts, true),
        ["RuntimeBroker"] = new("Controla as permissões dos aplicativos da Microsoft Store.", "Algum aplicativo da Store está com problema.", Restarts, true),
        ["ApplicationFrameHost"] = new("Desenha a moldura dos aplicativos da Microsoft Store.", "Não é esperado.", "Pode, mas fecha os aplicativos da Store abertos.", true),
        ["audiodg"] = new("Processa o áudio e seus efeitos.", "Efeitos de som do driver. Tente desativar os aprimoramentos de áudio.", "Pode. O som é interrompido e costuma voltar.", true),
        ["spoolsv"] = new("Fila de impressão.", "Um documento pode estar preso na fila. Limpe-a.", "Pode, mas interrompe as impressões.", true),
        ["WmiPrvSE"] = new("Responde a consultas sobre o computador feitas por outros programas (WMI).", "Algum programa de monitoramento está consultando demais.", Restarts, true),
        ["Taskmgr"] = new("Gerenciador de Tarefas do Windows.", "É normal usar um pouco de CPU enquanto está aberto.", "Pode, sem problemas.", true),

        // Segurança, atualização e indexação
        ["MsMpEng"] = new("Microsoft Defender, o antivírus do Windows.",
            "Verificação em andamento, ou um programa que cria muitos arquivos. Pastas de compilação confiáveis podem ser excluídas da verificação.",
            "Não é permitido. É o processo que protege o computador."),
        ["NisSrv"] = new("Inspeção de rede do Microsoft Defender.", "Muito tráfego de rede.", "Não é permitido."),
        ["SecurityHealthService"] = new("Informa o estado da Segurança do Windows.", "Não é esperado.", Restarts, true),
        ["TiWorker"] = new("Instala atualizações e componentes do Windows.", "Normal durante e logo após o Windows Update. Deixe terminar.", "Evite. Interromper pode corromper a atualização.", true),
        ["TrustedInstaller"] = new("Instala e protege arquivos do Windows.", "Normal durante atualizações.", "Evite. Interromper pode corromper a atualização.", true),
        ["CompatTelRunner"] = new("Coleta dados de compatibilidade e diagnóstico para a Microsoft.", "Roda de vez em quando e usa bastante disco; termina sozinho.", "Pode, sem problemas.", true),
        ["SearchIndexer"] = new("Indexa arquivos para a pesquisa do Windows.", "Normal após instalar programas ou copiar muitos arquivos.", Restarts, true),
        ["SearchHost"] = new("Janela de pesquisa do Windows.", "Não é esperado.", Restarts, true),
        ["StartMenuExperienceHost"] = new("Menu Iniciar.", "Não é esperado.", Restarts, true),
        ["TextInputHost"] = new("Painel de emojis, teclado virtual e ditado.", "Não é esperado.", Restarts, true),

        // Programas comuns
        ["brave"] = new($"Navegador Brave. {BrowserWhat}", BrowserUsage, LosesWork),
        ["chrome"] = new($"Navegador Google Chrome. {BrowserWhat}", BrowserUsage, LosesWork),
        ["msedge"] = new($"Navegador Microsoft Edge. {BrowserWhat}", BrowserUsage, LosesWork),
        ["firefox"] = new($"Navegador Mozilla Firefox. {BrowserWhat}", "Abas pesadas, vídeos e extensões. A página about:processes mostra a aba responsável.", LosesWork),
        ["msedgewebview2"] = new("Componente do Edge que outros programas usam para mostrar páginas web dentro deles.",
            "O responsável é o programa que o abriu: veja \"Aberto por\".", "Pode, mas o programa que o usa pode parar de funcionar."),
        ["OneDrive"] = new("Sincroniza arquivos com a nuvem da Microsoft.", "Sincronização em andamento, sobretudo com muitos arquivos pequenos.", "Pode. A sincronização para até ele ser aberto de novo."),
        ["claude"] = new("Claude, assistente da Anthropic (aplicativo ou Claude Code).", "Uma tarefa em andamento.", LosesWork),
        ["Code"] = new("Editor Visual Studio Code. Usa vários processos.", "Extensões ou indexação de projetos grandes. Veja Ajuda > Abrir Gerenciador de Processos.", LosesWork),
        ["devenv"] = new("Visual Studio.", "Compilação, análise de código ou extensões.", LosesWork),
        ["VBCSCompiler"] = new("Servidor de compilação do C#. Fica aberto para acelerar as próximas compilações.", "Compilação em andamento.", "Pode, sem problemas."),
        ["MSBuild"] = new("Compilador de projetos .NET e Visual Studio. Pode ficar aberto após a compilação.", "Compilação em andamento.", "Pode, se nada estiver compilando."),
        ["dotnet"] = new("Executa programas feitos em .NET.", "Depende do programa: veja a linha de comando.", LosesWork),
        ["node"] = new("Executa programas em JavaScript (Node.js).", "Depende do programa: veja a linha de comando.", LosesWork),
        ["python"] = new("Executa programas em Python.", "Depende do programa: veja a linha de comando.", LosesWork),
        ["java"] = new("Executa programas em Java.", "Depende do programa: veja a linha de comando.", LosesWork),
        ["powershell"] = new("Terminal e scripts do Windows PowerShell.", "Um script em execução. Se você não abriu nenhum, confira a linha de comando e \"Aberto por\".", LosesWork, true),
        ["cmd"] = new("Prompt de Comando do Windows.", "Um script em execução. Se você não abriu nenhum, confira a linha de comando e \"Aberto por\".", LosesWork, true),
        ["WindowsTerminal"] = new("Terminal do Windows, que hospeda PowerShell, Prompt de Comando e WSL.", "Muito texto sendo exibido.", "Pode, mas fecha todos os terminais abertos."),
        ["vmmem"] = new("Memória e CPU usadas por máquinas virtuais, como WSL e Docker.", "O consumo vem de dentro da máquina virtual. Para o WSL, use wsl --shutdown.", "Não diretamente. Desligue a máquina virtual."),
        ["vmmemWSL"] = new("Memória e CPU usadas pelo WSL (Linux no Windows).", "O consumo vem de programas no Linux. Para liberar, use wsl --shutdown.", "Não diretamente. Use wsl --shutdown."),
        ["sqlservr"] = new("Banco de dados Microsoft SQL Server.", "Consultas pesadas. Por padrão, ele também ocupa toda a RAM que puder; dá para definir um limite.", "Evite. Pare pelo serviço, para não interromper gravações."),
        ["steam"] = new("Loja e biblioteca de jogos Steam.", "Download, instalação ou atualização de jogos.", "Pode, mas interrompe downloads."),
        ["Discord"] = new("Aplicativo de conversa Discord.", "Chamadas de vídeo e compartilhamento de tela.", "Pode, mas encerra a chamada."),
        ["ms-teams"] = new("Microsoft Teams.", "Reuniões, vídeo e compartilhamento de tela.", "Pode, mas encerra a reunião."),
        ["ProcessAnalyser"] = new("Este aplicativo.", "Costuma ser maior logo após abrir.", "Pode, sem problemas."),
    };

    public static KnownProcess? Find(string name) => Known.GetValueOrDefault(name.Replace(" (encerrado)", ""));

    /// <summary>Um processo com nome de componente do Windows fora da pasta do Windows é suspeito.</summary>
    public static bool IsOutOfPlace(string name, string? path) =>
        path is not null && Find(name) is { WindowsOnly: true }
        && !path.StartsWith(Environment.GetFolderPath(Environment.SpecialFolder.Windows) + "\\", StringComparison.OrdinalIgnoreCase);
}
