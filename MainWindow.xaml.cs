using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using ProcessAnalyser.Analysis;
using ProcessAnalyser.Collector;

namespace ProcessAnalyser;

public sealed record ResourceCard(ResourceId Id, string Title, string Model, string Value, string Temperature, string Culprit, Brush Brush, Brush ValueBrush);

public sealed record SortOption(SortKey Key, string Label);

public partial class MainWindow : Window
{
    private const int HistorySize = 60;

    private readonly Sampler _sampler = new();
    private readonly List<Snapshot> _history = [];
    private readonly ObservableCollection<ResourceCard> _cards = [];
    private readonly ObservableCollection<ProcessRow> _processes = [];
    private readonly ObservableCollection<ItemRow> _items = [];
    private readonly ObservableCollection<ProfileRow> _profile = [];
    private readonly Timer _servicesTimer;

    private ResourceId _resource = new(ResourceKind.Cpu);
    /// <summary>Pid nulo indica o grupo inteiro.</summary>
    private (int? Pid, string Name)? _selected;
    private readonly HashSet<string> _expanded = [];
    private SortKey _sort = SortKey.Impact;
    private bool _descending = true;
    private bool _updating;

    public MainWindow()
    {
        InitializeComponent();
        ResourceList.ItemsSource = _cards;
        ProcessGrid.ItemsSource = _processes;
        ItemGrid.ItemsSource = _items;
        ProfileList.ItemsSource = _profile;

        _servicesTimer = new Timer(_ => ProcessDetails.RefreshServices(), null, 0, 30_000);
        _sampler.Sampled += s => Dispatcher.BeginInvoke(() => OnSampled(s));
        _sampler.Start();
        Closed += (_, _) => { _servicesTimer.Dispose(); _sampler.Dispose(); };
    }

    private void OnSampled(Snapshot snapshot)
    {
        if (PauseButton.IsChecked == true)
            return;
        _history.Add(snapshot);
        if (_history.Count > HistorySize)
            _history.RemoveAt(0);

        var trace = _sampler.Trace;
        AdminBar.Visibility = trace.IsRunning ? Visibility.Collapsed : Visibility.Visible;
        if (!trace.IsRunning)
        {
            AdminText.Text = $"Arquivos no disco e tráfego por processo indisponíveis: {trace.Error}.";
            ElevateButton.Visibility = Environment.IsPrivilegedProcess ? Visibility.Collapsed : Visibility.Visible;
        }
        Render();
    }

    private List<Snapshot> CurrentWindow()
    {
        var size = WindowBox.SelectedItem is ComboBoxItem { Tag: string tag } ? int.Parse(tag) : 10;
        return _history.TakeLast(size).ToList();
    }

    private void Render()
    {
        if (_history.Count == 0)
            return;
        var window = CurrentWindow();
        var last = window[^1];
        var tracing = _sampler.Trace.IsRunning;
        StatusText.Text = $"Atualizado às {last.Time:HH:mm:ss}";

        _updating = true;
        try
        {
            var ids = Report.Resources(last).ToList();
            if (!ids.Contains(_resource))
            {
                _resource = ids[0];
                ResetSort();
            }
            Sync(_cards, ids.Select(id => BuildCard(id, window, tracing)).ToList());
            ResourceList.SelectedIndex = ids.IndexOf(_resource);

            var diagnosis = Analyzer.Diagnose(_resource, window, tracing);
            var brush = BrushOf(_resource.Kind);
            DiagnosisTitle.Text = diagnosis.Title;
            DiagnosisTitle.Foreground = BrushOf(diagnosis.Severity);
            HardwareText.Text = Hardware.Get(_resource, last).Details;
            DiagnosisText.Text = diagnosis.Text;
            DiagnosisCard.BorderBrush = brush;
            Resources["ResourceBrush"] = brush;
            Chart.Update(_history.Select(s => s.PercentOf(_resource)).ToList(), brush.Color);

            var headers = Analyzer.Headers(_resource.Kind);
            for (var i = 0; i < 4; i++)
                ProcessGrid.Columns[i + 2].Header = i switch { 0 => headers.Impact, 1 => headers.A, 2 => headers.B, _ => headers.Detail };

            RenderSort();
            var rows = new List<ProcessRow>();
            foreach (var group in Analyzer.Rank(_resource, window, sort: _sort, descending: _descending))
            {
                var expanded = group.Header.IsGroup && _expanded.Contains(group.Header.Name);
                rows.Add(group.Header with { IsExpanded = expanded });
                if (expanded)
                    rows.AddRange(group.Children);
            }
            Sync(_processes, rows);
            ProcessGrid.SelectedItem = _processes.FirstOrDefault(p => _selected == SelectionOf(p));
        }
        finally
        {
            _updating = false;
        }
        RenderDetails(window);
    }

    private void RenderDetails(IReadOnlyList<Snapshot> window)
    {
        ClearButton.IsEnabled = FolderButton.IsEnabled = _selected is not null;
        KillButton.IsEnabled = _selected is { Pid: > 4 };
        KillButton.ToolTip = _selected is { Pid: null } ? "Expanda o grupo e escolha um processo" : null;
        DetailTitle.Text = _selected is not { } s ? "Todos os processos"
            : s.Pid is null ? $"{s.Name} (grupo inteiro)" : $"{s.Name} (PID {s.Pid})";

        var hasItems = _resource.Kind is ResourceKind.Disk or ResourceKind.Network;
        ItemsTab.Visibility = hasItems ? Visibility.Visible : Visibility.Collapsed;
        if (!hasItems)
            DetailTabs.SelectedItem = AboutTab;
        else
        {
            var headers = Analyzer.Headers(_resource.Kind);
            var isDisk = _resource.Kind == ResourceKind.Disk;
            ItemsTab.Header = isDisk ? "Arquivos" : "Conexões";
            ItemGrid.Columns[0].Header = isDisk ? "Arquivo" : "Endereço remoto";
            ItemGrid.Columns[2].Header = headers.Impact;
            ItemGrid.Columns[3].Header = headers.A;
            ItemGrid.Columns[4].Header = headers.B;
            ItemGrid.Columns[5].Visibility = isDisk ? Visibility.Visible : Visibility.Collapsed;
            Sync(_items, Analyzer.Items(_resource, window, _selected?.Pid, _selected?.Name));
        }

        AboutHint.Visibility = _selected is null ? Visibility.Visible : Visibility.Collapsed;
        SearchButton.Visibility = _selected is null ? Visibility.Collapsed : Visibility.Visible;
        Sync(_profile, _selected is not { } selected ? []
            : ProcessProfile.Build(selected.Name, selected.Pid, MembersOf(selected, window[^1]),
                // Redesenha mesmo com a tela pausada.
                loaded: () => Dispatcher.BeginInvoke(() => RenderDetails(CurrentWindow()))));
    }

    private void Search_Click(object sender, RoutedEventArgs e)
    {
        if (_selected is not { } s)
            return;
        var query = Uri.EscapeDataString($"{s.Name.Replace(" (encerrado)", "")}.exe o que é processo Windows");
        Process.Start(new ProcessStartInfo($"https://www.google.com/search?q={query}") { UseShellExecute = true });
    }
    private static ResourceCard BuildCard(ResourceId id, IReadOnlyList<Snapshot> window, bool tracing)
    {
        var last = window[^1];
        var title = id.Kind switch
        {
            ResourceKind.Cpu => "CPU",
            ResourceKind.Memory => "Memória",
            ResourceKind.Gpu => "GPU",
            ResourceKind.Network => $"Rede ({last.AdapterName})",
            _ => $"Disco {last.Disks.First(d => d.Number == id.DiskNumber).Name}",
        };
        var top = Analyzer.Rank(id, window, 1).FirstOrDefault()?.Header;
        var needsTrace = id.Kind is ResourceKind.Disk or ResourceKind.Network;
        var culprit = (top is null ? null : $"Maior uso: {top.Name}") ?? (needsTrace && !tracing ? "requer administrador" : "sem atividade");
        var hardware = Hardware.Get(id, last);
        return new ResourceCard(id, title, hardware.Model, $"{last.PercentOf(id):0}%", hardware.TemperatureText, culprit,
            BrushOf(id.Kind), BrushOf(Analyzer.Diagnose(id, window, tracing).Severity));
    }

    // Cores dos grupos. Vermelho e amarelo ficam reservados para alertas.
    private static readonly SolidColorBrush
        CpuBrush = Solid(0x4C, 0x9B, 0xE8), MemoryBrush = Solid(0xA7, 0x8B, 0xFA), DiskBrush = Solid(0x2D, 0xD4, 0xBF),
        GpuBrush = Solid(0xE8, 0x79, 0xC9), NetworkBrush = Solid(0xA3, 0xD6, 0x5C),
        CriticalBrush = Solid(0xF0, 0x52, 0x52), WarningBrush = Solid(0xF2, 0xA3, 0x3A);

    private static SolidColorBrush Solid(byte r, byte g, byte b)
    {
        var brush = new SolidColorBrush(Color.FromRgb(r, g, b));
        brush.Freeze();
        return brush;
    }

    private static SolidColorBrush BrushOf(ResourceKind kind) => kind switch
    {
        ResourceKind.Cpu => CpuBrush,
        ResourceKind.Memory => MemoryBrush,
        ResourceKind.Disk => DiskBrush,
        ResourceKind.Gpu => GpuBrush,
        _ => NetworkBrush,
    };

    private static SolidColorBrush BrushOf(Severity severity) => severity switch
    {
        Severity.Critical => CriticalBrush,
        Severity.Warning => WarningBrush,
        _ => Brushes.White,
    };

    /// <summary>Atualiza a lista no lugar, preservando a posição da rolagem.</summary>
    private static void Sync<T>(ObservableCollection<T> target, List<T> source)
    {
        for (var i = 0; i < source.Count; i++)
        {
            if (i >= target.Count) target.Add(source[i]);
            else if (!Equals(target[i], source[i])) target[i] = source[i];
        }
        while (target.Count > source.Count)
            target.RemoveAt(target.Count - 1);
    }

    private void Resource_Changed(object sender, SelectionChangedEventArgs e)
    {
        if (_updating || ResourceList.SelectedItem is not ResourceCard card || card.Id == _resource)
            return;
        _resource = card.Id;
        _selected = null;
        ResetSort();
        // Disco e rede abrem nos arquivos/conexões; a aba escolhida depois é mantida.
        DetailTabs.SelectedItem = card.Id.Kind is ResourceKind.Disk or ResourceKind.Network ? ItemsTab : AboutTab;
        Render();
    }

    private void ResetSort() => (_sort, _descending) = (SortKey.Impact, true);

    /// <summary>Mostra a ordenação atual no seletor e na seta da coluna.</summary>
    private void RenderSort()
    {
        var options = Analyzer.SortKeys(_resource.Kind).Select(key => new SortOption(key, key switch
        {
            SortKey.Impact => $"{ProcessGrid.Columns[(int)key].Header} (mais onerosos)",
            _ => $"{ProcessGrid.Columns[(int)key].Header}",
        })).ToList();
        // Só troca a lista quando muda, para não fechar o seletor enquanto o usuário escolhe.
        if (SortBox.ItemsSource is not List<SortOption> current || !current.SequenceEqual(options))
            SortBox.ItemsSource = options;
        SortBox.SelectedItem = options.First(o => o.Key == _sort);

        for (var i = 0; i < ProcessGrid.Columns.Count; i++)
            ProcessGrid.Columns[i].SortDirection = i != (int)_sort ? null
                : _descending ? ListSortDirection.Descending : ListSortDirection.Ascending;
    }

    private void SetSort(SortKey key, bool descending)
    {
        (_sort, _descending) = (key, descending);
        Render();
        if (_processes.Count > 0)
            ProcessGrid.ScrollIntoView(_processes[0]);
    }

    // Consumo começa do maior para o menor; nome e PID, em ordem crescente.
    private static bool DescendsByDefault(SortKey key) => key is not (SortKey.Name or SortKey.Pid);

    private void Sort_Changed(object sender, SelectionChangedEventArgs e)
    {
        if (!_updating && SortBox.SelectedItem is SortOption option)
            SetSort(option.Key, DescendsByDefault(option.Key));
    }

    private void Process_Sorting(object sender, DataGridSortingEventArgs e)
    {
        e.Handled = true; // quem ordena é o Analyzer, sobre todos os processos
        var key = (SortKey)ProcessGrid.Columns.IndexOf(e.Column);
        // "Núcleos usados" e "Em RAM" são o mesmo dado da coluna de impacto, em outra unidade.
        if (key == SortKey.A && _resource.Kind is (ResourceKind.Cpu or ResourceKind.Memory))
            key = SortKey.Impact;
        if (Analyzer.SortKeys(_resource.Kind).Contains(key))
            SetSort(key, key == _sort ? !_descending : DescendsByDefault(key));
    }

    private void Process_Changed(object sender, SelectionChangedEventArgs e)
    {
        if (_updating || ProcessGrid.SelectedItem is not ProcessRow row)
            return;
        _selected = SelectionOf(row);
        RenderDetails(CurrentWindow());
    }

    private static (int? Pid, string Name)? SelectionOf(ProcessRow row) => (row.IsGroup ? null : row.Pid, row.Name);

    /// <summary>Processos da seleção ainda em execução, do maior para o menor.</summary>
    private static List<ProcStat> MembersOf((int? Pid, string Name) selection, Snapshot last) =>
        last.Processes.Values
            .Where(p => p.Name == selection.Name && (selection.Pid is null || p.Pid == selection.Pid))
            .OrderByDescending(p => p.WorkingSet).ToList();

    private void SetExpanded(ProcessRow row, bool expand)
    {
        if (!row.IsGroup || !(expand ? _expanded.Add(row.Name) : _expanded.Remove(row.Name)))
            return;
        // Ao recolher, a seleção de um processo oculto passa para o grupo.
        if (!expand && _selected?.Name == row.Name)
            _selected = SelectionOf(row);
        Render();
    }

    private void Expand_Click(object sender, RoutedEventArgs e)
    {
        if (((FrameworkElement)sender).DataContext is ProcessRow row)
            SetExpanded(row, !row.IsExpanded);
        e.Handled = true;
    }

    private void Process_DoubleClick(object sender, System.Windows.Input.MouseButtonEventArgs e)
    {
        // A seta já trata os próprios cliques; dois cliques rápidos nela não devem alternar três vezes.
        if (e.OriginalSource is FrameworkElement { DataContext: ProcessRow row, TemplatedParent: not Button } source
            && source.TemplatedParent is not ContentPresenter { TemplatedParent: Button })
            SetExpanded(row, !row.IsExpanded);
    }

    private void Process_KeyDown(object sender, System.Windows.Input.KeyEventArgs e)
    {
        if (e.Key is not (System.Windows.Input.Key.Right or System.Windows.Input.Key.Left)
            || ProcessGrid.SelectedItem is not ProcessRow { IsGroup: true } row)
            return;
        SetExpanded(row, e.Key == System.Windows.Input.Key.Right);
        e.Handled = true;
    }

    private void View_Changed(object sender, SelectionChangedEventArgs e)
    {
        if (IsInitialized)
            Render();
    }

    private void Clear_Click(object sender, RoutedEventArgs e)
    {
        _selected = null;
        Render();
    }

    private void CopyReport_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            Clipboard.SetText(Report.Build(CurrentWindow(), _sampler.Trace));
            StatusText.Text = "Relatório copiado";
        }
        catch (COMException)
        {
            StatusText.Text = "A área de transferência está em uso por outro programa. Tente de novo.";
        }
    }

    private void OpenFolder_Click(object sender, RoutedEventArgs e)
    {
        if (_selected is { } s && _history.Count > 0 && MembersOf(s, _history[^1]) is [var first, ..]
            && ProcessDetails.GetPath(first.Pid) is { } path)
            Process.Start("explorer.exe", $"/select,\"{path}\"");
        else
            StatusText.Text = "Local do programa não disponível";
    }

    private void Kill_Click(object sender, RoutedEventArgs e)
    {
        if (_selected is not { Pid: { } pid } s)
            return;
        try
        {
            using var process = Process.GetProcessById(pid);
            // O handle aberto impede que o PID seja reutilizado enquanto a confirmação está na tela.
            _ = process.SafeHandle;
            if (process.ProcessName != s.Name)
            {
                MessageBox.Show(this, "Este processo já foi encerrado.", "Finalizar processo");
                return;
            }
            var services = ProcessDetails.GetServices(pid);
            var warning = services == "" ? "" : $"\n\nServiços que serão interrompidos: {services}";
            if (MessageBox.Show(this,
                    $"Finalizar {s.Name} (PID {s.Pid})?\n\nDados não salvos serão perdidos. Finalizar processos do Windows pode travar ou reiniciar o computador.{warning}",
                    "Finalizar processo", MessageBoxButton.YesNo, MessageBoxImage.Warning, MessageBoxResult.No) == MessageBoxResult.Yes)
                process.Kill();
        }
        catch (Exception ex) when (ex is ArgumentException or InvalidOperationException)
        {
            MessageBox.Show(this, "Este processo já foi encerrado.", "Finalizar processo");
        }
        catch (Win32Exception ex)
        {
            MessageBox.Show(this, $"O Windows não permitiu finalizar: {ex.Message}", "Finalizar processo");
        }
    }

    private void Elevate_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            Process.Start(new ProcessStartInfo(Environment.ProcessPath!) { UseShellExecute = true, Verb = "runas" });
            Application.Current.Shutdown();
        }
        catch (Win32Exception) { /* usuário cancelou o UAC */ }
    }
}
