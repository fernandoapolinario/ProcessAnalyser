using System.IO;
using System.Windows;
using ProcessAnalyser.Analysis;
using ProcessAnalyser.Collector;

namespace ProcessAnalyser;

public partial class App : Application
{
    private Mutex? _singleInstance;

    protected override void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);

        // Duas instâncias elevadas disputariam a mesma sessão ETW. Sem elevação não há sessão a proteger.
        if (Environment.IsPrivilegedProcess)
            _singleInstance = new Mutex(false, @"Local\ProcessAnalyser");
        try
        {
            if (_singleInstance?.WaitOne(TimeSpan.FromSeconds(5)) == false)
            {
                MessageBox.Show("O ProcessAnalyser já está aberto.", "ProcessAnalyser");
                Shutdown(1);
                return;
            }
        }
        catch (AbandonedMutexException) { /* a instância anterior foi encerrada à força; o mutex é nosso */ }

        // Uso sem janela: ProcessAnalyser.exe --relatorio saida.txt [segundos]
        if (e.Args is ["--relatorio", var path, ..])
        {
            var seconds = e.Args.Length > 2 && int.TryParse(e.Args[2], out var s) ? Math.Clamp(s, 1, 60) : 10;
            WriteReport(path, seconds);
            Shutdown();
            return;
        }

        new MainWindow().Show();
    }

    private static void WriteReport(string path, int seconds)
    {
        ProcessDetails.RefreshServices();
        using var sampler = new Sampler();
        using var done = new ManualResetEventSlim();
        var window = new List<Snapshot>();
        sampler.Sampled += snapshot =>
        {
            if (done.IsSet)
                return;
            window.Add(snapshot);
            if (window.Count >= seconds)
                done.Set();
        };
        sampler.Start();
        done.Wait(TimeSpan.FromSeconds(seconds * 3 + 15));
        File.WriteAllText(path, Report.Build(window, sampler.Trace));
    }
}
