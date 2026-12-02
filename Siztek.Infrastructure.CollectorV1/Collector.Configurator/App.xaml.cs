using System.IO;
using System.Windows;
using System.Windows.Threading;

namespace Collector.Configurator;

public partial class App : Application
{
    private static readonly string LogPath = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
        "Siztek", "Collector", "Logs", "configurator-errors.log");

    public App()
    {
        DispatcherUnhandledException += OnDispatcherException;
        AppDomain.CurrentDomain.UnhandledException += (_, e) => Log("Fatal AppDomain", e.ExceptionObject as Exception);
        TaskScheduler.UnobservedTaskException += (_, e) =>
        {
            Log("Unobserved Task", e.Exception);
            e.SetObserved();
        };
    }

    protected override void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);
        // Only a completed, approved installation opens maintenance mode.
        var config = Siztek.Infrastructure.Collector.Configuration.CollectorConfigStore.Load();
        var selectionPath = Path.Combine(Siztek.Infrastructure.Collector.Configuration.CollectorConfigStore.ConfigDirectory, "monitoring-selection.json");
        bool approved = false;
        try
        {
            if (File.Exists(selectionPath))
            {
                using var doc = System.Text.Json.JsonDocument.Parse(File.ReadAllText(selectionPath));
                approved = doc.RootElement.TryGetProperty("Approved", out var flag) && flag.GetBoolean();
            }
        }
        catch { /* malformed state: keep original installer wizard */ }
        Window window = config != null && approved ? new MaintenanceWindow() : new MainWindow();
        MainWindow = window;
        window.Show();
    }

    private static void Log(string context, Exception? exception)
    {
        try
        {
            Directory.CreateDirectory(Path.GetDirectoryName(LogPath)!);
            File.AppendAllText(LogPath, $"[{DateTimeOffset.Now:O}] {context}: {exception?.GetType().Name}: {exception?.Message}{Environment.NewLine}");
        }
        catch { /* logging failure must not cascade */ }
    }

    private void OnDispatcherException(object sender, DispatcherUnhandledExceptionEventArgs e)
    {
        Log("UI", e.Exception);
        MessageBox.Show("İşlem sırasında beklenmeyen bir hata oluştu. İşlem güvenli şekilde durduruldu. " +
            "Lütfen tekrar deneyin veya destek ekibine başvurun.\n\n" + e.Exception.Message,
            "Siztek Collector - İşlem hatası", MessageBoxButton.OK, MessageBoxImage.Error);
        // Recoverable UI exceptions can be handled here. Fatal CLR/process errors cannot be safely resumed.
        e.Handled = true;
    }
}
