using System.Diagnostics;
using System.IO;
using System.Security.Principal;

namespace Collector.Configurator;

/// <summary>Publishes the Worker to Program Files, registers the Windows service and starts it.</summary>
internal static class CollectorServiceManager
{
    internal const string Name = "SiztekInfrastructureCollector";
    internal static readonly string InstallDirectory = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "Siztek", "InfrastructureCollector");
    internal static readonly string WorkerExe = Path.Combine(InstallDirectory, "Infrastructure.CollectorV1.exe");
    private static readonly TimeSpan OperationTimeout = TimeSpan.FromSeconds(60);

    internal static async Task EnsureInstalledAndStartAsync()
    {
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException("Windows Service yalnızca Windows'ta kurulabilir.");
        if (!new WindowsPrincipal(WindowsIdentity.GetCurrent()).IsInRole(WindowsBuiltInRole.Administrator))
            throw new UnauthorizedAccessException("Servis kurulumu için Configurator'ı Yönetici olarak açın (UAC onayı gerekir).");

        // Windows Server Desktop Experience only (2019 / 2022 / 2025).
        using (var os = new System.Management.ManagementObjectSearcher("SELECT Caption, ProductType FROM Win32_OperatingSystem"))
        {
            var systems = os.Get().Cast<System.Management.ManagementObject>().ToArray();
            if (systems.Length != 1 || Convert.ToInt32(systems[0]["ProductType"]) == 1)
                throw new PlatformNotSupportedException("Collector yalnızca Windows Server 2019/2022/2025 üzerinde kurulabilir.");
            var caption = Convert.ToString(systems[0]["Caption"]) ?? "";
            if (!new[] { "2019", "2022", "2025" }.Any(caption.Contains))
                throw new PlatformNotSupportedException("Desteklenmeyen Windows Server sürümü: " + caption);
        }

        bool installed = await ServiceExistsAsync();
        if (!installed)
        {
            await EnsureWorkerPublishedAsync();
            // Do not create a service pointing to an absent or Debug executable.
            if (!File.Exists(WorkerExe)) throw new FileNotFoundException("Yayımlanan Worker EXE bulunamadı.", WorkerExe);
            await RunScAsync("create", Name, "binPath=", "\"" + WorkerExe + "\"", "start=", "auto", "DisplayName=", "Siztek Infrastructure Collector");
            try { await RunScAsync("description", Name, "Siztek Infrastructure Collector Worker"); }
            catch { /* optional metadata; service itself is already registered */ }
        }
        else
        {
            // Existing service must not silently point at another executable.
            var info = await RunProcessAsync("sc.exe", new[] { "qc", Name });
            if (info.ExitCode != 0 || !info.Output.Contains(WorkerExe, StringComparison.OrdinalIgnoreCase))
                throw new InvalidOperationException("Mevcut Collector servisi farklı bir dosyaya işaret ediyor. Otomatik üzerine yazılmadı. Servis yolunu kontrol edin: " + info.Output);
        }

        if (await ServiceIsRunningAsync()) return;
        await RunScAsync("start", Name);
        var deadline = DateTime.UtcNow.Add(OperationTimeout);
        while (DateTime.UtcNow < deadline)
        {
            if (await ServiceIsRunningAsync()) return;
            await Task.Delay(1000);
        }
        throw new TimeoutException("Collector servisi 60 saniye içinde Running durumuna geçmedi. Windows Event Log'u kontrol edin.");
    }

    internal static async Task EnsureWorkerPublishedAsync()
    {
        // For an existing installation never overwrite running binaries here.
        // Fresh installations must use the payload bundled with the installer.
        if (File.Exists(WorkerExe)) return;

        // Release deployment can ship a pre-published Worker alongside Configurator.
        string bundled = Path.Combine(AppContext.BaseDirectory, "WorkerPayload", "Infrastructure.CollectorV1.exe");
        if (File.Exists(bundled))
        {
            CopyPayload(Path.GetDirectoryName(bundled)!);
            return;
        }

        // Developer scenario: find the Worker project and publish automatically.
        string? project = FindWorkerProject();
        if (project is null)
            throw new FileNotFoundException("Worker kurulum dosyaları bulunamadı. Kaynak proje klasöründen çalıştırın veya Configurator ile birlikte WorkerPayload yayınını dağıtın.");

        string staging = Path.Combine(Path.GetTempPath(), "SiztekCollectorPublish-" + Guid.NewGuid().ToString("N"));
        try
        {
            Directory.CreateDirectory(staging);
            var publish = await RunProcessAsync("dotnet", new[] { "publish", project, "-c", "Release", "-o", staging, "--self-contained", "false", "--nologo" }, TimeSpan.FromMinutes(5));
            if (publish.ExitCode != 0)
                throw new InvalidOperationException("Collector Worker otomatik publish başarısız: " + publish.Output);
            if (!File.Exists(Path.Combine(staging, "Infrastructure.CollectorV1.exe")))
                throw new FileNotFoundException("Publish tamamlandı fakat Worker EXE oluşmadı.");
            CopyPayload(staging);
        }
        catch (System.ComponentModel.Win32Exception ex)
        {
            throw new InvalidOperationException("Worker otomatik yayımlanamadı: .NET 10 SDK bulunamadı. SDK kurun veya WorkerPayload ile paketleyin.", ex);
        }
        finally
        {
            try { if (Directory.Exists(staging)) Directory.Delete(staging, true); } catch { }
        }
    }

    private static void CopyPayload(string source)
    {
        Directory.CreateDirectory(InstallDirectory);
        foreach (string file in Directory.EnumerateFiles(source, "*", SearchOption.AllDirectories))
        {
            string relative = Path.GetRelativePath(source, file);
            string destination = Path.Combine(InstallDirectory, relative);
            Directory.CreateDirectory(Path.GetDirectoryName(destination)!);
            File.Copy(file, destination, overwrite: true);
        }
    }

    private static string? FindWorkerProject()
    {
        var directory = new DirectoryInfo(AppContext.BaseDirectory);
        for (int i = 0; directory != null && i < 12; i++, directory = directory.Parent)
        {
            string candidate = Path.Combine(directory.FullName, "Infrastructure.CollectorV1", "Infrastructure.CollectorV1.csproj");
            if (File.Exists(candidate)) return candidate;
        }
        return null;
    }

    internal static async Task<string> GetStatusAsync()
    {
        var result = await RunProcessAsync("sc.exe", new[] { "query", Name });
        if (result.ExitCode != 0) return result.Output.Contains("1060") ? "Not installed" : "Unknown";
        if (result.Output.Contains("RUNNING", StringComparison.OrdinalIgnoreCase)) return "Running";
        if (result.Output.Contains("STOPPED", StringComparison.OrdinalIgnoreCase)) return "Stopped";
        return "Transitioning";
    }

    internal static async Task ControlAsync(string command)
    {
        if (command != "start" && command != "stop" && command != "restart") throw new ArgumentException("Unsupported service command.");
        if (!new WindowsPrincipal(WindowsIdentity.GetCurrent()).IsInRole(WindowsBuiltInRole.Administrator))
            throw new UnauthorizedAccessException("Run Configurator as administrator.");
        if (command == "restart")
        {
            if (await ServiceIsRunningAsync()) await RunScAsync("stop", Name);
            for (int i = 0; i < 30 && await ServiceIsRunningAsync(); i++) await Task.Delay(1000);
            if (await ServiceIsRunningAsync()) throw new TimeoutException("Service did not stop.");
            await RunScAsync("start", Name);
        }
        else await RunScAsync(command, Name);
    }

    private static async Task<bool> ServiceExistsAsync()
    {
        var result = await RunProcessAsync("sc.exe", new[] { "query", Name });
        if (result.ExitCode == 0) return true;
        if (result.Output.Contains("1060", StringComparison.Ordinal)) return false;
        throw new InvalidOperationException("Servis sorgusu başarısız: " + result.Output);
    }

    private static async Task<bool> ServiceIsRunningAsync()
    {
        var result = await RunProcessAsync("sc.exe", new[] { "query", Name });
        return result.ExitCode == 0 && result.Output.Contains("RUNNING", StringComparison.OrdinalIgnoreCase);
    }

    private static async Task RunScAsync(params string[] arguments)
    {
        var result = await RunProcessAsync("sc.exe", arguments);
        if (result.ExitCode != 0 && !(arguments[0] == "start" && result.Output.Contains("1056")))
            throw new InvalidOperationException("Windows Service işlemi başarısız: " + result.Output);
    }

    private static async Task<(int ExitCode, string Output)> RunProcessAsync(string executable, string[] args, TimeSpan? timeout = null)
    {
        using var process = new Process();
        process.StartInfo = new ProcessStartInfo(executable)
        {
            UseShellExecute = false, CreateNoWindow = true,
            RedirectStandardOutput = true, RedirectStandardError = true
        };
        foreach (string arg in args) process.StartInfo.ArgumentList.Add(arg);
        if (!process.Start()) throw new InvalidOperationException(executable + " başlatılamadı.");
        Task<string> stdout = process.StandardOutput.ReadToEndAsync();
        Task<string> stderr = process.StandardError.ReadToEndAsync();
        using var cts = new CancellationTokenSource(timeout ?? OperationTimeout);
        try { await process.WaitForExitAsync(cts.Token); }
        catch (OperationCanceledException)
        {
            try { process.Kill(entireProcessTree: true); } catch { }
            throw new TimeoutException(executable + " işlemi zaman aşımına uğradı.");
        }
        return (process.ExitCode, ((await stdout) + Environment.NewLine + (await stderr)).Trim());
    }
}
