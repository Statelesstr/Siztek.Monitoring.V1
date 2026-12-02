using System.IO;
using System.Text.Json;
using System.Management;
using System.Net;
using System.Net.Sockets;
using System.Text;
using Siztek.Infrastructure.Collector.Configuration;
using Siztek.Infrastructure.Collector.Models;
using Siztek.Infrastructure.Collector.Monitoring;
using Siztek.Infrastructure.Collector.Security;

namespace Collector.Configurator;

// Shared by initial setup and rediscovery. Only modifies in-memory preview;
// the caller commits after explicit user confirmation.
internal static class InventoryCompletion
{
    internal static async Task<string> PrepareSummaryAsync(
        IEnumerable<string> selectedIds, Action<string> progress)
    {
        var approved = new HashSet<string>(selectedIds, StringComparer.OrdinalIgnoreCase);
        var preview = DiscoveryPreviewStore.Load();
        var store = new CredentialStore();
        var report = new StringBuilder();
        foreach (var item in preview.Items.Where(i => approved.Contains(i.DeviceId))
                     .GroupBy(i => i.Category + "|" + i.DeviceId, StringComparer.OrdinalIgnoreCase).Select(g => g.First()))
        {
            if (item.Category.Equals("Windows Server", StringComparison.OrdinalIgnoreCase))
            {
                progress($"Host IP Bilgileri güncelleniyor: {item.HostName} ({item.IPAddress})");
                var server = preview.WindowsServers.FirstOrDefault(w => w.DeviceId.Equals(item.DeviceId, StringComparison.OrdinalIgnoreCase));
                if (server != null)
                {
                    var result = await Task.Run(() => FindWindowsIps(server, store));
                    if (result.Success)
                    {
                        item.OtherIPAddresses = WindowsIpInventory.FilterAdditionalIps(result.Others.Split(',', StringSplitOptions.RemoveEmptyEntries), item.IPAddress, previewScope: true);
                        server.OtherIPAddresses = item.OtherIPAddresses;
                        item.OS = server.Os;
                        server.MonitoringStatus = "Active";
                        server.ConnectionMethod = "WMI/WinRM IP";
                        server.LastSeen = DateTimeOffset.Now;
                        item.Confidence = "Confirmed";
                        report.AppendLine($"YONTEM: {item.HostName}: {result.Method}");
                    }
                    else report.AppendLine($"UYARI: {item.HostName}: {result.Error}");
                }
            }
            report.AppendLine($"{item.Category} | {item.HostName} | {item.IPAddress} | Ek IP: {(string.IsNullOrEmpty(item.OtherIPAddresses) ? "-" : item.OtherIPAddresses)} | {item.OS}");
        }
        // Save preview only: no Reference/Delta CSV, no service activation.
        DiscoveryPreviewStore.Save(preview);
        return report.ToString();
    }

    // A candidate may initially be classified as Probable because no credentials
    // were available during the network scan. Once an authenticated inventory
    // read succeeds, promote it to Confirmed before creating the first/current
    // approved inventory CSV. Only callers which tested EVERY selected device
    // are permitted to invoke this method.
    internal static void MarkConnectionVerified(
        IReadOnlyCollection<string> validatedSelection,
        IReadOnlyDictionary<string, string>? windowsTransports = null)
    {
        var keys = new HashSet<string>(validatedSelection, StringComparer.OrdinalIgnoreCase);
        var preview = DiscoveryPreviewStore.Load();
        var matched = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var item in preview.Items)
        {
            string key = MonitoringSelectionStore.Key(item);
            if (!keys.Contains(key)) continue;
            matched.Add(key);
            item.Confidence = "Confirmed";
            if (!item.Category.Equals("Windows Server", StringComparison.OrdinalIgnoreCase)) continue;
            var server = preview.WindowsServers.FirstOrDefault(w =>
                w.DeviceId.Equals(item.DeviceId, StringComparison.OrdinalIgnoreCase));
            if (server == null)
                throw new InvalidOperationException("Verified Windows device missing from preview: " + key);
            string transport = windowsTransports != null && windowsTransports.TryGetValue(key, out var value)
                ? value : server.ConnectionMethod;
            bool isWinRm = transport.Equals("WinRM", StringComparison.OrdinalIgnoreCase);
            if (!isWinRm && !transport.Equals("WMI", StringComparison.OrdinalIgnoreCase))
                throw new InvalidOperationException("Missing actual verified WMI/WinRM transport for " + key);
            server.MonitoringStatus = "Active";
            server.ConnectionMethod = isWinRm ? "WinRM" : "WMI";
            server.WmiAccess = !isWinRm;
            server.LastSeen = DateTimeOffset.UtcNow;
            item.Protocol = server.ConnectionMethod;
        }
        if (!matched.SetEquals(keys))
            throw new InvalidOperationException("Verified device absent from discovery preview: " +
                string.Join(", ", keys.Except(matched, StringComparer.OrdinalIgnoreCase)));
        DiscoveryPreviewStore.Save(preview);
    }

    internal static async Task CommitApprovedAsync(IEnumerable<string>? proposedSelection = null)
    {
        string exe = Path.Combine(AppContext.BaseDirectory, "WorkerPayload", "Infrastructure.CollectorV1.exe");
        if (!File.Exists(exe)) exe = CollectorServiceManager.WorkerExe;
        if (!File.Exists(exe)) throw new FileNotFoundException("Inventory commit için Worker EXE bulunamadı.", exe);
        string? selectionFile = null;
        if (proposedSelection != null)
        {
            selectionFile = Path.Combine(Path.GetTempPath(), "siztek-approved-selection-" + Guid.NewGuid().ToString("N") + ".json");
            File.WriteAllText(selectionFile, JsonSerializer.Serialize(proposedSelection.ToArray()));
        }
        var start = new System.Diagnostics.ProcessStartInfo(exe)
        {
            UseShellExecute = false, CreateNoWindow = true, RedirectStandardError = true,
            RedirectStandardOutput = true, WorkingDirectory = Path.GetDirectoryName(exe)!
        };
        start.ArgumentList.Add("--commit-approved-preview");
        if (selectionFile != null) start.ArgumentList.Add(selectionFile);
        try
        {
            using var process = System.Diagnostics.Process.Start(start) ?? throw new InvalidOperationException("Inventory commit başlatılamadı.");
            var stdout = process.StandardOutput.ReadToEndAsync();
            var stderr = process.StandardError.ReadToEndAsync();
            await process.WaitForExitAsync();
            if (process.ExitCode != 0)
                throw new InvalidOperationException("Inventory CSV yazılamadı: " + await stderr + " " + await stdout);
        }
        finally { if (selectionFile != null && File.Exists(selectionFile)) File.Delete(selectionFile); }
    }

    private static (bool Success, string Others, string Error, string Method) FindWindowsIps(DiscoveredServer server, CredentialStore store)
    {
        var result = WindowsIpInventory.Discover(server, previewScope: true);
        return (result.Success, result.Others, result.Error, result.Method);
    }
}
