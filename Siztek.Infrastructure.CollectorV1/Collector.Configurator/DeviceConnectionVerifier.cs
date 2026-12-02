using Siztek.Infrastructure.Collector.Models;
using Siztek.Infrastructure.Collector.Monitoring;

namespace Collector.Configurator;

// Used by setup/rediscovery: an open port or a successful login is not enough.
// The relevant inventory endpoint must be readable using the selected identity.
internal static class DeviceConnectionVerifier
{
    public static string KindForCategory(string category)
    {
        if (category.Contains("backup", StringComparison.OrdinalIgnoreCase)) return "Backup";
        if (category.Contains("windows", StringComparison.OrdinalIgnoreCase)) return "Windows";
        if (category.Contains("vmware", StringComparison.OrdinalIgnoreCase) ||
            category.Contains("esxi", StringComparison.OrdinalIgnoreCase) ||
            category.Contains("vcenter", StringComparison.OrdinalIgnoreCase)) return "VMware";
        if (category.Contains("hardware", StringComparison.OrdinalIgnoreCase) ||
            category.Contains("redfish", StringComparison.OrdinalIgnoreCase) ||
            category.Contains("idrac", StringComparison.OrdinalIgnoreCase) ||
            category.Contains("ilo", StringComparison.OrdinalIgnoreCase)) return "Hardware";
        return "Unsupported";
    }

    public static async Task<string> CheckAsync(string kind, string ip, string user, string password,
        string method = "Auto", string? expectedHost = null)
    {
        if (string.IsNullOrWhiteSpace(ip))
            throw new InvalidOperationException("Management IP/endpoint is missing.");
        switch (kind)
        {
            case "Windows":
            {
                var result = await Task.Run(() => MainWindow.ProbeWindows(ip, user, password, method, expectedHost));
                if (!result.Success) throw new InvalidOperationException(result.Detail);
                return result.Detail;
            }
            case "Backup":
            {
                // Only Veeam has an implemented collection provider in this release.
                var server = new DiscoveredServer { HostIp = ip, HostName = ip, Fqdn = ip };
                var result = await Task.Run(() => WindowsWinRm.ProbeVeeamWithCredentials(server, user, password));
                return $"Veeam {result.Version}: {result.JobCount} jobs, {result.SessionCount} sessions read";
            }
            case "VMware": return await MainWindow.ProbeVmwareAsync(ip, user, password);
            case "Hardware": return await MainWindow.ProbeRedfishAsync(ip, user, password);
            default: throw new NotSupportedException("This device category has no monitoring provider.");
        }
    }
}
