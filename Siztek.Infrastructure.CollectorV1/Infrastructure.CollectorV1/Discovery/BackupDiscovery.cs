using System.Management;
using Siztek.Infrastructure.Collector.Models;
using Siztek.Infrastructure.Collector.Monitoring;

namespace Siztek.Infrastructure.Collector.Discovery;

public sealed class BackupDiscovery
{
    private readonly WindowsConnection _connection;
    private readonly ILogger<BackupDiscovery> _logger;
    public BackupDiscovery(WindowsConnection connection, ILogger<BackupDiscovery> logger) { _connection = connection; _logger = logger; }

    public List<DiscoveryItem> DiscoverFromWindows(IEnumerable<DiscoveredServer> servers)
    {
        var result = new List<DiscoveryItem>();
        foreach (DiscoveredServer s in servers.Where(x => !string.IsNullOrWhiteSpace(x.HostIp)))
        {
            string target = !string.IsNullOrWhiteSpace(s.Fqdn) ? s.Fqdn : s.HostIp;
            try
            {
                var store = new Siztek.Infrastructure.Collector.Security.CredentialStore();
                bool hasCredential = store.TryGetWindowsWinRm(s.HostIp, out var user, out var pass);
                ManagementScope scope = _connection.CreateConnectedScope(s.HostIp,
                    hasCredential && !Siztek.Infrastructure.Collector.Monitoring.WindowsIpInventory.IsLocalTarget(s.HostIp) ? user : null,
                    hasCredential && !Siztek.Infrastructure.Collector.Monitoring.WindowsIpInventory.IsLocalTarget(s.HostIp) ? pass : null);
                using var searcher = new ManagementObjectSearcher(scope, new ObjectQuery("SELECT Name, DisplayName, PathName, State FROM Win32_Service"));
                using ManagementObjectCollection services = searcher.Get();
                var text = new List<string>();
                foreach (ManagementObject svc in services)
                    text.Add($"{svc["Name"]} | {svc["DisplayName"]} | {svc["PathName"]}");
                string all = string.Join("\n", text);

                AddIfMatch(result, s, all, "Veeam", "Veeam Backup & Replication", "Veeam");
                AddIfMatch(result, s, all, "Commvault", "Commvault", "Commvault", "CommServe", "Galaxy");
                AddIfMatch(result, s, all, "Veritas", "NetBackup", "NetBackup", "Veritas NetBackup", "Symantec NetBackup");
                AddIfMatch(result, s, all, "Acronis", "Acronis Cyber Protect / Backup", "Acronis", "Cyber Protect", "BackupAndRecovery");
            }
            catch (Exception ex) { _logger.LogDebug(ex, "Backup discovery WMI sorgusu basarisiz: {Server}", target); }
        }
        return result;
    }

    internal async Task<List<DiscoveryItem>> DiscoverFromPortsAsync(string ip, IReadOnlyCollection<int> ports, string openPorts, DiscoveryNetwork net, CancellationToken ct)
    {
        var r = new List<DiscoveryItem>();
        if (ports.Contains(9392))
            r.Add(Item(ip, "Veeam", "Veeam Backup & Replication Candidate", "Candidate",
                "TCP/9392 management console port reachable; credential verification required",
                openPorts, "TCP/9392"));
        foreach (int port in new[] { 9398, 9399 })
        {
            if (!ports.Contains(port)) continue;
            HttpProbe p = await net.GetAsync($"https://{ip}:{port}/api/", ct);
            bool confirmed = ContainsAny(p.AllText, "Veeam", "X-RestSvcSessionId", "Enterprise Manager");
            r.Add(Item(ip, "Veeam", "Veeam Backup & Replication / Enterprise Manager", confirmed ? "Confirmed" : "Candidate", confirmed ? "Veeam REST fingerprint" : $"TCP/{port} open", openPorts, $"TCP/{port}"));
        }
        if (ports.Contains(1556))
            r.Add(Item(ip, "Veritas", "NetBackup", "Probable", ports.Contains(13724) ? "TCP/1556 PBX + TCP/13724 VNETD open" : "TCP/1556 PBX open", openPorts, "TCP/1556"));
        else if (ports.Contains(13724))
            r.Add(Item(ip, "Veritas", "NetBackup Candidate", "Candidate", "TCP/13724 VNETD open", openPorts, "TCP/13724"));
        return r;
    }

    private void AddIfMatch(List<DiscoveryItem> list, DiscoveredServer s, string all, string vendor, string product, params string[] needles)
    {
        if (!ContainsAny(all, needles)) return;
        string evidence = needles.First(n => all.Contains(n, StringComparison.OrdinalIgnoreCase));
        list.Add(new DiscoveryItem
        {
            IPAddress = s.HostIp, HostName = s.HostName, Fqdn = s.Fqdn, Category = "Backup", Vendor = vendor, Product = product,
            Protocol = "Windows Service/WMI", Confidence = "Confirmed", Evidence = $"Windows service fingerprint: {evidence}",
            CredentialRequired = true, DiscoverySource = "WindowsService"
        });
        _logger.LogInformation("Backup platformu bulundu: {Server} {Vendor} {Product}", s.HostName, vendor, product);
    }

    private static DiscoveryItem Item(string ip, string vendor, string product, string confidence, string evidence, string ports, string endpoint) => new()
    { IPAddress = ip, Category = "Backup", Vendor = vendor, Product = product, Protocol = "Network/API", Endpoint = endpoint, Confidence = confidence, Evidence = evidence, OpenPorts = ports, CredentialRequired = true, DiscoverySource = "BackupFingerprint" };
    private static bool ContainsAny(string s, params string[] values) => values.Any(v => s.Contains(v, StringComparison.OrdinalIgnoreCase));
}
