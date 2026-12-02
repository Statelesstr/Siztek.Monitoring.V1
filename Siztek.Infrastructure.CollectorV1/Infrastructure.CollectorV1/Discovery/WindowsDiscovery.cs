using System.DirectoryServices;
using System.Net;
using System.Net.Sockets;
using System.Threading;
using Siztek.Infrastructure.Collector.Configuration;
using Siztek.Infrastructure.Collector.Security;
using Siztek.Infrastructure.Collector.Models;
using Siztek.Infrastructure.Collector.Monitoring;

namespace Siztek.Infrastructure.Collector.Discovery;

public sealed class WindowsDiscovery
{
    private readonly ILogger<WindowsDiscovery> _logger;
    private readonly WindowsMonitor _monitor;

    public WindowsDiscovery(ILogger<WindowsDiscovery> logger, WindowsMonitor monitor)
    {
        _logger = logger;
        _monitor = monitor;
    }

    public List<DiscoveredServer> DiscoverWindowsServers(IReadOnlySet<string>? requestedSubnets = null)
    {
        var servers = new List<DiscoveredServer>();
        var scannedSubnets = requestedSubnets ?? DiscoveryNetwork.GetDefault24Subnets().ToHashSet(StringComparer.OrdinalIgnoreCase);
        try
        {
            using var rootDse = new DirectoryEntry("LDAP://RootDSE");
            string? defaultNamingContext = rootDse.Properties["defaultNamingContext"].Value?.ToString();
            if (string.IsNullOrWhiteSpace(defaultNamingContext))
                throw new InvalidOperationException("Active Directory defaultNamingContext okunamadi.");

            using var searchRoot = new DirectoryEntry($"LDAP://{defaultNamingContext}");
            using var searcher = new DirectorySearcher(searchRoot)
            {
                Filter = "(&(objectCategory=computer)(operatingSystem=*Server*))",
                PageSize = 1000
            };

            foreach (string p in new[] { "objectGUID", "name", "dNSHostName", "operatingSystem", "operatingSystemVersion", "servicePrincipalName" })
                searcher.PropertiesToLoad.Add(p);

            using SearchResultCollection results = searcher.FindAll();
            foreach (SearchResult result in results)
            {
                string hostName = GetString(result, "name");
                if (string.IsNullOrWhiteSpace(hostName)) continue;
                string fqdn = GetString(result, "dNSHostName");
                if (string.IsNullOrWhiteSpace(fqdn)) fqdn = hostName;
                string ip = ResolveIpv4(fqdn);

                // DeviceId must remain stable between discoveries. Never invent a new
                // GUID if Active Directory did not return the computer objectGUID.
                string? stableDeviceId = GetObjectGuid(result);
                if (stableDeviceId is null)
                {
                    _logger.LogWarning("Windows Discovery: {Host} AD objectGUID missing; skipping to avoid duplicate DeviceId.", hostName);
                    continue;
                }

                var server = new DiscoveredServer
                {
                    DeviceId = stableDeviceId,
                    HostName = hostName,
                    Fqdn = fqdn,
                    HostIp = ip,
                    DeviceType = "WindowsServer",
                    Os = GetString(result, "operatingSystem"),
                    OsVersion = GetString(result, "operatingSystemVersion"),
                    DiscoverySource = "ActiveDirectory",
                    DnsResolved = !string.IsNullOrWhiteSpace(ip),
                    WmiAccess = false,
                    MonitoringStatus = "Discovered",
                    LastSeen = DateTimeOffset.Now,
                    LastDiscovered = DateTimeOffset.Now
                };

                // A Windows Failover Cluster VCO/CNO may be an AD computer object with
                // Windows Server OS metadata, even though it is not a physical/VM node.
                // Only explicit cluster SPNs qualify. MSSQLSvc alone does NOT (SQL nodes use it too).
                if (HasVirtualClusterSpn(result))
                {
                    server.MonitoringStatus = "VirtualEndpoint";
                    _logger.LogInformation("Windows cluster virtual computer omitted from server inventory: {Host} ({IP})", fqdn, ip);
                    servers.Add(server); // Retain only in diagnostic preview for old-selection reconciliation.
                    continue;
                }

                // Pre-credential reachability: never treat AD/DNS as a live connection.
                // Check the resolved IP itself, not the hostname, to prevent mismatched endpoints.
                if (!DiscoveryNetwork.IsInScanned24Subnet(server.HostIp, scannedSubnets))
                    server.MonitoringStatus = string.IsNullOrWhiteSpace(server.HostIp)
                        ? "DnsUnavailable" : "OutsideScanScope";
                else if (!IsTcpReachable(server.HostIp, 135) &&
                         !IsTcpReachable(server.HostIp, 5985) &&
                         !IsTcpReachable(server.HostIp, 5986))
                    server.MonitoringStatus = "ManagementUnavailable";
                else
                {
                    // Discovery preview must remain credential-free. Enrichment occurs after selection.
                    server.MonitoringStatus = "ServiceReachable";
                }
                // For previously approved candidates, an already stored credential can
                // prove whether this IP belongs to a different real Windows computer.
                // Never prompt, save credentials or modify the monitoring selection here.
                // This is deliberately limited to approved aliases to avoid adding WMI
                // timeouts across all 200+ AD candidates in a credential-free scan.
                if (server.MonitoringStatus == "ServiceReachable" &&
                    MonitoringSelectionStore.IsSelected(server) &&
                    new CredentialStore().TryGetWindowsWinRm(server.HostIp, out _, out _))
                {
                    _monitor.EnrichInventory(server);
                }
                server.LastDiscovered = DateTimeOffset.Now;
                servers.Add(server);
            }

            _logger.LogInformation("Windows Discovery tamamlandi. {Count} Windows Server bulundu.", servers.Count);
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Windows/Active Directory Discovery basarisiz oldu.");
        }

        var unique = WindowsInventoryIdentity.CollapseObserved(servers);
        // A DAG/cluster name can resolve to the address of a real member node.
        // A TCP port probe cannot identify the actual Windows computer. When two AD
        // computer identities share one IP, neither may be marked verified from DNS/TCP.
        foreach (var group in unique.Where(s => s.MonitoringStatus != "VirtualEndpoint" &&
                                                  !string.IsNullOrWhiteSpace(s.HostIp))
                     .GroupBy(s => s.HostIp, StringComparer.OrdinalIgnoreCase))
        {
            if (group.Select(s => s.Fqdn).Distinct(StringComparer.OrdinalIgnoreCase).Count() < 2) continue;
            foreach (var candidate in group)
            {
                candidate.MonitoringStatus = "IdentityConflict";
                candidate.WmiAccess = false;
                candidate.ConnectionMethod = "";
                _logger.LogWarning("Windows Discovery identity collision on {IP}: {Fqdn} / DeviceId={DeviceId}; authenticated verification required.",
                    candidate.HostIp, candidate.Fqdn, candidate.DeviceId);
            }
        }
        return unique.OrderBy(s => s.HostName, StringComparer.OrdinalIgnoreCase).ToList();
    }

    private static bool HasVirtualClusterSpn(SearchResult result)
    {
        if (!result.Properties.Contains("servicePrincipalName")) return false;
        foreach (object value in result.Properties["servicePrincipalName"])
        {
            string spn = value?.ToString() ?? "";
            if (spn.StartsWith("MSClusterVirtualServer/", StringComparison.OrdinalIgnoreCase) ||
                spn.StartsWith("MSClusterMgmtAPI/", StringComparison.OrdinalIgnoreCase))
                return true;
        }
        return false;
    }

    private static bool IsTcpReachable(string ip, int port)
    {
        try
        {
            using var tcp = new TcpClient();
            var task = tcp.ConnectAsync(ip, port);
            return task.Wait(TimeSpan.FromMilliseconds(600)) && tcp.Connected;
        }
        catch { return false; }
    }

    public static DiscoveryItem ToDiscoveryItem(DiscoveredServer s) => new()
    {
        DeviceId = s.DeviceId,
        IPAddress = s.HostIp,
        HostName = s.HostName,
        Fqdn = s.Fqdn,
        Category = "Windows Server",
        Vendor = "Microsoft",
        Product = s.Os,
        OS = s.Os,
        Version = s.OsVersion,
        Protocol = s.ConnectionMethod == "WinRM" ? "WinRM" : s.WmiAccess ? "WMI" : "Active Directory",
        Confidence = s.MonitoringStatus == "Active" ? "Confirmed" :
            s.MonitoringStatus == "ServiceReachable" ? "Probable" : "Candidate",
        Evidence = s.MonitoringStatus == "IdentityConflict"
            ? "Aynı IP birden çok AD bilgisayar kimliğine çözülüyor; WMI/WinRM kimlik doğrulaması zorunlu"
            : s.MonitoringStatus == "OutsideScanScope"
            ? "Tarama ağı dışında – Erişim doğrulanamadı; Active Directory Windows Server object"
            : string.IsNullOrWhiteSpace(s.HostIp)
                ? "IP kaydı yok; Active Directory Windows Server object"
                : s.MonitoringStatus == "ServiceReachable" ? "Yönetim portu erişilebilir; kimlik doğrulaması bekleniyor"
                : s.MonitoringStatus == "ManagementUnavailable" ? "Yönetim servisine bağlantı kurulamadı; yalnızca AD kaydı"
                : s.ConnectionMethod == "WinRM" ? "AD object + WinRM inventory access"
                : s.WmiAccess ? "AD object + WMI inventory access" : "Active Directory Windows Server object",
        CredentialRequired = false,
        DiscoverySource = s.ConnectionMethod == "WinRM" ? "ActiveDirectory+WinRM" : s.WmiAccess ? "ActiveDirectory+WMI" : "ActiveDirectory",
        DiscoveredAt = DateTimeOffset.Now
    };

    private static string GetString(SearchResult result, string propertyName) =>
        result.Properties.Contains(propertyName) && result.Properties[propertyName].Count > 0
            ? result.Properties[propertyName][0]?.ToString() ?? string.Empty
            : string.Empty;

    private static string? GetObjectGuid(SearchResult result)
    {
        if (result.Properties.Contains("objectGUID") && result.Properties["objectGUID"].Count > 0 &&
            result.Properties["objectGUID"][0] is byte[] bytes && bytes.Length == 16)
        {
            Guid id = new Guid(bytes);
            return id == Guid.Empty ? null : id.ToString("D");
        }
        return null;
    }

    private static string ResolveIpv4(string host)
    {
        try
        {
            return Dns.GetHostAddresses(host)
                .FirstOrDefault(a => a.AddressFamily == AddressFamily.InterNetwork && !IPAddress.IsLoopback(a))?.ToString() ?? string.Empty;
        }
        catch { return string.Empty; }
    }
}
