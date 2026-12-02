using System.DirectoryServices;
using System.Net;
using System.Net.Sockets;
using Siztek.Infrastructure.Collector.Models;

namespace Siztek.Infrastructure.Collector.Discovery;

public sealed class ActiveDirectoryDiscovery
{
    private readonly ILogger<ActiveDirectoryDiscovery> _logger;

    public ActiveDirectoryDiscovery(ILogger<ActiveDirectoryDiscovery> logger)
    {
        _logger = logger;
    }

    public List<DiscoveredServer> DiscoverWindowsServers()
    {
        var servers = new List<DiscoveredServer>();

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

            searcher.PropertiesToLoad.Add("objectGUID");
            searcher.PropertiesToLoad.Add("name");
            searcher.PropertiesToLoad.Add("dNSHostName");
            searcher.PropertiesToLoad.Add("operatingSystem");
            searcher.PropertiesToLoad.Add("operatingSystemVersion");

            using SearchResultCollection results = searcher.FindAll();

            foreach (SearchResult result in results)
            {
                string hostName = GetString(result, "name");
                string fqdn = GetString(result, "dNSHostName");
                string os = GetString(result, "operatingSystem");
                string osVersion = GetString(result, "operatingSystemVersion");
                string deviceId = GetObjectGuid(result);

                if (string.IsNullOrWhiteSpace(hostName))
                    continue;

                if (string.IsNullOrWhiteSpace(fqdn))
                    fqdn = hostName;

                string hostIp = ResolveIpv4(fqdn);

                servers.Add(new DiscoveredServer
                {
                    DeviceId = deviceId,
                    HostName = hostName,
                    Fqdn = fqdn,
                    HostIp = hostIp,
                    DeviceType = "WindowsServer",
                    Os = os,
                    OsVersion = osVersion,
                    DiscoverySource = "ActiveDirectory",
                    DnsResolved = !string.IsNullOrWhiteSpace(hostIp),
                    WmiAccess = false,
                    MonitoringStatus = "Discovered",
                    LastSeen = DateTimeOffset.Now,
                    LastDiscovered = DateTimeOffset.Now
                });
            }

            _logger.LogInformation("AD Discovery tamamlandi. {Count} Windows Server bulundu.", servers.Count);
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Active Directory Discovery basarisiz oldu.");
        }

        return servers
            .OrderBy(s => s.HostName, StringComparer.OrdinalIgnoreCase)
            .ToList();
    }

    private static string GetString(SearchResult result, string propertyName)
    {
        if (!result.Properties.Contains(propertyName) || result.Properties[propertyName].Count == 0)
            return string.Empty;

        return result.Properties[propertyName][0]?.ToString() ?? string.Empty;
    }

    private static string GetObjectGuid(SearchResult result)
    {
        if (result.Properties.Contains("objectGUID") &&
            result.Properties["objectGUID"].Count > 0 &&
            result.Properties["objectGUID"][0] is byte[] bytes)
        {
            return new Guid(bytes).ToString("D");
        }

        // AD objectGUID normalde her zaman vardir. Bu fallback sadece bozuk/eksik kayit icindir.
        return string.Empty;
    }

    private static string ResolveIpv4(string host)
    {
        try
        {
            return Dns.GetHostAddresses(host)
                .FirstOrDefault(a => a.AddressFamily == AddressFamily.InterNetwork && !IPAddress.IsLoopback(a))
                ?.ToString() ?? string.Empty;
        }
        catch
        {
            return string.Empty;
        }
    }
}
