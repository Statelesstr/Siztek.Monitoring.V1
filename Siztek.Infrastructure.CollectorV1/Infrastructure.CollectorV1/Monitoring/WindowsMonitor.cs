using Siztek.Infrastructure.Collector.Storage;
using System.Globalization;
using System.Management;
using System.Net;
using System.Net.Sockets;
using Siztek.Infrastructure.Collector.Models;

namespace Siztek.Infrastructure.Collector.Monitoring;

public sealed class WindowsMonitor
{
    private readonly WindowsConnection _connection;
    private readonly ILogger<WindowsMonitor> _logger;
    private readonly WindowsWinRm _winrm;

    public WindowsMonitor(WindowsConnection connection, WindowsWinRm winrm, ILogger<WindowsMonitor> logger)
    {
        _connection = connection;
        _winrm = winrm;
        _logger = logger;
    }

    public ServerSnapshot Collect(DiscoveredServer server, bool collectEvents, EventWindow? window = null)
    {
        string target = !string.IsNullOrWhiteSpace(server.HostIp) ? server.HostIp : server.Fqdn;
        var store = new Siztek.Infrastructure.Collector.Security.CredentialStore();
        bool hasCredentials = store.TryGetWindowsWinRm(server.HostIp, out string username, out string password);
        store.TryGetWindowsMethod(server.HostIp, out string configuredMethod);
        if (configuredMethod == "WinRM")
        {
            var result = _winrm.Collect(server, collectEvents, window);
            WindowsIdentityGuard.RequireExpectedHost(server, result.Identity.HostName, result.Identity.Fqdn);
            server.ConnectionMethod = "WinRM";
            return result;
        }
        ManagementScope scope;
        try
        {
            scope = _connection.CreateConnectedScope(target,
                hasCredentials && !WindowsIpInventory.IsLocalTarget(target) ? username : null,
                hasCredentials && !WindowsIpInventory.IsLocalTarget(target) ? password : null);
            server.ConnectionMethod = "WMI";
        }
        catch (Exception wmiError)
        {
            if (configuredMethod == "WMI")
                throw new InvalidOperationException("WMI-only collection failed: " + wmiError.GetBaseException().Message, wmiError);
            try
            {
                var snapshot = _winrm.Collect(server, collectEvents, window);
                WindowsIdentityGuard.RequireExpectedHost(server, snapshot.Identity.HostName, snapshot.Identity.Fqdn);
                server.ConnectionMethod = "WinRM";
                return snapshot;
            }
            catch (Exception winrmError)
            {
                throw new InvalidOperationException($"WMI: {wmiError.GetBaseException().Message}; WinRM: {winrmError.GetBaseException().Message}");
            }
        }

        HostIdentity identity = CollectHostIdentity(scope, server);
        WindowsIdentityGuard.RequireExpectedHost(server, identity.HostName, identity.Fqdn);
        OsSnapshot os = CollectOperatingSystem(scope);
        CpuSnapshot cpu = CollectCpu(scope);
        Dictionary<string, string> services = CollectServices(scope);
        List<DiskSnapshot> disks = CollectDisks(scope);
        List<CollectedEvent> events = collectEvents ? CollectRecentEvents(scope, identity, window) : new();

        return new ServerSnapshot
        {
            Identity = identity,
            Os = os,
            Cpu = cpu,
            Services = services,
            Disks = disks,
            Events = events
        };
    }

    public void EnrichInventory(DiscoveredServer server)
    {
        // Discovery sirasinda DNS cozumlenemeyen bir AD objesine WMI/RPC denemesi yapmayiz.
        // Boylece eski/stale AD kayitlarinda gereksiz RPC timeout beklemeyiz ve durum dogru siniflanir.
        if (!server.DnsResolved || string.IsNullOrWhiteSpace(server.HostIp))
        {
            server.DnsResolved = false;
            server.WmiAccess = false;
            server.MonitoringStatus = "DnsUnavailable";
            server.LastSeen = DateTimeOffset.Now;
            _logger.LogWarning("{Server} DNS cozumlenemedi. WMI testi atlandi.", server.Fqdn);
            return;
        }

        string target = server.HostIp;

        var credentialStore = new Siztek.Infrastructure.Collector.Security.CredentialStore();
        credentialStore.TryGetWindowsMethod(server.HostIp, out string method);
        try
        {
            if (method == "WinRM") throw new InvalidOperationException("WinRM selected by configuration");
            bool hasCredential = credentialStore.TryGetWindowsWinRm(server.HostIp, out string user, out string pass);
            ManagementScope scope = _connection.CreateConnectedScope(target,
                hasCredential && !WindowsIpInventory.IsLocalTarget(target) ? user : null,
                hasCredential && !WindowsIpInventory.IsLocalTarget(target) ? pass : null);
            HostIdentity identity = CollectHostIdentity(scope, server);
            WindowsIdentityGuard.RequireExpectedHost(server, identity.HostName, identity.Fqdn);
            OsSnapshot os = CollectOperatingSystem(scope);

            server.HostName = identity.HostName;
            server.Fqdn = identity.Fqdn;
            // Keep the IP actually used for the successful connection.
            // Remote NIC enumeration may return an unrelated secondary interface.
            server.HostIp = target;
            server.OtherIPAddresses = ReadAdditionalIps(scope, target);
            server.DnsResolved = true;
            server.Os = os.Os;
            server.OsVersion = os.Version;
            server.WmiAccess = true;
            server.ConnectionMethod = "WMI";
            server.MonitoringStatus = "Active";
            server.LastSeen = DateTimeOffset.Now;
        }
        catch (Exception ex)
        {
            // Authenticated WMI answered with a DIFFERENT real computer identity.
            // This is a virtual/cluster alias or a wrong DNS target, not a failed password.
            // Do not retry it as a physical Windows host or publish metrics under its AD GUID.
            if (ex.GetBaseException() is System.IO.InvalidDataException)
            {
                server.WmiAccess = false;
                server.ConnectionMethod = "";
                server.MonitoringStatus = "VirtualEndpoint";
                _logger.LogWarning(ex, "Windows virtual/alias endpoint excluded: {Host} via {IP}", server.Fqdn, server.HostIp);
                return;
            }
            // DNS/IP var ama WMI/RPC baglantisi veya yetkisi yok.
            server.WmiAccess = false;
            if (method == "WMI")
            {
                server.ConnectionMethod = "";
                server.MonitoringStatus = "WmiUnavailable";
                _logger.LogWarning(ex, "{Server}: WMI-only discovery failed", server.Fqdn);
                return;
            }
            try
            {
                var info = _winrm.Probe(server);
                WindowsIdentityGuard.RequireExpectedHost(server, info.HostName, info.Fqdn);
                server.HostName = info.HostName;
                server.Fqdn = info.Fqdn;
                // Preserve the prevalidated endpoint; remote adapter order is not reliable.
                server.HostIp = target;
                server.Os = info.Os;
                server.OsVersion = info.Version;
                server.ConnectionMethod = "WinRM";
                try { server.OtherIPAddresses = WindowsWinRm.ReadAdditionalIps(server); }
                catch (Exception ipEx)
                {
                    _logger.LogWarning(ipEx, "{Server}: WinRM additional IP lookup failed; previous IPs retained", server.Fqdn);
                }
                server.MonitoringStatus = "Active";
                server.LastSeen = DateTimeOffset.Now;
                _logger.LogInformation("{Server}: WMI failed ({WmiError}), WinRM/Kerberos OK", server.Fqdn, ex.Message);
            }
            catch (Exception winrmError)
            {
                server.ConnectionMethod = "";
                server.MonitoringStatus = winrmError.GetBaseException() is System.IO.InvalidDataException
                    ? "VirtualEndpoint" : "WmiUnavailable";
                server.LastSeen = DateTimeOffset.Now;
                _logger.LogWarning("{Server}: WMI failed: {WmiError}; WinRM failed: {WinRmError}",
                    server.Fqdn, ex.Message, winrmError.Message);
            }
        }
    }

    // IPs are read from the authenticated host, never inferred from the DNS A record.
    // Skip link-local/APIPA and loopback addresses; keep the tested endpoint as primary.
    private static string ReadAdditionalIps(ManagementScope scope, string primary)
        => WindowsIpInventory.ReadAdditionalIps(scope, primary);

    private static HostIdentity CollectHostIdentity(ManagementScope scope, DiscoveredServer discovered)
    {
        string hostName = discovered.HostName;
        string domain = string.Empty;

        using (var searcher = new ManagementObjectSearcher(
                   scope,
                   new ObjectQuery("SELECT Name, DNSHostName, Domain FROM Win32_ComputerSystem")))
        {
            foreach (ManagementObject item in searcher.Get())
            {
                hostName = item["DNSHostName"]?.ToString()
                           ?? item["Name"]?.ToString()
                           ?? discovered.HostName;
                domain = item["Domain"]?.ToString() ?? string.Empty;
                break;
            }
        }

        string fqdn = !string.IsNullOrWhiteSpace(domain) &&
                      !domain.Equals("WORKGROUP", StringComparison.OrdinalIgnoreCase) &&
                      !hostName.EndsWith("." + domain, StringComparison.OrdinalIgnoreCase)
            ? $"{hostName}.{domain}"
            : (!string.IsNullOrWhiteSpace(discovered.Fqdn) ? discovered.Fqdn : hostName);

        string hostIp = GetRemoteIpv4(scope);
        if (string.IsNullOrWhiteSpace(hostIp))
            hostIp = ResolveIpv4(fqdn);

        return new HostIdentity
        {
            DeviceId = discovered.DeviceId,
            DeviceType = "WindowsServer",
            HostName = hostName,
            Fqdn = fqdn,
            HostIp = hostIp
        };
    }

    private static string GetRemoteIpv4(ManagementScope scope)
    {
        using var searcher = new ManagementObjectSearcher(
            scope,
            new ObjectQuery("SELECT IPAddress FROM Win32_NetworkAdapterConfiguration WHERE IPEnabled = TRUE"));

        foreach (ManagementObject item in searcher.Get())
        {
            if (item["IPAddress"] is not string[] addresses)
                continue;

            string? ipv4 = addresses.FirstOrDefault(ip =>
                IPAddress.TryParse(ip, out IPAddress? parsed) &&
                parsed.AddressFamily == AddressFamily.InterNetwork &&
                !IPAddress.IsLoopback(parsed));

            if (!string.IsNullOrWhiteSpace(ipv4))
                return ipv4;
        }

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

    private static OsSnapshot CollectOperatingSystem(ManagementScope scope)
    {
        var snapshot = new OsSnapshot();
        using var searcher = new ManagementObjectSearcher(
            scope,
            new ObjectQuery("SELECT Caption, Version, LastBootUpTime, TotalVisibleMemorySize, FreePhysicalMemory FROM Win32_OperatingSystem"));

        foreach (ManagementObject item in searcher.Get())
        {
            snapshot.Os = item["Caption"]?.ToString() ?? "Unknown";
            snapshot.Version = item["Version"]?.ToString() ?? "Unknown";

            ulong totalKb = Convert.ToUInt64(item["TotalVisibleMemorySize"] ?? 0UL, CultureInfo.InvariantCulture);
            ulong freeKb = Convert.ToUInt64(item["FreePhysicalMemory"] ?? 0UL, CultureInfo.InvariantCulture);

            snapshot.TotalGb = Math.Round(totalKb / 1024d / 1024d, 2);
            snapshot.FreeGb = Math.Round(freeKb / 1024d / 1024d, 2);
            snapshot.UsedGb = Math.Round(snapshot.TotalGb - snapshot.FreeGb, 2);
            snapshot.UsedPercent = snapshot.TotalGb > 0
                ? Math.Round(snapshot.UsedGb / snapshot.TotalGb * 100, 1)
                : 0;

            string rawBoot = item["LastBootUpTime"]?.ToString() ?? string.Empty;
            if (!string.IsNullOrWhiteSpace(rawBoot))
            {
                snapshot.LastBoot = ManagementDateTimeConverter.ToDateTime(rawBoot);
                snapshot.UptimeHours = Math.Round((DateTime.Now - snapshot.LastBoot).TotalHours, 1);
            }

            break;
        }

        return snapshot;
    }

    private static CpuSnapshot CollectCpu(ManagementScope scope)
    {
        var snapshot = new CpuSnapshot();
        using var searcher = new ManagementObjectSearcher(
            scope,
            new ObjectQuery("SELECT Name, NumberOfCores, NumberOfLogicalProcessors, LoadPercentage FROM Win32_Processor"));

        var loads = new List<double>();
        foreach (ManagementObject item in searcher.Get())
        {
            if (snapshot.Name == "Unknown")
                snapshot.Name = item["Name"]?.ToString()?.Trim() ?? "Unknown";

            snapshot.Cores += Convert.ToInt32(item["NumberOfCores"] ?? 0, CultureInfo.InvariantCulture);
            snapshot.LogicalProcessors += Convert.ToInt32(item["NumberOfLogicalProcessors"] ?? 0, CultureInfo.InvariantCulture);

            if (item["LoadPercentage"] is not null)
                loads.Add(Convert.ToDouble(item["LoadPercentage"], CultureInfo.InvariantCulture));
        }

        snapshot.UsagePercent = loads.Count > 0 ? Math.Round(loads.Average(), 1) : 0;
        return snapshot;
    }

    private static Dictionary<string, string> CollectServices(ManagementScope scope)
    {
        var wanted = new[] { "Winmgmt", "EventLog", "LanmanServer" };
        var result = wanted.ToDictionary(x => x, _ => "NotFound", StringComparer.OrdinalIgnoreCase);

        foreach (string serviceName in wanted)
        {
            using var searcher = new ManagementObjectSearcher(
                scope,
                new ObjectQuery($"SELECT Name, State, StartMode FROM Win32_Service WHERE Name='{serviceName}'"));

            foreach (ManagementObject item in searcher.Get())
            {
                string state = item["State"]?.ToString() ?? "Unknown";
                string startMode = item["StartMode"]?.ToString() ?? "Unknown";
                result[serviceName] = $"{state}/{startMode}";
                break;
            }
        }

        return result;
    }

    private static List<DiskSnapshot> CollectDisks(ManagementScope scope)
    {
        var disks = new List<DiskSnapshot>();
        using var searcher = new ManagementObjectSearcher(
            scope,
            new ObjectQuery("SELECT DeviceID, Size, FreeSpace FROM Win32_LogicalDisk WHERE DriveType=3"));

        foreach (ManagementObject item in searcher.Get())
        {
            double size = Convert.ToDouble(item["Size"] ?? 0d, CultureInfo.InvariantCulture);
            double free = Convert.ToDouble(item["FreeSpace"] ?? 0d, CultureInfo.InvariantCulture);
            double used = Math.Max(0, size - free);

            disks.Add(new DiskSnapshot
            {
                Drive = item["DeviceID"]?.ToString() ?? string.Empty,
                SizeGb = Math.Round(size / 1024d / 1024d / 1024d, 2),
                FreeGb = Math.Round(free / 1024d / 1024d / 1024d, 2),
                UsedGb = Math.Round(used / 1024d / 1024d / 1024d, 2),
                UsedPercent = size > 0 ? Math.Round(used / size * 100, 1) : 0
            });
        }

        return disks;
    }

    private List<CollectedEvent> CollectRecentEvents(ManagementScope scope, HostIdentity identity, EventWindow? window)
    {
        var events = new List<CollectedEvent>();
        DateTime since = window?.Start.LocalDateTime ?? DateTime.Now.AddDays(-1);
        DateTime until = window?.End.LocalDateTime ?? DateTime.Now;
        events.AddRange(CollectEventLog(scope, identity, "System", since, until));
        events.AddRange(CollectEventLog(scope, identity, "Application", since, until));
        return events;
    }

    private List<CollectedEvent> CollectEventLog(
        ManagementScope scope,
        HostIdentity identity,
        string logName,
        DateTime since, DateTime until)
    {
        var events = new List<CollectedEvent>();

        try
        {
            string sinceWmi = ManagementDateTimeConverter.ToDmtfDateTime(since);
            string untilWmi = ManagementDateTimeConverter.ToDmtfDateTime(until);
            string escapedLogName = logName.Replace("'", "''");
            var query = new ObjectQuery(
                $"SELECT Logfile, RecordNumber, TimeGenerated, SourceName, EventCode, EventIdentifier, EventType, Message " +
                $"FROM Win32_NTLogEvent WHERE Logfile='{escapedLogName}' " +
                $"AND TimeGenerated >= '{sinceWmi}' AND TimeGenerated <= '{untilWmi}' AND (EventType=1 OR EventType=5)");

            using var searcher = new ManagementObjectSearcher(scope, query);
            using var results = searcher.Get();

            foreach (ManagementObject item in results)
            {
                DateTime eventTime = DateTime.MinValue;
                string? rawTime = item["TimeGenerated"]?.ToString();
                if (!string.IsNullOrWhiteSpace(rawTime))
                {
                    try { eventTime = ManagementDateTimeConverter.ToDateTime(rawTime); }
                    catch { }
                }

                uint eventType = Convert.ToUInt32(item["EventType"] ?? 0u, CultureInfo.InvariantCulture);
                string message = item["Message"]?.ToString() ?? string.Empty;
                message = message.Replace("\r", " ").Replace("\n", " ").Trim();
                if (message.Length > 500)
                    message = message[..500] + "...";

                events.Add(new CollectedEvent
                {
                    Time = eventTime,
                    LogName = logName,
                    RecordNumber = item["RecordNumber"]?.ToString() ?? string.Empty,
                    Source = item["SourceName"]?.ToString() ?? "Unknown",
                    EventId = item["EventCode"]?.ToString()
                              ?? item["EventIdentifier"]?.ToString()
                              ?? "Unknown",
                    // WMI EventType filter above allows only Error (1) and Audit Failure (5).
                    // Information (3), Warning (2), Success Audit (4) and other non-actionable records are not collected.
                    Type = eventType == 5 ? "FailureAudit" : "Error",
                    Message = message
                });
            }

            return events;
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex,
                "{Server} uzerindeki {LogName} Event Log okunamadi.",
                identity.HostName, logName);
            throw;
        }
    }
}
