using System.Collections.Concurrent;
using Siztek.Infrastructure.Collector.Models;
using Siztek.Infrastructure.Collector.Security;

namespace Siztek.Infrastructure.Collector.Discovery;

public sealed class Discover
{
    private static readonly int[] ProbePorts = { 443, 7443, 9392, 9398, 9399, 1556, 13724 };
    private readonly WindowsDiscovery _windows;
    private readonly ServerHardwareDiscovery _serverHardware;
    private readonly VMwareDiscovery _vmware;
    private readonly StorageHardwareDiscovery _storage;
    private readonly BackupDiscovery _backup;
    private readonly CredentialStore _credentials;
    private readonly ILogger<Discover> _logger;

    public Discover(WindowsDiscovery windows, ServerHardwareDiscovery serverHardware, VMwareDiscovery vmware,
        StorageHardwareDiscovery storage, BackupDiscovery backup, CredentialStore credentials, ILogger<Discover> logger)
    {
        _windows = windows; _serverHardware = serverHardware; _vmware = vmware; _storage = storage;
        _backup = backup; _credentials = credentials; _logger = logger;
    }

    public async Task<DiscoveryResult> DiscoverInfrastructureAsync(CancellationToken ct = default, IReadOnlyCollection<string>? requestedSubnets = null)
    {
        var result = new DiscoveryResult();

        // Scope is the same set of networks that the IP discovery scans.
        // AD/DNS can contain stale addresses on completely different networks.
        var scannedSubnets = (requestedSubnets is null
            ? DiscoveryNetwork.GetDefault24Subnets()
            : requestedSubnets).ToHashSet(StringComparer.OrdinalIgnoreCase);
        bool interactive = requestedSubnets is not null;
        if (interactive) Console.WriteLine($"DISCOVERY|Tarama başladı: {string.Join(", ", scannedSubnets.Select(x => x + ".0/24"))} ({scannedSubnets.Count * 254:N0} hedef)");

        // 1) Windows inventory: AD records outside scan scope are retained as
        // inventory candidates, but never treated as verified monitored hosts.
        try { result.WindowsServers = _windows.DiscoverWindowsServers(scannedSubnets); }
        catch (Exception ex) when (!ct.IsCancellationRequested)
        {
            _logger.LogWarning(ex, "Windows keşfi başarısız. Ağ kaynakları taranmaya devam edecek.");
        }
        foreach (var server in result.WindowsServers)
        {
            if (!DiscoveryNetwork.IsInScanned24Subnet(server.HostIp, scannedSubnets))
            {
                server.WmiAccess = false;
                server.ConnectionMethod = "";
                server.MonitoringStatus = string.IsNullOrWhiteSpace(server.HostIp)
                    ? "DnsUnavailable" : "OutsideScanScope";
            }
        }
        result.Items.AddRange(result.WindowsServers
            .Where(s => s.MonitoringStatus != "VirtualEndpoint")
            .Select(WindowsDiscovery.ToDiscoveryItem));
        if (interactive)
            foreach (var server in result.WindowsServers.Where(s => s.MonitoringStatus is "Active" or "ServiceReachable"))
                Console.WriteLine($"DISCOVERY|Windows: {server.HostName} ({server.HostIp})");

        // 2) Backup discovery from already discovered Windows servers.
        try { result.Items.AddRange(_backup.DiscoverFromWindows(
            result.WindowsServers.Where(s => s.MonitoringStatus != "VirtualEndpoint").ToList())); }
        catch (Exception ex) when (!ct.IsCancellationRequested)
        {
            _logger.LogWarning(ex, "Windows üzerinden Veeam keşfi başarısız. Ağ kaynakları taranmaya devam edecek.");
        }

        // 3) Network infrastructure discovery. Port checks run concurrently; HTTP fingerprints only run on open endpoints.
        using var net = new DiscoveryNetwork();
        var bag = new ConcurrentBag<DiscoveryItem>();
        using var gate = new SemaphoreSlim(32);
        int scanned = 0;
        int found = 0;
        foreach (string subnet in scannedSubnets.OrderBy(s => s, StringComparer.Ordinal))
        {
            ct.ThrowIfCancellationRequested();
            _logger.LogInformation("Infrastructure Discovery subnet: {Subnet}.0/24", subnet);
            var tasks = new List<Task>(254);
            for (int host = 1; host <= 254; host++)
            {
                string ip = $"{subnet}.{host}";
                tasks.Add(Task.Run(async () =>
                {
                    await gate.WaitAsync(ct);
                    try
                    {
                        using var hostTimeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
                        hostTimeout.CancelAfter(TimeSpan.FromSeconds(60));
                        try
                        {
                            var matches = await ProbeHostAsync(ip, net, hostTimeout.Token);
                            foreach (var item in matches)
                            {
                                bag.Add(item);
                                Interlocked.Increment(ref found);
                                if (interactive) Console.WriteLine($"DISCOVERY|Bulundu: {item.IPAddress} — {item.Category}");
                            }
                        }
                        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
                        { _logger.LogWarning("Discovery zaman aşımı: {IP}", ip); }
                        catch (Exception ex) when (!ct.IsCancellationRequested)
                        { _logger.LogWarning(ex, "Discovery sorgusu başarısız: {IP}", ip); }
                    }
                    finally
                    {
                        gate.Release();
                        int completed = Interlocked.Increment(ref scanned);
                        if (interactive)
                            Console.WriteLine($"DISCOVERY|PROGRESS|{completed}|{scannedSubnets.Count * 254}|{Volatile.Read(ref found)}|{ip}");
                    }
                }, ct));
            }
            await Task.WhenAll(tasks);
            if (interactive) Console.WriteLine($"DISCOVERY|İlerleme: {scanned:N0}/{scannedSubnets.Count * 254:N0} IP kontrol edildi, {found} cihaz bulundu");
        }

        result.Items.AddRange(bag);

        // Service-mode recovery: configured Redfish and VMware targets may be on
        // routed management networks outside the Collector's local /24 subnets.
        // Probe ONLY endpoints explicitly saved in this machine's credentials.dat.
        // Interactive subnet preview retains the operator's explicit scan scope.
        if (!interactive)
        {
            try
            {
                foreach (var entry in _credentials.ListExistingCredentials())
                {
                    ct.ThrowIfCancellationRequested();
                    bool hardware = entry.Key.StartsWith("ServerHardware|", StringComparison.OrdinalIgnoreCase);
                    bool vmware = entry.Key.StartsWith("VMware|", StringComparison.OrdinalIgnoreCase);
                    if (!hardware && !vmware) continue;
                    string endpoint = entry.Key[(hardware ? "ServerHardware|" : "VMware|").Length..].Trim();
                    if (Uri.CheckHostName(endpoint) == UriHostNameType.Unknown) continue;
                    using var deadline = CancellationTokenSource.CreateLinkedTokenSource(ct);
                    deadline.CancelAfter(TimeSpan.FromSeconds(30));
                    try
                    {
                        DiscoveryItem? foundEndpoint = hardware
                            ? await _serverHardware.ProbeAsync(endpoint, "443", net, deadline.Token)
                            : await _vmware.ProbeAsync(endpoint, "443", net, deadline.Token);
                        if (foundEndpoint is not null) result.Items.Add(foundEndpoint);
                        else _logger.LogWarning("Credentialed {Category} endpoint was not identified: {Endpoint}",
                            hardware ? "Redfish" : "VMware", endpoint);
                    }
                    catch (OperationCanceledException) when (!ct.IsCancellationRequested)
                    {
                        _logger.LogWarning("Credentialed management endpoint timed out: {Endpoint}", endpoint);
                    }
                    catch (Exception ex) when (!ct.IsCancellationRequested)
                    {
                        _logger.LogWarning(ex, "Credentialed management endpoint unavailable: {Endpoint}", endpoint);
                    }
                }
            }
            catch (Exception ex) when (!ct.IsCancellationRequested)
            {
                _logger.LogWarning(ex, "Registered management endpoints could not be enumerated; subnet discovery retained.");
            }
        }

        foreach (DiscoveryItem item in result.Items)
            DeviceIdentity.EnsureStableId(item);

        result.Items = Deduplicate(result.Items)
            .OrderBy(x => IpSortKey(x.IPAddress)).ThenBy(x => x.Category).ThenBy(x => x.Vendor).ToList();

        _logger.LogInformation("Discovery tamamlandi. Windows={Windows}, ToplamKayit={Items}", result.WindowsServers.Count, result.Items.Count);
        return result;
    }

    private async Task<List<DiscoveryItem>> ProbeHostAsync(string ip, DiscoveryNetwork net, CancellationToken ct)
    {
        var matches = new List<DiscoveryItem>();
        Task<(int Port, bool Open)>[] checks = ProbePorts
            .Select(async port => (port, await net.IsPortOpenAsync(ip, port, 300, ct)))
            .ToArray();

        List<int> open = (await Task.WhenAll(checks))
            .Where(x => x.Open)
            .Select(x => x.Port)
            .OrderBy(x => x)
            .ToList();

        if (open.Count == 0)
            return matches;

        string openPorts = string.Join(',', open);

        if (open.Contains(443))
        {
            // 443 siniflandirmasi short-circuit calisir. Boylece ornegin bir iDRAC
            // ayni zamanda Unknown/HTTPS olarak ikinci kez inventory'ye girmez.
            DiscoveryItem? classified = await RunProviderAsync("Redfish", ip, () => _serverHardware.ProbeAsync(ip, openPorts, net, ct), ct);
            classified ??= await RunProviderAsync("VMware", ip, () => _vmware.ProbeAsync(ip, openPorts, net, ct), ct);
            classified ??= await RunProviderAsync("Storage443", ip, () => _storage.Probe443Async(ip, openPorts, net, ct), ct);

            if (classified is not null)
            {
                matches.Add(classified);
            }
            else
            {
                HttpProbe? root = await RunProviderAsync("HTTPS", ip, async () => await net.GetAsync($"https://{ip}/", ct), ct);
                if (root is not null)
                matches.Add(new DiscoveryItem
                {
                    IPAddress = ip,
                    Category = DiscoveryInventoryClassifier.Category(root.StatusCode),
                    Product = DiscoveryInventoryClassifier.Product(root.StatusCode),
                    Protocol = "HTTPS",
                    Endpoint = "/",
                    Confidence = "Candidate",
                    Evidence = DiscoveryInventoryClassifier.Evidence(root) +
                               (string.IsNullOrWhiteSpace(root.Server) ? string.Empty : $"; Server={root.Server}"),
                    OpenPorts = openPorts,
                    CredentialRequired = false,
                    DiscoverySource = "HttpsFingerprint"
                });
            }
        }

        if (open.Contains(7443))
        {
            DiscoveryItem? storage = await RunProviderAsync("Storage7443", ip, () => _storage.Probe7443Async(ip, openPorts, net, ct), ct);
            if (storage is not null)
                matches.Add(storage);
        }

        var backup = await RunProviderAsync<List<DiscoveryItem>>("Backup", ip,
            async () => await _backup.DiscoverFromPortsAsync(ip, open, openPorts, net, ct), ct);
        if (backup is not null) matches.AddRange(backup);
        return matches;
    }

    private Task<T?> RunProviderAsync<T>(string provider, string target, Func<Task<T?>> read, CancellationToken token) where T : class =>
        IsolateProviderAsync(read, error => _logger.LogWarning(error, "{Provider} keşfi başarısız: {Target}", provider, target), token);

    internal static async Task<T?> IsolateProviderAsync<T>(Func<Task<T?>> read, Action<Exception> report, CancellationToken token) where T : class
    {
        try { return await read(); }
        catch (Exception error) when (!token.IsCancellationRequested)
        {
            report(error);
            return null;
        }
    }

    private static IEnumerable<DiscoveryItem> Deduplicate(IEnumerable<DiscoveryItem> items) =>
        items.GroupBy(x => $"{x.IPAddress}|{x.HostName}|{x.Category}|{x.Vendor}|{x.Product}", StringComparer.OrdinalIgnoreCase)
             .Select(g => g.OrderByDescending(x => ConfidenceRank(x.Confidence)).First());

    private static int ConfidenceRank(string c) => c.Equals("Confirmed", StringComparison.OrdinalIgnoreCase) ? 3 : c.Equals("Probable", StringComparison.OrdinalIgnoreCase) ? 2 : 1;
    private static long IpSortKey(string ip)
    {
        if (System.Net.IPAddress.TryParse(ip, out var a) && a.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork)
        { byte[] b = a.GetAddressBytes(); return ((long)b[0] << 24) | ((long)b[1] << 16) | ((long)b[2] << 8) | b[3]; }
        return long.MaxValue;
    }
}
