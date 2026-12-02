using System.Management;
using System.Net;
using System.Net.Sockets;
using System.Net.NetworkInformation;
namespace Siztek.Infrastructure.Collector.Monitoring;
// Common IP discovery for Wizard, Rediscovery and 24h unattended Worker.
public static class WindowsIpInventory
{
    // Local WMI connections cannot specify a remote username/password.
    public static bool IsLocalTarget(string target)
    {
        if (string.IsNullOrWhiteSpace(target)) return false;
        if (target.Equals(".", StringComparison.OrdinalIgnoreCase) ||
            target.Equals("localhost", StringComparison.OrdinalIgnoreCase) ||
            target.Equals(Environment.MachineName, StringComparison.OrdinalIgnoreCase)) return true;
        if (!IPAddress.TryParse(target, out var candidate)) return false;
        if (IPAddress.IsLoopback(candidate)) return true;
        try
        {
            return NetworkInterface.GetAllNetworkInterfaces()
                .SelectMany(n => n.GetIPProperties().UnicastAddresses)
                .Any(a => a.Address.Equals(candidate));
        }
        catch { return false; }
    }

    public static string ReadAdditionalIps(ManagementScope scope, string primary, bool previewScope = false)
    {
        using var query = new ManagementObjectSearcher(scope,
            new ObjectQuery("SELECT IPAddress FROM Win32_NetworkAdapterConfiguration WHERE IPEnabled=True"));
        var addresses = new List<string>();
        foreach (ManagementObject adapter in query.Get())
            if (adapter["IPAddress"] is string[] values) addresses.AddRange(values);
        return FilterAdditionalIps(addresses, primary, previewScope);
    }

    // The same Windows-only IP enrichment is used by setup, rediscovery and unattended discovery.
    // Never replace a previously verified secondary-IP list when both protocols fail.
    public static (bool Success, string Others, string Method, string Error) Discover(Models.DiscoveredServer server, bool previewScope = false)
    {
        if (string.IsNullOrWhiteSpace(server.HostIp))
            return (false, server.OtherIPAddresses, "", "Management IP missing");
        string wmiError = "WinRM selected";
        var store = new Security.CredentialStore();
        store.TryGetWindowsMethod(server.HostIp, out var method);
        if (method != "WinRM") try
        {
            bool found = store.TryGetWindowsWinRm(server.HostIp, out var user, out var password);
            var options = new ConnectionOptions
            {
                Impersonation = ImpersonationLevel.Impersonate,
                EnablePrivileges = true,
                Timeout = TimeSpan.FromSeconds(25)
            };
            if (!IsLocalTarget(server.HostIp) && found && !string.IsNullOrWhiteSpace(user))
            {
                options.Username = user;
                options.Password = password;
            }
            var scope = new ManagementScope($@"\\{server.HostIp}\root\cimv2", options);
            scope.Connect();
            return (true, ReadAdditionalIps(scope, server.HostIp, previewScope), "WMI", "");
        }
        catch (Exception ex) { wmiError = ex.GetBaseException().Message; }
        if (method == "WMI")
            return (false, server.OtherIPAddresses, "", "WMI: " + wmiError);
        try
        {
            return (true, WindowsWinRm.ReadAdditionalIps(server, previewScope), "WinRM", "");
        }
        catch (Exception ex)
        {
            return (false, server.OtherIPAddresses, "", $"WMI: {wmiError}; WinRM: {ex.GetBaseException().Message}");
        }
    }

    // This validation must also run when preserving old Reference/Inventory CSV rows.
    // Do not globally block 128.0.0.1: it is routable IPv4. Per-site exclusions
    // belong in Config/collector.json's IgnoredAdditionalIpAddresses instead.
    public static bool IsUsableSecondaryIpv4(string? address, string? primary)
    {
        if (!IPAddress.TryParse(address, out var ip) || ip.AddressFamily != AddressFamily.InterNetwork)
            return false;
        byte[] octets = ip.GetAddressBytes();
        return !IPAddress.IsLoopback(ip) &&
               octets[0] != 0 && octets[0] < 224 &&
               !(octets[0] == 169 && octets[1] == 254) &&
               !(IPAddress.TryParse(primary, out var primaryIp) && ip.Equals(primaryIp));
    }

    public static string FilterAdditionalIps(IEnumerable<string> addresses, string primary, bool previewScope = false)
    {
        var ips = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var ignored = (Siztek.Infrastructure.Collector.Configuration.CollectorConfigStore.Load()?.IgnoredAdditionalIpAddresses ?? new List<string>())
            .Where(x => IPAddress.TryParse(x, out var addr) && addr.AddressFamily == AddressFamily.InterNetwork)
            .Select(x => IPAddress.Parse(x).ToString())
            .ToHashSet(StringComparer.OrdinalIgnoreCase);
        var scope = Siztek.Infrastructure.Collector.Configuration.DiscoverySubnetScope.Read(preview: previewScope);
        // Old installations without an approved /24 list continue to behave as V1.2.1.
        if (scope.Count == 0 && !previewScope)
            scope = Siztek.Infrastructure.Collector.Configuration.DiscoverySubnetScope.Read();
        foreach (var value in addresses)
        {
            if (!IsUsableSecondaryIpv4(value, primary)) continue;
            if (scope.Count > 0 && !Siztek.Infrastructure.Collector.Configuration.DiscoverySubnetScope.Contains(value, scope)) continue;
            string normalized = IPAddress.Parse(value).ToString();
            if (ignored.Contains(normalized)) continue;
            ips.Add(normalized);
        }
        return string.Join(",", ips.OrderBy(x => IPAddress.Parse(x).GetAddressBytes(),
            Comparer<byte[]>.Create((a, b) =>
            {
                for (int i = 0; i < Math.Min(a.Length, b.Length); i++)
                { int cmp = a[i].CompareTo(b[i]); if (cmp != 0) return cmp; }
                return a.Length.CompareTo(b.Length);
            })));
    }
}
