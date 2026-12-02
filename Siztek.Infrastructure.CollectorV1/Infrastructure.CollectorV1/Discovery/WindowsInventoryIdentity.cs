using System.Net;
using System.Net.Sockets;
using Siztek.Infrastructure.Collector.Models;

namespace Siztek.Infrastructure.Collector.Discovery;

// One stable AD identity per Windows host. Merge only when host FQDN AND
// verified address overlap agree; never join different names based on IP alone.
public static class WindowsInventoryIdentity
{
    private static string Name(DiscoveredServer s) =>
        (string.IsNullOrWhiteSpace(s.Fqdn) ? s.HostName : s.Fqdn).Trim().TrimEnd('.').ToUpperInvariant();
    private static string Name(DiscoveryItem s) =>
        (string.IsNullOrWhiteSpace(s.Fqdn) ? s.HostName : s.Fqdn).Trim().TrimEnd('.').ToUpperInvariant();
    private static HashSet<string> Addresses(string primary, string others)
    {
        return (primary + "," + others).Split(new[] { ',', ';', '|' }, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Where(x => IPAddress.TryParse(x, out var ip) && ip.AddressFamily == AddressFamily.InterNetwork)
            .Select(x => IPAddress.Parse(x).ToString()).ToHashSet(StringComparer.OrdinalIgnoreCase);
    }
    public static bool SameHost(DiscoveredServer a, DiscoveredServer b) =>
        !string.IsNullOrWhiteSpace(Name(a)) && Name(a) == Name(b) &&
        Addresses(a.HostIp, a.OtherIPAddresses).Overlaps(Addresses(b.HostIp, b.OtherIPAddresses));
    public static bool SameHost(DiscoveryItem a, DiscoveryItem b) =>
        a.Category.Equals("Windows Server", StringComparison.OrdinalIgnoreCase) &&
        b.Category.Equals("Windows Server", StringComparison.OrdinalIgnoreCase) &&
        !string.IsNullOrWhiteSpace(Name(a)) && Name(a) == Name(b) &&
        Addresses(a.IPAddress, a.OtherIPAddresses).Overlaps(Addresses(b.IPAddress, b.OtherIPAddresses));
    public static bool SameHost(DiscoveryItem a, DiscoveredServer b) =>
        a.Category.Equals("Windows Server", StringComparison.OrdinalIgnoreCase) &&
        !string.IsNullOrWhiteSpace(Name(a)) && Name(a) == Name(b) &&
        Addresses(a.IPAddress, a.OtherIPAddresses).Overlaps(Addresses(b.HostIp, b.OtherIPAddresses));

    // Consolidate duplicate AD results before the preview, CSV export and approval UI.
    // Prefer a previously approved ID if it is still present in this fresh AD scan;
    // otherwise preserve the first AD result (never generate a replacement DeviceID).
    public static List<DiscoveredServer> CollapseObserved(IEnumerable<DiscoveredServer> discovered)
    {
        var selected = Configuration.MonitoringSelectionStore.Load().DeviceKeys;
        var candidates = discovered.ToList();
        var output = new List<DiscoveredServer>();
        foreach (var candidate in candidates.OrderByDescending(s =>
                     selected.Contains(Configuration.MonitoringSelectionStore.Key(s), StringComparer.OrdinalIgnoreCase)))
        {
            if (output.Any(s => s.DeviceId.Equals(candidate.DeviceId, StringComparison.OrdinalIgnoreCase) || SameHost(s, candidate)))
                continue;
            output.Add(candidate);
        }
        return output;
    }

    // When the new AD scan finds a canonical DeviceID, never resurrect historical
    // alternative IDs that resolve to the same named host and overlapping address.
    public static List<DiscoveredServer> PreserveApproved(IEnumerable<DiscoveredServer> observed,
        IEnumerable<DiscoveredServer> previous, IReadOnlyCollection<string> approved)
    {
        var found = observed.Where(s => s.MonitoringStatus != "VirtualEndpoint").ToList();
        foreach (var old in previous.Where(s => approved.Contains(Configuration.MonitoringSelectionStore.Key(s), StringComparer.OrdinalIgnoreCase)))
        {
            if (found.Any(s => s.DeviceId.Equals(old.DeviceId, StringComparison.OrdinalIgnoreCase))) continue;
            if (found.Any(s => SameHost(s, old))) continue;
            found.Add(old);
        }
        return found.DistinctBy(s => s.DeviceId, StringComparer.OrdinalIgnoreCase).ToList();
    }

    public static List<DiscoveredServer> UniqueActive(IEnumerable<DiscoveredServer> active)
    {
        var result = new List<DiscoveredServer>();
        foreach (var host in active)
        {
            // Never collect twice from the same proven Windows host.
            if (result.Any(previous => SameHost(previous, host))) continue;
            result.Add(host);
        }
        return result;
    }
}
