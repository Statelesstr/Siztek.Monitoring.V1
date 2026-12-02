using System.Net;
using System.Net.Sockets;
using System.Text.Json;

namespace Siztek.Infrastructure.Collector.Configuration;

// /24 networks explicitly entered in the Discovery/Rediscovery wizard.
// Preview scope is staging only; the approved scope is used by the unattended Worker.
public static class DiscoverySubnetScope
{
    private static string ApprovedPath => Path.Combine(CollectorConfigStore.ConfigDirectory, "approved-discovery-subnets.json");
    private static string PreviewPath => Path.Combine(CollectorConfigStore.ConfigDirectory, "preview-discovery-subnets.json");

    public static IReadOnlySet<string> Read(bool preview = false)
    {
        string path = preview ? PreviewPath : ApprovedPath;
        try
        {
            var values = JsonSerializer.Deserialize<string[]>(File.ReadAllText(path)) ?? Array.Empty<string>();
            return values.Where(ValidPrefix).ToHashSet(StringComparer.OrdinalIgnoreCase);
        }
        catch { return new HashSet<string>(StringComparer.OrdinalIgnoreCase); }
    }

    public static void SavePreview(IEnumerable<string> subnets) => Write(PreviewPath, subnets);
    public static void ApprovePreview()
    {
        var subnets = Read(preview: true);
        if (subnets.Count == 0) throw new InvalidOperationException("Discovery preview network scope is missing; approval stopped.");
        Write(ApprovedPath, subnets);
    }

    private static void Write(string path, IEnumerable<string> subnets)
    {
        var values = subnets.Where(ValidPrefix).Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
        if (values.Length == 0) throw new InvalidOperationException("At least one valid /24 subnet is required.");
        Directory.CreateDirectory(CollectorConfigStore.ConfigDirectory);
        string tmp = path + ".tmp";
        File.WriteAllText(tmp, JsonSerializer.Serialize(values));
        File.Move(tmp, path, true);
    }
    private static bool ValidPrefix(string? prefix)
    {
        var parts = prefix?.Split('.');
        return parts?.Length == 3 && parts.All(p => byte.TryParse(p, out _));
    }
    public static bool Contains(string? ip, IReadOnlySet<string> subnets)
    {
        if (!IPAddress.TryParse(ip, out var address) || address.AddressFamily != AddressFamily.InterNetwork) return false;
        var b = address.GetAddressBytes();
        return subnets.Contains($"{b[0]}.{b[1]}.{b[2]}");
    }
}
