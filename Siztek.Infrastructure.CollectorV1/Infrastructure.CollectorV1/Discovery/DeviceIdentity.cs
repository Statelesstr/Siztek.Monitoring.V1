using System.Security.Cryptography;
using System.Text;
using Siztek.Infrastructure.Collector.Models;

namespace Siztek.Infrastructure.Collector.Discovery;

internal static class DeviceIdentity
{
    public static void EnsureStableId(DiscoveryItem item)
    {
        if (!string.IsNullOrWhiteSpace(item.DeviceId)) return;

        string strong = FirstNonEmpty(item.ServiceTag, item.SerialNumber, item.ManagerMac);
        string location = FirstNonEmpty(item.Fqdn, item.HostName, item.IPAddress, item.Endpoint);
        string identity = !string.IsNullOrWhiteSpace(strong)
            ? $"{item.Category}|{item.Vendor}|{strong}"
            : $"{item.Category}|{item.Vendor}|{item.Product}|{location}|{item.Protocol}|{item.Endpoint}";

        item.DeviceId = "DEV-" + Convert.ToHexString(
            SHA256.HashData(Encoding.UTF8.GetBytes(identity.Trim().ToUpperInvariant())))[..20];
    }

    private static string FirstNonEmpty(params string[] values) =>
        values.FirstOrDefault(v => !string.IsNullOrWhiteSpace(v))?.Trim() ?? string.Empty;
}
