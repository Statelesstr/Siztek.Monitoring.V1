using System.Text.Json;
using System.Security.Cryptography;
using System.Text;
using Siztek.Infrastructure.Collector.Models;
using Siztek.Infrastructure.Collector.Security;

namespace Siztek.Infrastructure.Collector.Discovery;

public sealed class ServerHardwareDiscovery
{
    private readonly ILogger<ServerHardwareDiscovery> _logger;
    private readonly CredentialStore _credentials;
    public ServerHardwareDiscovery(ILogger<ServerHardwareDiscovery> logger, CredentialStore credentials)
    {
        _logger = logger;
        _credentials = credentials;
    }

    internal async Task<DiscoveryItem?> ProbeAsync(string ip, string openPorts, DiscoveryNetwork net, CancellationToken ct)
    {
        // Read credentials only for the exact stored endpoint; do not reuse across scan hosts.
        ServerHardwareCredential? credential = _credentials.TryGetServerHardware(ip, out var stored) ? stored : null;
        HttpProbe p = await net.GetAsync($"https://{ip}/redfish/v1/", ct,
            credential?.UserName, credential?.Password);
        if (p.StatusCode == 0 || string.IsNullOrWhiteSpace(p.Body)) return null;

        bool redfish = p.Body.Contains("RedfishVersion", StringComparison.OrdinalIgnoreCase) ||
                       p.Body.Contains("ServiceRoot", StringComparison.OrdinalIgnoreCase) ||
                       p.Body.Contains("/redfish/v1", StringComparison.OrdinalIgnoreCase);
        if (!redfish) return null;

        string vendor = ContainsAny(p.AllText, "iDRAC", "DellServiceRoot", "Dell Inc", "\"Dell\"") ? "Dell" :
                        ContainsAny(p.AllText, "HPE", "Hewlett Packard", "iLO") ? "HPE" :
                        ContainsAny(p.AllText, "Lenovo", "XClarity", "XCC") ? "Lenovo" : "Generic";
        string product = vendor switch { "Dell" => "iDRAC", "HPE" => "iLO", "Lenovo" => "XClarity Controller (XCC)", _ => "Redfish BMC" };
        string version = JsonString(p.Body, "RedfishVersion");
        string serviceTag = JsonString(p.Body, "ServiceTag");
        string mac = JsonString(p.Body, "ManagerMacAddress");

        _logger.LogInformation("Server Hardware bulundu: {IP} {Vendor} {Product}", ip, vendor, product);
        string identity = !string.IsNullOrWhiteSpace(serviceTag) ? $"{vendor}|{serviceTag}" : $"{vendor}|{ip}";
        string deviceId = "HW-" + Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(identity))).Substring(0, 16);
        return new DiscoveryItem
        {
            DeviceId = deviceId, IPAddress = ip, Category = "Server Hardware", Vendor = vendor, Product = product,
            Protocol = "Redfish", Endpoint = "/redfish/v1/", Confidence = "Confirmed",
            Evidence = $"Redfish ServiceRoot HTTP {p.StatusCode}", ServiceTag = serviceTag,
            Version = version, ManagerMac = mac, OpenPorts = openPorts, CredentialRequired = true,
            DiscoverySource = "Redfish"
        };
    }

    private static bool ContainsAny(string s, params string[] values) => values.Any(v => s.Contains(v, StringComparison.OrdinalIgnoreCase));
    private static string JsonString(string json, string name)
    {
        try
        {
            using JsonDocument d = JsonDocument.Parse(json);
            if (d.RootElement.TryGetProperty(name, out JsonElement e)) return e.ToString();
            if (d.RootElement.TryGetProperty("Oem", out JsonElement oem))
            {
                foreach (JsonProperty p in oem.EnumerateObject())
                    if (p.Value.ValueKind == JsonValueKind.Object && p.Value.TryGetProperty(name, out e)) return e.ToString();
            }
        }
        catch { }
        return string.Empty;
    }
}
