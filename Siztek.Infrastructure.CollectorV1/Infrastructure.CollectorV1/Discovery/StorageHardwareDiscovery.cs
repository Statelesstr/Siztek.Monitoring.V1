using Siztek.Infrastructure.Collector.Models;

namespace Siztek.Infrastructure.Collector.Discovery;

public sealed class StorageHardwareDiscovery
{
    private readonly ILogger<StorageHardwareDiscovery> _logger;
    public StorageHardwareDiscovery(ILogger<StorageHardwareDiscovery> logger) => _logger = logger;

    internal async Task<DiscoveryItem?> Probe443Async(string ip, string openPorts, DiscoveryNetwork net, CancellationToken ct)
    {
        HttpProbe powerStore = await net.GetAsync($"https://{ip}/api/rest/openapi.json", ct);
        if (ContainsAny(powerStore.AllText, "PowerStore", "Dell EMC PowerStore")) return Item(ip, "Dell", "PowerStore", "REST API", "/api/rest/", "Confirmed", "PowerStore API fingerprint", openPorts);

        HttpProbe netapp = await net.GetAsync($"https://{ip}/api/cluster", ct);
        if (ContainsAny(netapp.AllText, "NetApp", "ONTAP")) return Item(ip, "NetApp", "ONTAP", "ONTAP REST API", "/api/", "Confirmed", "NetApp/ONTAP API fingerprint", openPorts);

        HttpProbe pure = await net.GetAsync($"https://{ip}/api/api_version", ct);
        HttpProbe root = await net.GetAsync($"https://{ip}/", ct);
        string text = pure.AllText + "\n" + root.AllText;
        if (ContainsAny(text, "Pure Storage", "FlashArray", "FlashBlade", "purestorage"))
            return Item(ip, "Pure Storage", text.Contains("FlashBlade", StringComparison.OrdinalIgnoreCase) ? "FlashBlade" : "FlashArray", "REST API", "/api/", "Confirmed", "Pure Storage web/API fingerprint", openPorts);
        if (ContainsAny(text, "Alletra", "Primera", "3PAR", "Nimble Storage", "HPE Storage"))
            return Item(ip, "HPE", ContainsAny(text, "Alletra") ? "Alletra" : ContainsAny(text, "Primera") ? "Primera" : ContainsAny(text, "3PAR") ? "3PAR" : ContainsAny(text, "Nimble") ? "Nimble" : "HPE Storage", "HTTPS/API", "/", "Confirmed", "HPE storage fingerprint", openPorts);
        if (ContainsAny(text, "ThinkSystem DE", "ThinkSystem DM", "Lenovo Storage", "SANtricity"))
            return Item(ip, "Lenovo", "ThinkSystem Storage", "HTTPS/REST", "/", "Confirmed", "Lenovo ThinkSystem/SANtricity fingerprint", openPorts);
        if (ContainsAny(text, "Dell EMC Unity", "PowerVault", "Compellent", "SC Series", "Unisphere"))
            return Item(ip, "Dell", "Dell Storage", "HTTPS/API", "/", "Probable", "Dell storage management UI fingerprint", openPorts);
        return null;
    }

    internal async Task<DiscoveryItem?> Probe7443Async(string ip, string openPorts, DiscoveryNetwork net, CancellationToken ct)
    {
        HttpProbe p = await net.GetAsync($"https://{ip}:7443/rest/v1/", ct);
        bool confirmed = ContainsAny(p.AllText, "IBM", "Storage Virtualize", "Spectrum Virtualize", "Storwize", "FlashSystem");
        return Item(ip, "IBM", confirmed ? "Storage Virtualize / FlashSystem" : "Storage Virtualize Candidate", "REST API", "TCP/7443", confirmed ? "Confirmed" : "Candidate", confirmed ? "IBM Storage Virtualize REST fingerprint" : "TCP/7443 open; API confirmation required", openPorts);
    }

    private DiscoveryItem Item(string ip, string vendor, string product, string protocol, string endpoint, string confidence, string evidence, string ports)
    {
        _logger.LogInformation("Storage bulundu: {IP} {Vendor} {Product} {Confidence}", ip, vendor, product, confidence);
        return new DiscoveryItem { IPAddress = ip, Category = "Storage Hardware", Vendor = vendor, Product = product, Protocol = protocol, Endpoint = endpoint, Confidence = confidence, Evidence = evidence, OpenPorts = ports, CredentialRequired = true, DiscoverySource = "StorageFingerprint" };
    }
    private static bool ContainsAny(string s, params string[] values) => values.Any(v => s.Contains(v, StringComparison.OrdinalIgnoreCase));
}
