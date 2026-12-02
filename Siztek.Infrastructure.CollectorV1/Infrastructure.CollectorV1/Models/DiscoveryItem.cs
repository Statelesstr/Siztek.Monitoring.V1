namespace Siztek.Infrastructure.Collector.Models;

public sealed class DiscoveryItem
{
    public string DeviceId { get; set; } = string.Empty;
    public string IPAddress { get; set; } = string.Empty;
    public string OtherIPAddresses { get; set; } = string.Empty;
    public string HostName { get; set; } = string.Empty;
    public string Fqdn { get; set; } = string.Empty;
    public string Category { get; set; } = string.Empty;
    public string Vendor { get; set; } = string.Empty;
    public string Product { get; set; } = string.Empty;
    public string Model { get; set; } = string.Empty;
    public string OS { get; set; } = string.Empty;
    public string Version { get; set; } = string.Empty;
    public string Protocol { get; set; } = string.Empty;
    public string Endpoint { get; set; } = string.Empty;
    public string Confidence { get; set; } = string.Empty;
    public string Evidence { get; set; } = string.Empty;
    public string ServiceTag { get; set; } = string.Empty;
    public string SerialNumber { get; set; } = string.Empty;
    public string ManagerMac { get; set; } = string.Empty;
    public string OpenPorts { get; set; } = string.Empty;
    public bool CredentialRequired { get; set; }
    public string DiscoverySource { get; set; } = string.Empty;
    public DateTimeOffset DiscoveredAt { get; set; } = DateTimeOffset.Now;
}

public sealed class DiscoveryResult
{
    public List<DiscoveredServer> WindowsServers { get; set; } = new();
    public List<DiscoveryItem> Items { get; set; } = new();
}
