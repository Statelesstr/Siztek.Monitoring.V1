namespace Siztek.Infrastructure.Collector.Models;

public sealed class DiscoveredServer
{
    public string DeviceId { get; set; } = string.Empty;
    public string HostName { get; set; } = string.Empty;
    public string Fqdn { get; set; } = string.Empty;
    public string HostIp { get; set; } = string.Empty;
    public string OtherIPAddresses { get; set; } = string.Empty;
    public string DeviceType { get; set; } = "WindowsServer";
    public string Os { get; set; } = string.Empty;
    public string OsVersion { get; set; } = string.Empty;
    public string DiscoverySource { get; set; } = "ActiveDirectory";
    public bool DnsResolved { get; set; }
    public bool WmiAccess { get; set; }
    public string ConnectionMethod { get; set; } = "";
    public string MonitoringStatus { get; set; } = "Discovered";
    public DateTimeOffset LastSeen { get; set; }
    public DateTimeOffset LastDiscovered { get; set; }
}
