namespace Siztek.Infrastructure.Collector.Models;

public sealed class HostIdentity
{
    public string DeviceId { get; init; } = string.Empty;
    public string DeviceType { get; init; } = "WindowsServer";
    public string HostName { get; init; } = string.Empty;
    public string Fqdn { get; init; } = string.Empty;
    public string HostIp { get; init; } = string.Empty;
}

public sealed class OsSnapshot
{
    public string Os { get; set; } = "Unknown";
    public string Version { get; set; } = "Unknown";
    public DateTime LastBoot { get; set; }
    public double UptimeHours { get; set; }
    public double TotalGb { get; set; }
    public double UsedGb { get; set; }
    public double FreeGb { get; set; }
    public double UsedPercent { get; set; }
}

public sealed class CpuSnapshot
{
    public string Name { get; set; } = "Unknown";
    public int Cores { get; set; }
    public int LogicalProcessors { get; set; }
    public double UsagePercent { get; set; }
}

public sealed class DiskSnapshot
{
    public string Drive { get; init; } = string.Empty;
    public double SizeGb { get; init; }
    public double UsedGb { get; init; }
    public double FreeGb { get; init; }
    public double UsedPercent { get; init; }
}

public sealed class CollectedEvent
{
    public DateTime Time { get; init; }
    public string LogName { get; init; } = string.Empty;
    public string RecordNumber { get; init; } = string.Empty;
    public string Source { get; init; } = string.Empty;
    public string EventId { get; init; } = string.Empty;
    public string Type { get; init; } = string.Empty;
    public string Message { get; init; } = string.Empty;
}

public sealed class ServerSnapshot
{
    public required HostIdentity Identity { get; init; }
    public required OsSnapshot Os { get; init; }
    public required CpuSnapshot Cpu { get; init; }
    public required Dictionary<string, string> Services { get; init; }
    public required List<DiskSnapshot> Disks { get; init; }
    public List<CollectedEvent> Events { get; init; } = new();
}
