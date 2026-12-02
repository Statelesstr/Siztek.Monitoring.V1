namespace Siztek.Infrastructure.Collector.Models;

public sealed class VMwareMetricRow
{
    public DateTimeOffset Timestamp { get; set; } = DateTimeOffset.Now;
    public string Endpoint { get; set; } = string.Empty;
    public string RecordType { get; set; } = string.Empty;
    public string ObjectId { get; set; } = string.Empty;
    public string ObjectName { get; set; } = string.Empty;
    public string PowerState { get; set; } = string.Empty;
    public string Vcpu { get; set; } = string.Empty;
    public string AssignedMemoryMB { get; set; } = string.Empty;
    public string ToolsStatus { get; set; } = string.Empty;
    public string GuestOS { get; set; } = string.Empty;
    public string CapacityBytes { get; set; } = string.Empty;
    public string FreeBytes { get; set; } = string.Empty;
    public string Accessible { get; set; } = string.Empty;
    public string ESXiVersion { get; set; } = string.Empty;
    public string ESXiBuild { get; set; } = string.Empty;
    public string CpuUsageMHz { get; set; } = string.Empty;
    public string CpuTotalMHz { get; set; } = string.Empty;
    public string MemoryUsageMB { get; set; } = string.Empty;
    public string MemoryTotalMB { get; set; } = string.Empty;
    public string UptimeSeconds { get; set; } = string.Empty;
    public string MaintenanceMode { get; set; } = string.Empty;
    public string OverallStatus { get; set; } = string.Empty;
}

public sealed class VMwareEventRow
{
    public DateTimeOffset Timestamp { get; set; } = DateTimeOffset.Now;
    public string Endpoint { get; set; } = string.Empty;
    public string EventKey { get; set; } = string.Empty;
    public string EventType { get; set; } = string.Empty;
    public string Severity { get; set; } = string.Empty;
    public string UserName { get; set; } = string.Empty;
    public string ObjectName { get; set; } = string.Empty;
    public string Message { get; set; } = string.Empty;
}

public sealed class VMwareCollectionResult
{
    public bool DirectHost { get; set; }
    public bool CompleteInventorySnapshot { get; set; }
    // An event API failure must not discard an otherwise successful metrics collection.
    public bool EventsCollectedSuccessfully { get; set; } = true;
    public string? EventCollectionError { get; set; }
    public List<VMwareMetricRow> Metrics { get; set; } = new();
    public List<VMwareEventRow> Events { get; set; } = new();
}
