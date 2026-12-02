namespace Siztek.Infrastructure.Collector.Models;

public sealed class ServerHardwareCredential
{
    public string UserName { get; set; } = string.Empty;
    public string Password { get; set; } = string.Empty;
}

public sealed class VMwareCredential
{
    public string UserName { get; set; } = string.Empty;
    public string Password { get; set; } = string.Empty;
}

public sealed class ServerHardwareRow
{
    public string EventTypeId { get; set; } = "";
    public string EventOccurrenceId { get; set; } = "";
    public string EventSource { get; set; } = "";
    public DateTimeOffset CollectedAt { get; set; } = DateTimeOffset.Now;
    public string DeviceId { get; set; } = string.Empty;
    public string IPAddress { get; set; } = string.Empty;
    public string Vendor { get; set; } = string.Empty;
    public string HostName { get; set; } = string.Empty;
    public string Model { get; set; } = string.Empty;
    public string ServiceTag { get; set; } = string.Empty;
    public string Category { get; set; } = string.Empty;
    public string Component { get; set; } = string.Empty;
    public string Health { get; set; } = string.Empty;
    public string State { get; set; } = string.Empty;
    public string Value { get; set; } = string.Empty;
    public string PartNumber { get; set; } = string.Empty;
    public string SerialNumber { get; set; } = string.Empty;
    public string Message { get; set; } = string.Empty;
    public string Endpoint { get; set; } = string.Empty;
}

public sealed class ServerHardwareCollectionResult
{
    public string Status { get; set; } = "Failed"; // Complete / Partial / Failed
    public string Error { get; set; } = string.Empty;
    public List<ServerHardwareRow> Rows { get; set; } = new();
}
