using System.Text.Json.Serialization;

namespace Siztek.Infrastructure.AlertV1;

public sealed class AlertOptions
{
    public string Root { get; set; } = @"C:\SiztekAlert";
    public string ConnectionString { get; set; } = "";
    public int IntervalMinutes { get; set; } = 5;
    // Daily customer status even when there are no alerts; Turkey local time.
    public bool DailyDigestEnabled { get; set; } = true;
    public int DailyDigestHourTurkey { get; set; } = 9;
    public bool EngineEnabled { get; set; } = false;
    public bool DeliveryEnabled { get; set; } = false;
    public bool AutoBaselineIfMissing { get; set; } = true;
    public int CpuWarningPercent { get; set; } = 80;
    public int CpuCriticalPercent { get; set; } = 90;
    public int MemoryWarningPercent { get; set; } = 80;
    public int MemoryCriticalPercent { get; set; } = 90;
    public int DiskWarningPercent { get; set; } = 80;
    public int DiskCriticalPercent { get; set; } = 90;
    public int DatastoreWarningPercent { get; set; } = 90;
    public int DatastoreCriticalPercent { get; set; } = 95;
    public int MetricFreshMinutes { get; set; } = 30;
    public int SustainedMinutes { get; set; } = 15;
    public int MinSamples { get; set; } = 3;
    public int BackupLookbackHours { get; set; } = 48;
    public int CollectorOfflineMinutes { get; set; } = 15;
    public int CriticalReminderHours { get; set; } = 4;
    public int WarningDigestMinutes { get; set; } = 30;
    public int BackupFreshMinutes { get; set; } = 60;
    public int WindowsDataStaleMinutes { get; set; } = 30;
    public int ESXiDataStaleMinutes { get; set; } = 30;
    public int VmStateFreshMinutes { get; set; } = 30;
    public int CollectionFailureFreshMinutes { get; set; } = 30;
    public GraphOptions Graph { get; set; } = new();
}
public sealed class GraphOptions
{
    public string TenantId { get; set; } = "";
    public string ClientId { get; set; } = "";
    public string CertificateThumbprint { get; set; } = "";
    public string Sender { get; set; } = "";
    public List<string> To { get; set; } = [];
    public List<string> Cc { get; set; } = [];
}
public sealed record Alert(string Key,string Severity,string Category,string Customer,string Host,string IP,string Message,DateTime ObservedUtc);
public sealed record Finding(string Severity,string Component,string Description);
public sealed class ReviewHost
{
    public string HostKey { get; set; } = "";
    public string Customer { get; set; } = "";
    public string IP { get; set; } = "";
    public DateTime LastReadingUtc { get; set; }
    public List<Finding> Findings { get; set; } = [];
}
public sealed class IncidentState
{
    public string Severity { get; set; } = "";
    public string Category { get; set; } = "";
    public string Customer { get; set; } = "";
    public string Host { get; set; } = "";
    public string IP { get; set; } = "";
    public DateTime LastSeenUtc { get; set; }
    public DateTime? LastQueuedUtc { get; set; }
    public string Signature { get; set; } = "";
}
public sealed class VmState
{
    public string Power { get; set; } = "";
    public string ESXiHostId { get; set; } = "";
    public DateTime SeenUtc { get; set; }
}
public sealed class AlertState
{
    public int SchemaVersion { get; set; } = 1;
    public DateTime InitializedUtc { get; set; }
    public DateTime? LastWarningDigestUtc { get; set; }
    public Dictionary<string,IncidentState> Incidents { get; set; } = new(StringComparer.Ordinal);
    public Dictionary<string,VmState> Vms { get; set; } = new(StringComparer.Ordinal);
    public Dictionary<string,string> HostGates { get; set; } = new(StringComparer.Ordinal);
    // V1.3: committed only after Graph HTTP 202.
    public Dictionary<string,SiteDeliveryState> Sites { get; set; } = new(StringComparer.Ordinal);
}
public sealed class SiteDeliveryState
{
    public string Fingerprint { get; set; } = "";
    public DateTime AcceptedUtc { get; set; }
    // ISO local date of the last Graph-accepted daily digest (independent of changes).
    public string LastDailyDigestTurkeyDate { get; set; } = "";
    public List<Alert> Items { get; set; } = [];
    public List<ReviewHost> Reviews { get; set; } = [];
}
public sealed class AlertBundle
{
    public string Id { get; set; } = Guid.NewGuid().ToString("N");
    public DateTime CreatedUtc { get; set; } = DateTime.UtcNow;
    public List<Alert> Items { get; set; } = [];
    public List<ReviewHost> Reviews { get; set; } = [];
    public List<Alert> Recoveries { get; set; } = [];
    public string Site { get; set; } = "";
    public string Fingerprint { get; set; } = "";
    // Change or DailyDigest. Existing V1.3 queued messages deserialize as Change.
    public string Kind { get; set; } = "Change";
    public string DailyDigestTurkeyDate { get; set; } = "";
    public bool GraphAccepted { get; set; }
    public int Attempts { get; set; }
    public string? LastError { get; set; }
    public DateTime? LastAttemptUtc { get; set; }
    public DateTime? GraphAcceptedUtc { get; set; }
}
