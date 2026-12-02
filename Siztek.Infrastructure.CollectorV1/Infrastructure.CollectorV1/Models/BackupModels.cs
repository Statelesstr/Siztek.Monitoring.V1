namespace Siztek.Infrastructure.Collector.Models;

public sealed class BackupSessionSnapshot
{
    public DateTimeOffset CollectedAt { get; set; }

    // Protected server identity (when matched to Collector Windows inventory).
    public string DeviceId { get; set; } = string.Empty;
    public string ProtectedServer { get; set; } = string.Empty;
    public string ProtectedFqdn { get; set; } = string.Empty;
    public bool InventoryMatched { get; set; }

    // Backup infrastructure identity.
    public string BackupServer { get; set; } = string.Empty;
    public string BackupServerDeviceId { get; set; } = string.Empty;
    public string Provider { get; set; } = string.Empty;
    public string ProviderVersion { get; set; } = string.Empty;

    // Job/session/object relationship.
    public string JobId { get; set; } = string.Empty;
    public string SessionId { get; set; } = string.Empty;
    public string TaskSessionId { get; set; } = string.Empty;
    public string JobName { get; set; } = string.Empty;
    public string JobType { get; set; } = string.Empty;
    public bool Enabled { get; set; }

    public DateTimeOffset? LastStart { get; set; }
    public DateTimeOffset? LastEnd { get; set; }
    public double DurationMinutes { get; set; }
    public string Result { get; set; } = string.Empty;
    public string State { get; set; } = string.Empty;
    public string ErrorMessage { get; set; } = string.Empty;

    // Job/session fields (distinct from VM task fields).
    public string Platform { get; set; } = string.Empty;
    public int? DurationSeconds { get; set; }
    public string BackupMode { get; set; } = string.Empty;
    public bool? IsFullMode { get; set; }
    public long? BackupSizeBytes { get; set; }

    // Per protected-object task fields.
    public string ObjectId { get; set; } = string.Empty;
    public string TaskPlatform { get; set; } = string.Empty;
    public string TaskBackupMode { get; set; } = string.Empty;
    public bool? TaskIsFullMode { get; set; }
    public DateTimeOffset? TaskStart { get; set; }
    public DateTimeOffset? TaskEnd { get; set; }
    public int? TaskDurationSeconds { get; set; }
    public string TaskResult { get; set; } = string.Empty;
    public string TaskState { get; set; } = string.Empty;
    public string TaskErrorMessage { get; set; } = string.Empty;
    public long? ProcessedBytes { get; set; }
    public long? ReadBytes { get; set; }
    public long? TransferredBytes { get; set; }
    public long? TotalBytes { get; set; }
}

public sealed class BackupCollectionResult
{
    public string Provider { get; set; } = string.Empty;
    public string ProviderVersion { get; set; } = string.Empty;
    public string Status { get; set; } = "Unsupported";
    public string Error { get; set; } = string.Empty;
    public List<BackupSessionSnapshot> Sessions { get; set; } = new();
}
