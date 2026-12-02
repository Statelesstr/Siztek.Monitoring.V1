using System.Data;
using Microsoft.Data.SqlClient;

namespace Central.DB.Insert.Service;

public partial class Worker
{
    internal static DateTime ValidateSnapshot(IReadOnlyList<InventoryCsvRow> rows, string? folder, DateTimeOffset now)
    {
        if (rows.Count == 0 || !Guid.TryParse(folder, out Guid collector) || collector == Guid.Empty)
            throw new InvalidDataException("Envanter paketinin Collector klasörü geçersiz.");

        var revision = rows[0].SnapshotUtc;
        var approval = rows[0].ScopeApprovedUtc;
        if (rows.Any(row => row.ScopeApprovedUtc != approval) || (approval.HasValue && (!revision.HasValue || approval > revision)))
            throw new InvalidDataException("Envanter onay revizyonu tutarsız.");
        if (rows.Count == 1 && rows[0].SnapshotCount == 0 && rows[0].CollectorID == collector &&
            string.IsNullOrEmpty(rows[0].DeviceID) && string.IsNullOrEmpty(rows[0].Category) &&
            rows[0].MonitoringStatus == "EmptyScopeConfirmed" &&
            revision.HasValue && revision.Value <= now.AddMinutes(5) && revision.Value >= now.AddDays(-30))
            return revision.Value.UtcDateTime;
        if (!revision.HasValue || revision.Value > now.AddMinutes(5) || revision.Value < now.AddDays(-30) ||
            rows.Any(row => row.CollectorID != collector || row.SnapshotUtc != revision ||
                row.SnapshotCount != rows.Count || string.IsNullOrWhiteSpace(row.DeviceID) ||
                row.DeviceID.Length > 100 || string.IsNullOrWhiteSpace(row.Category)) ||
            rows.Select(row => row.DeviceID).Distinct(StringComparer.OrdinalIgnoreCase).Count() != rows.Count)
            throw new InvalidDataException("Envanter snapshot içeriği eksik veya tutarsız.");
        return revision.Value.UtcDateTime;
    }

    private static async Task<DateTime?> LockInventoryRevisionAsync(SqlConnection connection, SqlTransaction transaction,
        Guid collector, CancellationToken token)
    {
        const string sql = """
SELECT InventorySnapshotUtc FROM dbo.Collectors WITH (UPDLOCK,HOLDLOCK)
WHERE CollectorId=@Collector AND IsActive=1;
""";
        await using var command = new SqlCommand(sql, connection, transaction);
        command.Parameters.Add("@Collector", SqlDbType.UniqueIdentifier).Value = collector;
        object? value = await command.ExecuteScalarAsync(token);
        if (value is null) throw new InvalidOperationException("Collector etkin değil.");
        return value is DateTime time ? time : null;
    }

    internal static bool CanApplyInventoryRevision(DateTime? applied, DateTime? appliedApproval,
        DateTime? incoming, DateTime? incomingApproval)
    {
        if (!incoming.HasValue) return !applied.HasValue;
        if (appliedApproval.HasValue && (!incomingApproval.HasValue || incomingApproval.Value < appliedApproval.Value))
            return false;
        if (incomingApproval.HasValue && (!appliedApproval.HasValue || incomingApproval.Value > appliedApproval.Value))
            return true;
        return !applied.HasValue || incoming.Value > applied.Value;
    }

    private static async Task<DateTime?> ReadInventoryApprovalAsync(SqlConnection connection, SqlTransaction transaction,
        Guid collector, CancellationToken token)
    {
        // Called after acquiring the Collector row lock.
        const string sql = "SELECT InventoryApprovalUtc FROM dbo.Collectors WHERE CollectorId=@Collector;";
        await using var command = new SqlCommand(sql, connection, transaction);
        command.Parameters.Add("@Collector", SqlDbType.UniqueIdentifier).Value = collector;
        return await command.ExecuteScalarAsync(token) is DateTime time ? time : null;
    }

    internal static string? SourceVMwareEndpoint(string? endpoint) => endpoint?.Split('#', 2)[0];

    private static async Task<bool> IsInventoryTargetAsync(SqlConnection connection, SqlTransaction transaction,
        Guid collector, string category, string? deviceId, string? endpoint, CancellationToken token)
    {
        if (!(await LockInventoryRevisionAsync(connection, transaction, collector, token)).HasValue)
            return true;

        const string sql = """
SELECT CAST(CASE WHEN EXISTS (
    SELECT 1 FROM dbo.InventoryDevices
    WHERE CollectorId=@Collector AND (Category=@Category OR (@Category=N'Backup' AND Category=N'Windows Server')) AND
    (
        (@Device IS NOT NULL AND DeviceId=@Device) OR
        (@Device IS NULL AND @Endpoint IS NOT NULL AND (IPAddress=@Endpoint OR Endpoint=@Endpoint OR FQDN=@Endpoint))
    )
) THEN 1 ELSE 0 END AS bit);
""";
        await using var command = new SqlCommand(sql, connection, transaction);
        command.Parameters.Add("@Collector", SqlDbType.UniqueIdentifier).Value = collector;
        command.Parameters.Add("@Category", SqlDbType.NVarChar, 100).Value = category;
        command.Parameters.Add("@Device", SqlDbType.NVarChar, 100).Value =
            string.IsNullOrWhiteSpace(deviceId) ? DBNull.Value : deviceId;
        command.Parameters.Add("@Endpoint", SqlDbType.NVarChar, 500).Value =
            string.IsNullOrWhiteSpace(endpoint) ? DBNull.Value : category == "VMware ESXi" ? SourceVMwareEndpoint(endpoint)! : endpoint;
        return await command.ExecuteScalarAsync(token) is true;
    }

    private static async Task ReconcileInventoryAsync(SqlConnection connection, SqlTransaction transaction, Guid collector,
        DateTime revision, DateTime? approval, IReadOnlyList<InventoryCsvRow> rows, CancellationToken token)
    {
        await using (var setup = new SqlCommand("CREATE TABLE #InventorySnapshotDevices (DeviceId nvarchar(100) COLLATE DATABASE_DEFAULT NOT NULL PRIMARY KEY);", connection, transaction))
            await setup.ExecuteNonQueryAsync(token);

        using var keys = new DataTable();
        keys.Columns.Add("DeviceId", typeof(string));
        foreach (var row in rows.Where(row => row.SnapshotCount != 0)) keys.Rows.Add(row.DeviceID);
        using (var copy = new SqlBulkCopy(connection, SqlBulkCopyOptions.Default, transaction))
        {
            copy.DestinationTableName = "#InventorySnapshotDevices";
            await copy.WriteToServerAsync(keys, token);
        }

        const string sql = """
DELETE i FROM dbo.InventoryDevices i
WHERE i.CollectorId=@Collector AND NOT EXISTS (SELECT 1 FROM #InventorySnapshotDevices k WHERE k.DeviceId=i.DeviceId);

SELECT w.WindowsServerId INTO #RemovedWindows FROM dbo.WindowsServers w
WHERE w.CollectorId=@Collector AND NOT EXISTS (
    SELECT 1 FROM dbo.InventoryDevices i WHERE i.CollectorId=@Collector AND i.Category=N'Windows Server' AND i.DeviceId=w.DeviceId);
SELECT h.ServerHardwareId INTO #RemovedHardware FROM dbo.ServerHardware h
WHERE h.CollectorId=@Collector AND NOT EXISTS (
    SELECT 1 FROM dbo.InventoryDevices i WHERE i.CollectorId=@Collector AND i.Category=N'Server Hardware' AND i.DeviceId=h.DeviceId);
SELECT h.ESXiHostId INTO #RemovedEsxi FROM dbo.ESXiHosts h
WHERE h.CollectorId=@Collector AND NOT EXISTS (
    SELECT 1 FROM dbo.InventoryDevices i WHERE i.CollectorId=@Collector AND i.Category=N'VMware ESXi'
    AND (i.IPAddress=h.Endpoint OR i.IPAddress=h.IPAddress OR i.Endpoint=h.Endpoint OR i.FQDN=h.Endpoint));

DELETE m FROM dbo.WindowsDiskMetrics m JOIN #RemovedWindows r ON r.WindowsServerId=m.WindowsServerId;
DELETE m FROM dbo.WindowsMetrics m JOIN #RemovedWindows r ON r.WindowsServerId=m.WindowsServerId;
DELETE o FROM dbo.WindowsEventOccurrences o JOIN #RemovedWindows r ON r.WindowsServerId=o.WindowsServerId;
DELETE e FROM dbo.WindowsEvents e JOIN #RemovedWindows r ON r.WindowsServerId=e.WindowsServerId;
DELETE e FROM dbo.WindowsEventRecords e JOIN #RemovedWindows r ON r.WindowsServerId=e.WindowsServerId;
DELETE w FROM dbo.WindowsServers w JOIN #RemovedWindows r ON r.WindowsServerId=w.WindowsServerId;

DELETE m FROM dbo.ServerHardwareMetrics m JOIN #RemovedHardware r ON r.ServerHardwareId=m.ServerHardwareId;
DELETE e FROM dbo.ServerHardwareEvents e JOIN #RemovedHardware r ON r.ServerHardwareId=e.ServerHardwareId;
DELETE e FROM dbo.ServerHardwareEventRecords e JOIN #RemovedHardware r ON r.ServerHardwareId=e.ServerHardwareId;
DELETE o FROM dbo.EventOccurrenceLedger o JOIN #RemovedHardware r ON r.ServerHardwareId=o.DeviceRowId WHERE o.SourceType='Hardware';
DELETE h FROM dbo.ServerHardware h JOIN #RemovedHardware r ON r.ServerHardwareId=h.ServerHardwareId;

DELETE d FROM dbo.ESXiDatastores d JOIN #RemovedEsxi r ON r.ESXiHostId=d.ESXiHostId;
DELETE m FROM dbo.ESXiMetrics m JOIN #RemovedEsxi r ON r.ESXiHostId=m.ESXiHostId;
DELETE v FROM dbo.VirtualMachines v JOIN #RemovedEsxi r ON r.ESXiHostId=v.ESXiHostId;
DELETE e FROM dbo.VMwareEvents e JOIN #RemovedEsxi r ON r.ESXiHostId=e.ESXiHostId;
DELETE e FROM dbo.VMwareEventRecords e JOIN #RemovedEsxi r ON r.ESXiHostId=e.ESXiHostId;
DELETE o FROM dbo.EventOccurrenceLedger o JOIN #RemovedEsxi r ON r.ESXiHostId=o.DeviceRowId WHERE o.SourceType='VMware';
DELETE h FROM dbo.ESXiHosts h JOIN #RemovedEsxi r ON r.ESXiHostId=h.ESXiHostId;

DELETE b FROM dbo.BackupJobs b
WHERE b.CollectorId=@Collector AND NOT EXISTS (
    SELECT 1 FROM dbo.InventoryDevices i WHERE i.CollectorId=@Collector AND i.Category IN (N'Backup',N'Windows Server')
    AND (i.DeviceId=NULLIF(b.BackupServerDeviceId,'') OR (NULLIF(b.BackupServerDeviceId,'') IS NULL AND
         (i.IPAddress=b.BackupServer OR i.Endpoint=b.BackupServer OR i.FQDN=b.BackupServer))));

UPDATE dbo.Collectors SET InventorySnapshotUtc=@Revision, InventoryApprovalUtc=COALESCE(@Approval,InventoryApprovalUtc), LastHeartbeat=SYSUTCDATETIME() WHERE CollectorId=@Collector;
""";
        await using var command = new SqlCommand(sql, connection, transaction) { CommandTimeout = 180 };
        command.Parameters.Add("@Collector", SqlDbType.UniqueIdentifier).Value = collector;
        command.Parameters.Add("@Revision", SqlDbType.DateTime2).Value = revision;
        command.Parameters.Add("@Approval", SqlDbType.DateTime2).Value = (object?)approval ?? DBNull.Value;
        await command.ExecuteNonQueryAsync(token);
    }

    internal static void ValidateDiskSnapshot(IReadOnlyList<WindowsMetricsCsvRow> rows)
    {
        var head = rows[0];
        int count = head.DiskSnapshotCount.GetValueOrDefault(-1);
        var drives = rows.Where(row => !string.IsNullOrWhiteSpace(row.Drive)).Select(row => row.Drive!).ToList();
        if (count < 0 || count != drives.Count || rows.Count != Math.Max(1, count) ||
            drives.Distinct(StringComparer.OrdinalIgnoreCase).Count() != count ||
            head.Timestamp == default || string.IsNullOrWhiteSpace(head.DeviceID) ||
            rows.Any(row => row.DeviceID != head.DeviceID || row.Timestamp != head.Timestamp || row.DiskSnapshotCount != count))
            throw new InvalidDataException("Windows disk snapshot içeriği eksik veya tutarsız.");
    }

    private static async Task RemoveMissingDisksAsync(SqlConnection connection, SqlTransaction transaction,
        long server, IReadOnlyList<WindowsMetricsCsvRow> rows, CancellationToken token)
    {
        const string sql = """
DELETE d FROM dbo.WindowsDiskMetrics d
WHERE d.WindowsServerId=@Server AND d.CollectedAt<@CollectedAt
AND NOT EXISTS (SELECT 1 FROM OPENJSON(@Drives) WHERE [value]=d.Drive);
""";
        await using var command = new SqlCommand(sql, connection, transaction);
        command.Parameters.Add("@Server", SqlDbType.BigInt).Value = server;
        command.Parameters.Add("@CollectedAt", SqlDbType.DateTime2).Value = rows[0].Timestamp.UtcDateTime;
        command.Parameters.Add("@Drives", SqlDbType.NVarChar, -1).Value =
            System.Text.Json.JsonSerializer.Serialize(rows.Where(row => !string.IsNullOrWhiteSpace(row.Drive)).Select(row => row.Drive));
        await command.ExecuteNonQueryAsync(token);
    }

    internal static bool HasCompleteVMwareSnapshot(IReadOnlyList<VMwareMetricsCsvRow> rows)
    {
        if (rows.Count == 0) return false;
        var first = rows[0];
        var vms = rows.Where(row => row.RecordType == "VirtualMachine").ToList();
        var datastores = rows.Where(row => row.RecordType == "Datastore").ToList();
        return first.Timestamp != default && !string.IsNullOrWhiteSpace(first.Endpoint) &&
            first.VmSnapshotCount == vms.Count && first.DatastoreSnapshotCount == datastores.Count &&
            rows.Count == vms.Count + datastores.Count + 1 &&
            rows.Count(row => row.RecordType == "HostSystem") == 1 &&
            rows.All(row => row.Timestamp == first.Timestamp && row.Endpoint == first.Endpoint &&
                row.VmSnapshotCount == first.VmSnapshotCount && row.DatastoreSnapshotCount == first.DatastoreSnapshotCount &&
                !string.IsNullOrWhiteSpace(row.ObjectName)) &&
            vms.Select(VMwareIdentity).Distinct(StringComparer.OrdinalIgnoreCase).Count() == vms.Count &&
            datastores.Select(VMwareIdentity).Distinct(StringComparer.OrdinalIgnoreCase).Count() == datastores.Count;
    }

    private static string? VMwareIdentity(VMwareMetricsCsvRow row) => string.IsNullOrWhiteSpace(row.ObjectId) ? row.ObjectName : row.ObjectId;

    internal readonly record struct VMwareDeletionCounts(long Existing, long Missing);
    private readonly record struct VMwareObjectCounts(VMwareDeletionCounts Vms, VMwareDeletionCounts Datastores);

    internal static bool CanDeleteVMwareInventory(bool enabled, bool complete, decimal maximumPercent,
        params VMwareDeletionCounts[] scopes) =>
        enabled && complete && maximumPercent is >= 0 and <= 100 &&
        scopes.All(scope => scope.Existing >= 0 && scope.Missing >= 0 && scope.Missing <= scope.Existing &&
            scope.Missing * 100m <= scope.Existing * maximumPercent);

    private static async Task<VMwareObjectCounts> CountMissingVMwareObjectsAsync(SqlConnection connection,
        SqlTransaction transaction, Guid collector, string endpoint, IReadOnlyList<VMwareMetricsCsvRow> rows, CancellationToken token)
    {
        const string sql = """
SELECT COUNT_BIG(*), COUNT_BIG(CASE WHEN (v.LastSeenAt IS NULL OR v.LastSeenAt<@CollectedAt)
    AND observed.[value] IS NULL THEN 1 END)
FROM dbo.VirtualMachines v JOIN dbo.ESXiHosts h ON h.ESXiHostId=v.ESXiHostId
LEFT JOIN (SELECT DISTINCT [value] FROM OPENJSON(@VMs)) observed ON observed.[value]=COALESCE(v.ExternalObjectId,v.VMName)
WHERE h.CollectorId=@Collector AND h.Endpoint=@Endpoint;
SELECT COUNT_BIG(*), COUNT_BIG(CASE WHEN d.CollectedAt<@CollectedAt
    AND observed.[value] IS NULL THEN 1 END)
FROM dbo.ESXiDatastores d JOIN dbo.ESXiHosts h ON h.ESXiHostId=d.ESXiHostId
LEFT JOIN (SELECT DISTINCT [value] FROM OPENJSON(@Datastores)) observed ON observed.[value]=COALESCE(d.ExternalObjectId,d.DatastoreName)
WHERE h.CollectorId=@Collector AND h.Endpoint=@Endpoint;
""";
        await using var command = new SqlCommand(sql, connection, transaction);
        command.Parameters.Add("@Collector", SqlDbType.UniqueIdentifier).Value = collector;
        command.Parameters.Add("@Endpoint", SqlDbType.NVarChar, 255).Value = endpoint;
        AddVMwareObjectSnapshotParameters(command, rows);
        await using var reader = await command.ExecuteReaderAsync(token);
        await reader.ReadAsync(token);
        var vms = new VMwareDeletionCounts(reader.GetInt64(0), reader.GetInt64(1));
        await reader.NextResultAsync(token);
        await reader.ReadAsync(token);
        return new VMwareObjectCounts(vms, new VMwareDeletionCounts(reader.GetInt64(0), reader.GetInt64(1)));
    }

    private static async Task<VMwareDeletionCounts> CountMissingVMwareHostsAsync(SqlConnection connection,
        SqlTransaction transaction, Guid collector, string source, IReadOnlyList<VMwareMetricsCsvRow> rows, CancellationToken token)
    {
        const string sql = """
SELECT COUNT_BIG(*), COUNT_BIG(CASE WHEN (h.LastSeenAt IS NULL OR h.LastSeenAt<@Revision)
    AND observed.[value] IS NULL THEN 1 END)
FROM dbo.ESXiHosts h
LEFT JOIN (SELECT DISTINCT [value] FROM OPENJSON(@Hosts)) observed ON observed.[value]=h.Endpoint
WHERE h.CollectorId=@Collector AND h.IPAddress=@Source;
""";
        await using var command = new SqlCommand(sql, connection, transaction);
        AddVMwareSourceSnapshotParameters(command, collector, source, rows[0].Timestamp.UtcDateTime, rows);
        await using var reader = await command.ExecuteReaderAsync(token);
        await reader.ReadAsync(token);
        return new VMwareDeletionCounts(reader.GetInt64(0), reader.GetInt64(1));
    }

    private static async Task<int> RemoveMissingVMwareObjectsAsync(SqlConnection connection, SqlTransaction transaction,
        long host, IReadOnlyList<VMwareMetricsCsvRow> rows, CancellationToken token)
    {
        const string sql = """
DELETE d FROM dbo.ESXiDatastores d
WHERE d.ESXiHostId=@Host AND d.CollectedAt<@CollectedAt
AND NOT EXISTS (SELECT 1 FROM OPENJSON(@Datastores) WHERE [value]=COALESCE(d.ExternalObjectId,d.DatastoreName));
DELETE v FROM dbo.VirtualMachines v
WHERE v.ESXiHostId=@Host AND (v.LastSeenAt IS NULL OR v.LastSeenAt<@CollectedAt)
AND NOT EXISTS (SELECT 1 FROM OPENJSON(@VMs) WHERE [value]=COALESCE(v.ExternalObjectId,v.VMName));
SELECT @@ROWCOUNT;
""";
        await using var command = new SqlCommand(sql, connection, transaction);
        command.Parameters.Add("@Host", SqlDbType.BigInt).Value = host;
        AddVMwareObjectSnapshotParameters(command, rows);
        return Convert.ToInt32(await command.ExecuteScalarAsync(token));
    }

    private static void AddVMwareObjectSnapshotParameters(SqlCommand command, IReadOnlyList<VMwareMetricsCsvRow> rows)
    {
        command.Parameters.Add("@CollectedAt", SqlDbType.DateTime2).Value = rows[0].Timestamp.UtcDateTime;
        command.Parameters.Add("@Datastores", SqlDbType.NVarChar, -1).Value = System.Text.Json.JsonSerializer.Serialize(
            rows.Where(row => row.RecordType == "Datastore").Select(VMwareIdentity));
        command.Parameters.Add("@VMs", SqlDbType.NVarChar, -1).Value = System.Text.Json.JsonSerializer.Serialize(
            rows.Where(row => row.RecordType == "VirtualMachine").Select(VMwareIdentity));
    }

    internal static IReadOnlyDictionary<string, string?> ExpandHardwareMetrics(string? value)
    {
        var metrics = new Dictionary<string, string?>(StringComparer.OrdinalIgnoreCase);
        foreach (string entry in (value ?? "").Split(';', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries))
        {
            int separator = entry.IndexOf('=');
            string name = separator > 0 ? entry[..separator].Trim() : "";
            if (name.Length == 0 || name.Length > 80 || !char.IsLetter(name[0]) ||
                !name.All(ch => char.IsLetterOrDigit(ch) || ch is '_' or '-') ||
                !metrics.TryAdd(name, entry[(separator + 1)..].Trim()))
                return new Dictionary<string, string?> { ["Summary"] = value };
        }
        return metrics.Count == 0 ? new Dictionary<string, string?> { ["Summary"] = value } : metrics;
    }

    internal static void ValidateHardwareSnapshot(IReadOnlyList<ServerHardwareCsvRow> rows)
    {
        var first = rows[0];
        if (first.Timestamp == default || string.IsNullOrWhiteSpace(first.DeviceID) ||
            rows.Any(row => row.DeviceID != first.DeviceID || row.Timestamp != first.Timestamp ||
                row.ComponentSnapshotCount != rows.Count || string.IsNullOrWhiteSpace(row.Category) || string.IsNullOrWhiteSpace(row.Component)) ||
            rows.Select(row => (row.Category!.ToUpperInvariant(), row.Component!.ToUpperInvariant())).Distinct().Count() != rows.Count)
            throw new InvalidDataException("Hardware component snapshot is incomplete or inconsistent.");
    }

    private static async Task<bool> CanApplyHardwareMetricAsync(SqlConnection connection, SqlTransaction transaction,
        long device, DateTime captured, CancellationToken token)
    {
        const string sql = """
SELECT CAST(CASE WHEN ComponentSnapshotUtc IS NULL OR ComponentSnapshotUtc<=@Captured THEN 1 ELSE 0 END AS bit)
FROM dbo.ServerHardware WITH (UPDLOCK,HOLDLOCK) WHERE ServerHardwareId=@Device;
""";
        await using var command = new SqlCommand(sql, connection, transaction);
        command.Parameters.Add("@Device", SqlDbType.BigInt).Value = device;
        command.Parameters.Add("@Captured", SqlDbType.DateTime2).Value = captured;
        return await command.ExecuteScalarAsync(token) is true;
    }

    private static async Task ApplyHardwareSnapshotAsync(SqlConnection connection, SqlTransaction transaction,
        long device, IReadOnlyList<ServerHardwareCsvRow> rows, CancellationToken token)
    {
        const string sql = """
DELETE m FROM dbo.ServerHardwareMetrics m
WHERE m.ServerHardwareId=@Device AND m.CollectedAt<@Captured AND NOT EXISTS (
    SELECT 1 FROM OPENJSON(@Components) WITH (Category nvarchar(100), Component nvarchar(255), MetricKind nvarchar(80)) c
    WHERE c.Category=m.ComponentType AND c.Component=m.ComponentName AND c.MetricKind=m.MetricKind);
UPDATE dbo.ServerHardware SET ComponentSnapshotUtc=@Captured WHERE ServerHardwareId=@Device
AND (ComponentSnapshotUtc IS NULL OR ComponentSnapshotUtc<@Captured);
""";
        await using var command = new SqlCommand(sql, connection, transaction);
        command.Parameters.Add("@Device", SqlDbType.BigInt).Value = device;
        command.Parameters.Add("@Captured", SqlDbType.DateTime2).Value = rows[0].Timestamp.UtcDateTime;
        command.Parameters.Add("@Components", SqlDbType.NVarChar, -1).Value =
            System.Text.Json.JsonSerializer.Serialize(rows.SelectMany(row => ExpandHardwareMetrics(row.Value).Keys.Select(kind => new { row.Category, row.Component, MetricKind = kind })));
        await command.ExecuteNonQueryAsync(token);
    }

    private async Task ImportHeartbeatAsync(string file, string incoming, string archive, string errors, string connectionString, CancellationToken token)
    {
        Guid collector;
        DateTimeOffset stamp;
        try
        {
            string[] lines = File.ReadAllLines(file);
            if (lines.Length != 2 || lines[0] is not ("CollectorID,Timestamp" or "CollectorID,Timestamp,ImportEpoch"))
                throw new InvalidDataException("Heartbeat CSV must contain exactly one data row.");
            string[] parts = lines[1].Split(',');
            if (parts.Length != lines[0].Split(',').Length || !Guid.TryParse(parts[0], out collector) || collector == Guid.Empty ||
                !Guid.TryParse(Path.GetFileName(Path.GetDirectoryName(file)), out Guid folder) || folder != collector ||
                !DateTimeOffset.TryParseExact(parts[1], "O", System.Globalization.CultureInfo.InvariantCulture,
                    System.Globalization.DateTimeStyles.None, out stamp) || stamp > DateTimeOffset.UtcNow.AddMinutes(2))
                throw new InvalidDataException("Heartbeat Collector identity or timestamp is invalid.");
        }
        catch (InvalidDataException ex)
        {
            logger.LogWarning(ex, "Heartbeat rejected: {File}", file);
            MovePreservingRelativePath(file, incoming, errors);
            return;
        }

        await using var connection = new SqlConnection(connectionString);
        await connection.OpenAsync(token);
        const string sql = """
UPDATE dbo.Collectors SET LastHeartbeat=@Stamp WHERE CollectorId=@Collector AND IsActive=1
AND (LastHeartbeat IS NULL OR LastHeartbeat<@Stamp) AND @Stamp>=DATEADD(MINUTE,-10,SYSUTCDATETIME());
""";
        await using var command = new SqlCommand(sql, connection);
        command.Parameters.Add("@Collector", SqlDbType.UniqueIdentifier).Value = collector;
        command.Parameters.Add("@Stamp", SqlDbType.DateTime2).Value = stamp.UtcDateTime;
        await command.ExecuteNonQueryAsync(token);
        MoveToArchiveByTypeAndCsvDate(file, incoming, archive);
    }

    internal static bool HasCompleteVMwareSource(IReadOnlyList<VMwareMetricsCsvRow> rows)
    {
        if (rows.Count == 0) return false;
        var groups = rows.GroupBy(row => row.Endpoint, StringComparer.OrdinalIgnoreCase).ToList();
        var first = rows[0];
        string? source = SourceVMwareEndpoint(first.Endpoint);
        return !string.IsNullOrWhiteSpace(source) &&
            rows.All(row => row.HostSnapshotCount == groups.Count && row.Timestamp == first.Timestamp &&
                string.Equals(SourceVMwareEndpoint(row.Endpoint), source, StringComparison.OrdinalIgnoreCase)) &&
            groups.All(group => HasCompleteVMwareSnapshot(group.ToList()));
    }

    private static async Task<DateTime?> ReadVMwareSourceRevisionAsync(SqlConnection connection, SqlTransaction transaction,
        Guid collector, string source, CancellationToken token)
    {
        const string sql = """
SELECT SnapshotUtc FROM dbo.VMwareInventoryRevisions WITH (UPDLOCK,HOLDLOCK)
WHERE CollectorId=@Collector AND SourceEndpoint=@Source;
""";
        await using var command = new SqlCommand(sql, connection, transaction);
        command.Parameters.Add("@Collector", SqlDbType.UniqueIdentifier).Value = collector;
        command.Parameters.Add("@Source", SqlDbType.NVarChar, 255).Value = source;
        return await command.ExecuteScalarAsync(token) is DateTime datetime ? datetime : null;
    }

    private static async Task ApplyVMwareSourceSnapshotAsync(SqlConnection connection, SqlTransaction transaction,
        Guid collector, string source, DateTime revision, IReadOnlyList<VMwareMetricsCsvRow> rows, bool deleteAllowed, CancellationToken token)
    {
        const string sql = """
SELECT h.ESXiHostId INTO #UnobservedHosts FROM dbo.ESXiHosts h
WHERE @DeleteAllowed=1 AND h.CollectorId=@Collector AND h.IPAddress=@Source
AND (h.LastSeenAt IS NULL OR h.LastSeenAt<@Revision)
AND NOT EXISTS (SELECT 1 FROM OPENJSON(@Hosts) WHERE [value]=h.Endpoint);
DELETE d FROM dbo.ESXiDatastores d JOIN #UnobservedHosts r ON r.ESXiHostId=d.ESXiHostId;
DELETE m FROM dbo.ESXiMetrics m JOIN #UnobservedHosts r ON r.ESXiHostId=m.ESXiHostId;
DELETE v FROM dbo.VirtualMachines v JOIN #UnobservedHosts r ON r.ESXiHostId=v.ESXiHostId;
DELETE e FROM dbo.VMwareEvents e JOIN #UnobservedHosts r ON r.ESXiHostId=e.ESXiHostId;
DELETE e FROM dbo.VMwareEventRecords e JOIN #UnobservedHosts r ON r.ESXiHostId=e.ESXiHostId;
DELETE o FROM dbo.EventOccurrenceLedger o JOIN #UnobservedHosts r ON r.ESXiHostId=o.DeviceRowId WHERE o.SourceType='VMware';
DELETE h FROM dbo.ESXiHosts h JOIN #UnobservedHosts r ON r.ESXiHostId=h.ESXiHostId;
UPDATE dbo.VMwareInventoryRevisions SET SnapshotUtc=@Revision WHERE CollectorId=@Collector AND SourceEndpoint=@Source;
IF @@ROWCOUNT=0 INSERT dbo.VMwareInventoryRevisions (CollectorId,SourceEndpoint,SnapshotUtc) VALUES (@Collector,@Source,@Revision);
""";
        await using var command = new SqlCommand(sql, connection, transaction);
        AddVMwareSourceSnapshotParameters(command, collector, source, revision, rows);
        command.Parameters.Add("@DeleteAllowed", SqlDbType.Bit).Value = deleteAllowed;
        await command.ExecuteNonQueryAsync(token);
    }

    private static void AddVMwareSourceSnapshotParameters(SqlCommand command, Guid collector, string source,
        DateTime revision, IReadOnlyList<VMwareMetricsCsvRow> rows)
    {
        command.Parameters.Add("@Collector", SqlDbType.UniqueIdentifier).Value = collector;
        command.Parameters.Add("@Source", SqlDbType.NVarChar, 255).Value = source;
        command.Parameters.Add("@Revision", SqlDbType.DateTime2).Value = revision;
        command.Parameters.Add("@Hosts", SqlDbType.NVarChar, -1).Value =
            System.Text.Json.JsonSerializer.Serialize(rows.Where(row => row.RecordType == "HostSystem").Select(row => row.Endpoint));
    }
}
