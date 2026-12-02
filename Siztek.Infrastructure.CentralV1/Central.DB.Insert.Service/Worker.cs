using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using CsvHelper;
using CsvHelper.Configuration;
using Microsoft.Data.SqlClient;

namespace Central.DB.Insert.Service
{
    public partial class Worker(ILogger<Worker> logger, IConfiguration configuration) : BackgroundService
    {
        protected override async Task ExecuteAsync(CancellationToken stoppingToken)
        {
            string incomingPath = configuration["Monitoring:IncomingPath"] ?? @"C:\SiztekMonitoring\Incoming";
            string archivePath = configuration["Monitoring:ArchivePath"] ?? @"C:\SiztekMonitoring\Archives";
            string errorPath = configuration["Monitoring:ErrorPath"] ?? @"C:\SiztekMonitoring\Errors";
            int scanInterval = Math.Max(1, configuration.GetValue<int>("Monitoring:ScanIntervalSeconds", 30));
            int archiveDays = Math.Max(1, configuration.GetValue<int>("Monitoring:ArchiveRetentionDays", 30));
            string connectionString = configuration.GetConnectionString("SiztekMonitoring")
                ?? throw new InvalidOperationException("SQL connection string bulunamadı.");

            Directory.CreateDirectory(incomingPath);
            Directory.CreateDirectory(archivePath);
            Directory.CreateDirectory(errorPath);

            logger.LogInformation("Siztek Monitoring Importer başladı.");

            DateTime lastEventCleanupUtc = DateTime.MinValue;
            DateTime lastArchiveCleanupUtc = DateTime.MinValue;
            while (!stoppingToken.IsCancellationRequested)
            {
                try
                {
                    // Incoming is scanned once. Every CSV is routed by its filename prefix.
                    // Collector timing (5 min / 1 hour / 24 hour) is intentionally irrelevant here.
                    string[] files = Directory.GetFiles(incomingPath, "*.csv", SearchOption.AllDirectories);

                    foreach (string file in files.OrderBy(x => GetCsvType(Path.GetFileName(x)) switch { "InventorySnapshot" or "Inventory" => 0, "WindowsMetrics" or "VMwareMetrics" or "ServerHardwareMetrics" => 1, _ => 2 }).ThenBy(x => x, StringComparer.OrdinalIgnoreCase))
                    {
                        if (stoppingToken.IsCancellationRequested) break;

                        string fileName = Path.GetFileName(file);
                        string csvType = GetCsvType(fileName);

                        if (!await AdmitRegisteredCollectorPacketAsync(file,
                            incomingPath, errorPath, connectionString, stoppingToken))
                            continue;
                        logger.LogInformation("CSV bulundu. Tip: {CsvType} | Dosya: {File}", csvType, file);

                        switch (csvType)
                        {
                            case "Heartbeat":
                                await ImportHeartbeatAsync(file, incomingPath, archivePath, errorPath, connectionString, stoppingToken);
                                break;
                            case "InventorySnapshot":
                            case "Inventory":
                                await ImportInventoryAsync(file, incomingPath, archivePath, errorPath, connectionString, stoppingToken);
                                break;

                            case "WindowsMetrics":
                                await ImportWindowsMetricsAsync(file, incomingPath, archivePath, errorPath, connectionString, stoppingToken);
                                break;

                            case "WindowsEvents":
                                await ImportWindowsEventsAsync(file, incomingPath, archivePath, errorPath, connectionString, stoppingToken);
                                break;

                            case "ServerHardwareMetrics":
                                await ImportServerHardwareMetricsAsync(file, incomingPath, archivePath, errorPath, connectionString, stoppingToken);
                                break;

                            case "ServerHardwareEvents":
                                await ImportServerHardwareEventsAsync(file, incomingPath, archivePath, errorPath, connectionString, stoppingToken);
                                break;

                            case "VMwareMetrics":
                                await ImportVMwareMetricsAsync(file, incomingPath, archivePath, errorPath, connectionString, stoppingToken);
                                break;

                            case "VMwareEvents":
                                await ImportVMwareEventsAsync(file, incomingPath, archivePath, errorPath, connectionString, stoppingToken);
                                break;

                            case "BackupMetrics":
                                await ImportBackupMetricsAsync(file, incomingPath, archivePath, errorPath, connectionString, stoppingToken);
                                break;

                            default:
                                string errorFile = MovePreservingRelativePath(file, incomingPath, errorPath);
                                logger.LogWarning("Taninmayan CSV tipi Errors klasorune tasindi. Dosya: {File} | Error: {ErrorFile}", file, errorFile);
                                break;
                        }
                    }
                }
                catch (Exception ex)
                {
                    logger.LogError(ex, "Incoming klasörü taranırken hata oluştu.");
                }

                // Event retention runs even when no CSV arrives.
                if (DateTime.UtcNow - lastEventCleanupUtc >= TimeSpan.FromHours(1))
                {
                    try
                    {
                        await CleanupEventsAsync(connectionString, stoppingToken);
                        lastEventCleanupUtc = DateTime.UtcNow;
                    }
                    catch (Exception ex) when (!stoppingToken.IsCancellationRequested)
                    {
                        logger.LogError(ex, "Olayların 30 günlük temizlik başarısız.");
                    }
                }

                if (DateTime.UtcNow - lastArchiveCleanupUtc >= TimeSpan.FromHours(1))
                {
                    lastArchiveCleanupUtc = DateTime.UtcNow;
                    try
                    {
                        var options = new EnumerationOptions { RecurseSubdirectories = true, AttributesToSkip = FileAttributes.ReparsePoint };
                        foreach (string file in Directory.EnumerateFiles(archivePath, "*.csv", options))
                        {
                            stoppingToken.ThrowIfCancellationRequested();
                            if (File.GetLastWriteTimeUtc(file) >= lastArchiveCleanupUtc.AddDays(-archiveDays))
                                continue;
                            try { File.Delete(file); }
                            catch (Exception ex) { logger.LogWarning(ex, "Arşiv CSV temizlenemedi: {File}", file); }
                        }
                    }
                    catch (Exception ex) when (!stoppingToken.IsCancellationRequested)
                    {
                        logger.LogWarning(ex, "Arşiv taranamadı: {ArchivePath}", archivePath);
                    }
                }

                // Recalculate health even when no new CSV arrives (stale detection).
                try
                {
                    await RefreshInventoryHealthAsync(connectionString, stoppingToken);
                }
                catch (Exception ex) when (!stoppingToken.IsCancellationRequested)
                {
                    logger.LogError(ex, "Inventory health refresh başarısız.");
                }

                await Task.Delay(TimeSpan.FromSeconds(scanInterval), stoppingToken);
            }
        }

        private async Task ImportInventoryAsync(string filePath, string incomingRoot, string archiveRoot,
            string errorRoot, string connectionString, CancellationToken cancellationToken)
        {
            logger.LogInformation("Inventory import başladı: {file}", filePath);

            try
            {
                bool full = GetCsvType(Path.GetFileName(filePath)) == "InventorySnapshot";
                List<InventoryCsvRow> rows = ReadInventoryCsv(filePath, full);
                if (rows.Count == 0) throw new InvalidOperationException("Inventory.csv içinde veri satırı yok.");

                Guid collectorId = rows[0].CollectorID;
                if (rows.Any(x => x.CollectorID != collectorId))
                    throw new InvalidOperationException("Aynı Inventory.csv içinde birden fazla CollectorID bulundu.");

                await using SqlConnection connection = new(connectionString);
                await connection.OpenAsync(cancellationToken);
                await EnsureCollectorExistsAsync(connection, collectorId, cancellationToken);

                await using SqlTransaction transaction =
                    (SqlTransaction)await connection.BeginTransactionAsync(cancellationToken);

                try
                {
                    DateTime? applied = await LockInventoryRevisionAsync(connection, transaction, collectorId, cancellationToken);
                    DateTime? revision = full ? ValidateSnapshot(rows, Path.GetFileName(Path.GetDirectoryName(filePath)), DateTimeOffset.UtcNow) : null;
                    DateTime? approval = full ? rows[0].ScopeApprovedUtc?.UtcDateTime : null;
                    DateTime? appliedApproval = full ? await ReadInventoryApprovalAsync(connection, transaction, collectorId, cancellationToken) : null;
                    bool apply = CanApplyInventoryRevision(applied, appliedApproval, revision, approval);
                    int inserted = 0, updated = 0, skipped = apply ? 0 : rows.Count;

                    foreach (InventoryCsvRow row in apply ? rows.Where(row => row.SnapshotCount != 0) : Enumerable.Empty<InventoryCsvRow>())
                    {
                        if (string.IsNullOrWhiteSpace(row.DeviceID))
                        {
                            skipped++;
                            continue;
                        }

                        bool exists = await InventoryExistsAsync(connection, transaction, row.CollectorID, row.DeviceID, cancellationToken);
                        if (exists)
                        {
                            await UpdateInventoryAsync(connection, transaction, row, cancellationToken);
                            updated++;
                        }
                        else
                        {
                            await InsertInventoryAsync(connection, transaction, row, cancellationToken);
                            inserted++;
                        }
                        await SyncWindowsSecondaryIpsAsync(connection, transaction, row, cancellationToken);
                    }

                    if (apply && revision.HasValue)
                        await ReconcileInventoryAsync(connection, transaction, collectorId, revision.Value, approval, rows, cancellationToken);

                    await transaction.CommitAsync(cancellationToken);
                    string archivedFile = MoveToArchiveByTypeAndCsvDate(filePath, incomingRoot, archiveRoot);

                    logger.LogInformation("Inventory başarılı. Insert: {inserted}, Update: {updated}, Skip: {skipped}, Archive: {archive}",
                        inserted, updated, skipped, archivedFile);
                }
                catch
                {
                    if (transaction.Connection is not null)
                        await transaction.RollbackAsync(CancellationToken.None);
                    throw;
                }
            }
            catch (Exception ex)
            {
                logger.LogError(ex, "Inventory import BAŞARISIZ: {file}", filePath);
                try
                {
                    string errorFile = MovePreservingRelativePath(filePath, incomingRoot, errorRoot);
                    logger.LogWarning("Hatalı dosya Errors klasörüne taşındı: {file}", errorFile);
                }
                catch (Exception moveEx)
                {
                    logger.LogError(moveEx, "Hatalı CSV Errors klasörüne taşınamadı: {file}", filePath);
                }
            }
        }


        private async Task ImportWindowsMetricsAsync(string filePath, string incomingRoot, string archiveRoot,
            string errorRoot, string connectionString, CancellationToken cancellationToken)
        {
            logger.LogInformation("WindowsMetrics import başladı: {file}", filePath);

            try
            {
                List<WindowsMetricsCsvRow> rows = ReadWindowsMetricsCsv(filePath);
                if (rows.Count == 0) throw new InvalidOperationException("WindowsMetrics CSV içinde veri satırı yok.");

                bool fullDisks = rows.Any(row => row.DiskSnapshotCount.HasValue);
                if (fullDisks) ValidateDiskSnapshot(rows);
                Guid collectorId = rows[0].CollectorID;
                if (rows.Any(x => x.CollectorID != collectorId))
                    throw new InvalidOperationException("Aynı WindowsMetrics CSV içinde birden fazla CollectorID bulundu.");

                await using SqlConnection connection = new(connectionString);
                await connection.OpenAsync(cancellationToken);
                await EnsureCollectorExistsAsync(connection, collectorId, cancellationToken);

                int siteId = await GetCollectorSiteIdAsync(connection, collectorId, cancellationToken);

                await using SqlTransaction transaction =
                    (SqlTransaction)await connection.BeginTransactionAsync(cancellationToken);

                try
                {
                    int serverInserted = 0, serverUpdated = 0;
                    int metricInserted = 0, metricSkipped = 0;
                    int diskInserted = 0, diskSkipped = 0;
                    int invalidSkipped = 0;

                    long? diskSnapshotServer = null;
                    foreach (WindowsMetricsCsvRow row in rows)
                    {
                        if (!await IsInventoryTargetAsync(connection, transaction, collectorId, "Windows Server", row.DeviceID, null, cancellationToken))
                        { invalidSkipped++; continue; }
                        if (string.IsNullOrWhiteSpace(row.DeviceID))
                        {
                            invalidSkipped++;
                            continue;
                        }

                        long? serverId = await GetWindowsServerIdAsync(
                            connection, transaction, row.CollectorID, row.DeviceID, cancellationToken);

                        if (serverId.HasValue && await WindowsMetricExistsAsync(connection, transaction, serverId.Value,
                            row.Timestamp.UtcDateTime, cancellationToken, strict: true))
                        { metricSkipped++; continue; }
                        if (serverId.HasValue)
                        {
                            await UpdateWindowsServerAsync(connection, transaction, serverId.Value, row, cancellationToken);
                            serverUpdated++;
                        }
                        else
                        {
                            serverId = await InsertWindowsServerAsync(
                                connection, transaction, siteId, row, cancellationToken);
                            serverInserted++;
                        }

                        DateTime collectedAt = row.Timestamp.UtcDateTime;
                        if (fullDisks) diskSnapshotServer = serverId;

                        bool metricExists = await WindowsMetricExistsAsync(
                            connection, transaction, serverId.Value, collectedAt, cancellationToken);

                        if (metricExists)
                        {
                            metricSkipped++;
                        }
                        else
                        {
                            await UpsertWindowsMetricAsync(
                                connection, transaction, serverId.Value, collectedAt, row, cancellationToken);
                            metricInserted++;
                        }

                        if (!string.IsNullOrWhiteSpace(row.Drive))
                        {
                            bool diskExists = await WindowsDiskMetricExistsAsync(
                                connection, transaction, serverId.Value, collectedAt, row.Drive, cancellationToken);

                            if (diskExists)
                            {
                                diskSkipped++;
                            }
                            else
                            {
                                await UpsertWindowsDiskMetricAsync(
                                    connection, transaction, serverId.Value, collectedAt, row, cancellationToken);
                                diskInserted++;
                            }
                        }
                    }

                    if (diskSnapshotServer.HasValue)
                        await RemoveMissingDisksAsync(connection, transaction, diskSnapshotServer.Value, rows, cancellationToken);
                    await transaction.CommitAsync(cancellationToken);
                    string archivedFile = MoveToArchiveByTypeAndCsvDate(filePath, incomingRoot, archiveRoot);

                    logger.LogInformation(
                        "WindowsMetrics başarılı. Server Insert: {serverInserted}, Server Update: {serverUpdated}, " +
                        "Metric Upsert: {metricInserted}, Metric Stale/Duplicate Skip: {metricSkipped}, " +
                        "Disk Upsert: {diskInserted}, Disk Stale/Duplicate Skip: {diskSkipped}, Invalid Skip: {invalidSkipped}, Archive: {archive}",
                        serverInserted, serverUpdated, metricInserted, metricSkipped,
                        diskInserted, diskSkipped, invalidSkipped, archivedFile);
                }
                catch
                {
                    if (transaction.Connection is not null)
                        await transaction.RollbackAsync(CancellationToken.None);
                    throw;
                }
            }
            catch (Exception ex)
            {
                logger.LogError(ex, "WindowsMetrics import BAŞARISIZ: {file}", filePath);
                try
                {
                    string errorFile = MovePreservingRelativePath(filePath, incomingRoot, errorRoot);
                    logger.LogWarning("Hatalı dosya Errors klasörüne taşındı: {file}", errorFile);
                }
                catch (Exception moveEx)
                {
                    logger.LogError(moveEx, "Hatalı CSV Errors klasörüne taşınamadı: {file}", filePath);
                }
            }
        }

        private static List<WindowsMetricsCsvRow> ReadWindowsMetricsCsv(string filePath)
        {
            CsvConfiguration config = new(CultureInfo.InvariantCulture)
            {
                HasHeaderRecord = true,
                Delimiter = ",",
                TrimOptions = TrimOptions.Trim,
                MissingFieldFound = null,
                HeaderValidated = null,
                DetectColumnCountChanges = true
            };

            using StreamReader reader = new(filePath);
            using CsvReader csv = new(reader, config);
            ReadRequiredHeader(csv, "CollectorID", "Timestamp", "DeviceID", "CPUPercent", "RAMUsedPercent", "Drive");
            return csv.GetRecords<WindowsMetricsCsvRow>().ToList();
        }

        private static async Task<int> GetCollectorSiteIdAsync(SqlConnection connection, Guid collectorId,
            CancellationToken cancellationToken)
        {
            const string sql = "SELECT SiteId FROM dbo.Collectors WHERE CollectorId=@CollectorId AND IsActive=1;";
            await using SqlCommand command = new(sql, connection);
            command.Parameters.AddWithValue("@CollectorId", collectorId);
            object? result = await command.ExecuteScalarAsync(cancellationToken);
            if (result is null || result == DBNull.Value)
                throw new InvalidOperationException($"Collector için SiteId bulunamadı: {collectorId}");
            return Convert.ToInt32(result);
        }

        private static async Task<long?> GetWindowsServerIdAsync(SqlConnection connection, SqlTransaction transaction,
            Guid collectorId, string deviceId, CancellationToken cancellationToken)
        {
            const string sql = """
SELECT TOP (1) WindowsServerId
FROM dbo.WindowsServers
WHERE CollectorId=@CollectorId AND DeviceId=@DeviceId;
""";
            await using SqlCommand command = new(sql, connection, transaction);
            command.Parameters.AddWithValue("@CollectorId", collectorId);
            command.Parameters.AddWithValue("@DeviceId", deviceId);
            object? result = await command.ExecuteScalarAsync(cancellationToken);
            return result is null || result == DBNull.Value ? null : Convert.ToInt64(result);
        }

        private static async Task<long> InsertWindowsServerAsync(SqlConnection connection, SqlTransaction transaction,
            int siteId, WindowsMetricsCsvRow row, CancellationToken cancellationToken)
        {
            await RejectNewWindowsIdentityCollisionAsync(connection, transaction, row.CollectorID,
                row.DeviceID, row.FQDN, cancellationToken);
            const string sql = """
INSERT INTO dbo.WindowsServers
(SiteId,CollectorId,DeviceId,HostName,FQDN,IPAddress,OperatingSystem,CPUName,CPUCores,RAMTotalGB,WinmgmtStatus,EventLogStatus,ServerStatus,OtherIPAddresses)
OUTPUT INSERTED.WindowsServerId
VALUES
(@SiteId,@CollectorId,@DeviceId,@HostName,@FQDN,
 COALESCE((SELECT TOP (1) NULLIF(LTRIM(RTRIM(i.IPAddress)), '')
           FROM dbo.InventoryDevices i
           WHERE i.CollectorId=@CollectorId AND i.DeviceId=@DeviceId
             AND i.Category='Windows Server'), @IPAddress),
 @OperatingSystem,@CPUName,@CPUCores,@RAMTotalGB,@WinmgmtStatus,@EventLogStatus,@ServerStatus,
 (SELECT TOP (1) OtherIPAddresses FROM dbo.InventoryDevices WHERE CollectorId=@CollectorId AND DeviceId=@DeviceId));
""";
            await using SqlCommand command = new(sql, connection, transaction);
            command.Parameters.AddWithValue("@SiteId", siteId);
            AddWindowsServerParameters(command, row);
            object? result = await command.ExecuteScalarAsync(cancellationToken);
            return Convert.ToInt64(result);
        }

        private static async Task UpdateWindowsServerAsync(SqlConnection connection, SqlTransaction transaction,
            long serverId, WindowsMetricsCsvRow row, CancellationToken cancellationToken)
        {
            const string sql = """
UPDATE dbo.WindowsServers SET
HostName=@HostName,
FQDN=@FQDN,
IPAddress=COALESCE((SELECT TOP (1) NULLIF(LTRIM(RTRIM(i.IPAddress)), '')
                    FROM dbo.InventoryDevices i
                    WHERE i.CollectorId=@CollectorId AND i.DeviceId=@DeviceId
                      AND i.Category='Windows Server'), @IPAddress),
OperatingSystem=@OperatingSystem,
CPUName=@CPUName,
CPUCores=@CPUCores,
RAMTotalGB=@RAMTotalGB,
WinmgmtStatus=@WinmgmtStatus,
EventLogStatus=@EventLogStatus,
ServerStatus=@ServerStatus,
OtherIPAddresses=CASE WHEN EXISTS (SELECT 1 FROM dbo.InventoryDevices
                          WHERE CollectorId=@CollectorId AND DeviceId=@DeviceId)
                          THEN (SELECT TOP (1) OtherIPAddresses FROM dbo.InventoryDevices
                                WHERE CollectorId=@CollectorId AND DeviceId=@DeviceId)
                          ELSE OtherIPAddresses END
WHERE WindowsServerId=@WindowsServerId;
""";
            await using SqlCommand command = new(sql, connection, transaction);
            command.Parameters.AddWithValue("@WindowsServerId", serverId);
            AddWindowsServerParameters(command, row);
            await command.ExecuteNonQueryAsync(cancellationToken);
        }

        private static void AddWindowsServerParameters(SqlCommand command, WindowsMetricsCsvRow row)
        {
            command.Parameters.AddWithValue("@CollectorId", row.CollectorID);
            command.Parameters.AddWithValue("@DeviceId", row.DeviceID);
            AddNullable(command, "@HostName", row.HostName);
            AddNullable(command, "@FQDN", row.FQDN);
            AddNullable(command, "@IPAddress", row.HostIP);
            AddNullable(command, "@OperatingSystem", row.OS);
            AddNullable(command, "@CPUName", row.CPUName);
            command.Parameters.AddWithValue("@CPUCores", (object?)row.CPUCores ?? DBNull.Value);
            command.Parameters.AddWithValue("@RAMTotalGB", (object?)row.RAMTotalGB ?? DBNull.Value);
            AddNullable(command, "@WinmgmtStatus", row.Winmgmt);
            AddNullable(command, "@EventLogStatus", row.EventLog);
            AddNullable(command, "@ServerStatus", row.LanmanServer);
        }

        private static async Task<bool> WindowsMetricExistsAsync(SqlConnection connection, SqlTransaction transaction,
            long serverId, DateTime collectedAt, CancellationToken cancellationToken, bool strict = false)
        {
            const string sql = """
SELECT COUNT(1)
FROM dbo.WindowsMetrics WITH (UPDLOCK,HOLDLOCK)
WHERE WindowsServerId=@WindowsServerId AND (CollectedAt>@CollectedAt OR (@Strict=0 AND CollectedAt=@CollectedAt));
""";
            await using SqlCommand command = new(sql, connection, transaction);
            command.Parameters.AddWithValue("@WindowsServerId", serverId);
            command.Parameters.Add("@CollectedAt", System.Data.SqlDbType.DateTime2).Value = collectedAt;
            command.Parameters.Add("@Strict", System.Data.SqlDbType.Bit).Value = strict;
            return Convert.ToInt32(await command.ExecuteScalarAsync(cancellationToken)) > 0;
        }

        private static async Task UpsertWindowsMetricAsync(SqlConnection connection, SqlTransaction transaction,
            long serverId, DateTime collectedAt, WindowsMetricsCsvRow row, CancellationToken cancellationToken)
        {
            const string sql = """
UPDATE dbo.WindowsMetrics
SET CollectedAt=@CollectedAt, CpuPercent=@CpuPercent, MemoryPercent=@MemoryPercent,
    UptimeSeconds=@UptimeSeconds, MetricName=NULL, MetricValue=NULL, MetricUnit=NULL
WHERE WindowsServerId=@WindowsServerId;
IF @@ROWCOUNT=0
INSERT INTO dbo.WindowsMetrics
(WindowsServerId,CollectedAt,CpuPercent,MemoryPercent,UptimeSeconds,MetricName,MetricValue)
VALUES
(@WindowsServerId,@CollectedAt,@CpuPercent,@MemoryPercent,@UptimeSeconds,NULL,NULL);
""";
            await using SqlCommand command = new(sql, connection, transaction);
            command.Parameters.AddWithValue("@WindowsServerId", serverId);
            command.Parameters.Add("@CollectedAt", System.Data.SqlDbType.DateTime2).Value = collectedAt;
            command.Parameters.AddWithValue("@CpuPercent", (object?)row.CPUPercent ?? DBNull.Value);
            command.Parameters.AddWithValue("@MemoryPercent", (object?)row.RAMUsedPercent ?? DBNull.Value);

            long? uptimeSeconds = row.UptimeHours.HasValue
                ? (long?)Math.Round(row.UptimeHours.Value * 3600m, MidpointRounding.AwayFromZero)
                : null;
            command.Parameters.AddWithValue("@UptimeSeconds", (object?)uptimeSeconds ?? DBNull.Value);

            await command.ExecuteNonQueryAsync(cancellationToken);
        }

        private static async Task<bool> WindowsDiskMetricExistsAsync(SqlConnection connection, SqlTransaction transaction,
            long serverId, DateTime collectedAt, string drive, CancellationToken cancellationToken)
        {
            const string sql = """
SELECT COUNT(1)
FROM dbo.WindowsDiskMetrics WITH (UPDLOCK,HOLDLOCK)
WHERE WindowsServerId=@WindowsServerId AND CollectedAt>=@CollectedAt AND Drive=@Drive;
""";
            await using SqlCommand command = new(sql, connection, transaction);
            command.Parameters.AddWithValue("@WindowsServerId", serverId);
            command.Parameters.Add("@CollectedAt", System.Data.SqlDbType.DateTime2).Value = collectedAt;
            command.Parameters.AddWithValue("@Drive", drive);
            return Convert.ToInt32(await command.ExecuteScalarAsync(cancellationToken)) > 0;
        }

        private static async Task UpsertWindowsDiskMetricAsync(SqlConnection connection, SqlTransaction transaction,
            long serverId, DateTime collectedAt, WindowsMetricsCsvRow row, CancellationToken cancellationToken)
        {
            const string sql = """
UPDATE dbo.WindowsDiskMetrics
SET CollectedAt=@CollectedAt, DiskSizeGB=@DiskSizeGB, DiskFreeGB=@DiskFreeGB, DiskUsedPercent=@DiskUsedPercent
WHERE WindowsServerId=@WindowsServerId AND Drive=@Drive;
IF @@ROWCOUNT=0
INSERT INTO dbo.WindowsDiskMetrics
(WindowsServerId,CollectedAt,Drive,DiskSizeGB,DiskFreeGB,DiskUsedPercent)
VALUES
(@WindowsServerId,@CollectedAt,@Drive,@DiskSizeGB,@DiskFreeGB,@DiskUsedPercent);
""";
            await using SqlCommand command = new(sql, connection, transaction);
            command.Parameters.AddWithValue("@WindowsServerId", serverId);
            command.Parameters.Add("@CollectedAt", System.Data.SqlDbType.DateTime2).Value = collectedAt;
            command.Parameters.AddWithValue("@Drive", row.Drive!);
            command.Parameters.AddWithValue("@DiskSizeGB", (object?)row.DiskSizeGB ?? DBNull.Value);
            command.Parameters.AddWithValue("@DiskFreeGB", (object?)row.DiskFreeGB ?? DBNull.Value);
            command.Parameters.AddWithValue("@DiskUsedPercent", (object?)row.DiskUsedPercent ?? DBNull.Value);
            await command.ExecuteNonQueryAsync(cancellationToken);
        }


        private async Task ImportWindowsEventsAsync(string filePath, string incomingRoot, string archiveRoot,
            string errorRoot, string connectionString, CancellationToken cancellationToken)
        {
            logger.LogInformation("WindowsEvents import başladı: {file}", filePath);
            try
            {
                List<WindowsEventCsvRow> rows = ReadWindowsEventsCsv(filePath);
                if (rows.Count == 0) throw new InvalidOperationException("WindowsEvents CSV içinde veri satırı yok.");

                Guid collectorId = rows[0].CollectorID;
                if (rows.Any(x => x.CollectorID != collectorId))
                    throw new InvalidOperationException("Aynı WindowsEvents CSV içinde birden fazla CollectorID bulundu.");

                await using SqlConnection connection = new(connectionString);
                await connection.OpenAsync(cancellationToken);
                await EnsureCollectorExistsAsync(connection, collectorId, cancellationToken);
                int siteId = await GetCollectorSiteIdAsync(connection, collectorId, cancellationToken);

                await using SqlTransaction transaction =
                    (SqlTransaction)await connection.BeginTransactionAsync(cancellationToken);
                try
                {
                    int groupsInserted = 0, occurrencesInserted = 0, duplicateSkipped = 0;
                    int oldSkipped = 0, invalidSkipped = 0, serverNotFoundSkipped = 0;
                    DateTime cutoffUtc = DateTime.UtcNow.AddDays(-30);

                    foreach (WindowsEventCsvRow row in rows)
                    {
                        if (!await IsInventoryTargetAsync(connection, transaction, collectorId, "Windows Server", row.DeviceID, null, cancellationToken))
                        { invalidSkipped++; continue; }
                        if (string.IsNullOrWhiteSpace(row.DeviceID) ||
                            string.IsNullOrWhiteSpace(row.LogName) ||
                            string.IsNullOrWhiteSpace(row.RecordNumber))
                        {
                            invalidSkipped++;
                            continue;
                        }

                        DateTime eventTimeUtc = row.Timestamp.UtcDateTime;
                        if (eventTimeUtc < cutoffUtc)
                        {
                            oldSkipped++;
                            continue;
                        }

                        long? serverId = await GetWindowsServerIdAsync(
                            connection, transaction, row.CollectorID, row.DeviceID, cancellationToken);
                        if (!serverId.HasValue)
                        {
                            // Windows Event may arrive before its first WindowsMetrics packet.
                            // Create only the registered Collector's server identity; the
                            // metrics importer will enrich it when its own packet arrives.
                            serverId = await InsertWindowsServerFromEventAsync(
                                connection, transaction, siteId, row, cancellationToken);
                        }

                        // A CSV replay must not increase the counter.
                        if (await WindowsEventOccurrenceExistsAsync(connection, transaction,
                                serverId.Value, row.LogName!, NormalizeRecordNumber(row.RecordNumber!), eventTimeUtc,
                                cancellationToken))
                        {
                            duplicateSkipped++;
                            continue;
                        }

                        byte[] eventHash = ComputeWindowsEventHash(row);
                        long? groupId = await FindWindowsEventGroupAsync(
                            connection, transaction, serverId.Value, eventHash, cancellationToken);
                        if (!groupId.HasValue)
                        {
                            groupId = await InsertWindowsEventGroupAsync(
                                connection, transaction, serverId.Value, row, eventHash, eventTimeUtc, cancellationToken);
                            groupsInserted++;
                        }
                        else
                        {
                            await UpdateWindowsEventGroupAsync(
                                connection, transaction, groupId.Value, row, eventTimeUtc, cancellationToken);
                        }

                        await InsertWindowsEventOccurrenceAsync(
                            connection, transaction, groupId.Value, serverId.Value, row.LogName!,
                            NormalizeRecordNumber(row.RecordNumber!), eventTimeUtc, cancellationToken);
                        occurrencesInserted++;
                    }

                    await transaction.CommitAsync(cancellationToken);
                    string archivedFile = MoveToArchiveByTypeAndCsvDate(filePath, incomingRoot, archiveRoot);
                    logger.LogInformation(
                        "WindowsEvents başarılı. Yeni grup: {groups}, Yeni olay: {events}, " +
                        "Tekrar CSV: {duplicates}, 30 gün dışı: {old}, Sunucu bulunamadı: {missing}, " +
                        "Geçersiz: {invalid}, Arşiv: {archive}",
                        groupsInserted, occurrencesInserted, duplicateSkipped, oldSkipped,
                        serverNotFoundSkipped, invalidSkipped, archivedFile);
                }
                catch
                {
                    if (transaction.Connection is not null)
                        await transaction.RollbackAsync(CancellationToken.None);
                    throw;
                }
            }
            catch (Exception ex)
            {
                logger.LogError(ex, "WindowsEvents import BAŞARISIZ: {file}", filePath);
                try
                {
                    string errorFile = MovePreservingRelativePath(filePath, incomingRoot, errorRoot);
                    logger.LogWarning("Hatalı dosya Errors klasörüne taşındı: {file}", errorFile);
                }
                catch (Exception moveEx)
                {
                    logger.LogError(moveEx, "Hatalı CSV Errors klasörüne taşınamadı: {file}", filePath);
                }
            }
        }

        private static List<WindowsEventCsvRow> ReadWindowsEventsCsv(string filePath)
        {
            CsvConfiguration config = new(CultureInfo.InvariantCulture)
            {
                HasHeaderRecord = true,
                Delimiter = ",",
                TrimOptions = TrimOptions.Trim,
                MissingFieldFound = null,
                HeaderValidated = null,
                DetectColumnCountChanges = true
            };
            using StreamReader reader = new(filePath);
            using CsvReader csv = new(reader, config);
            ReadRequiredHeader(csv, "CollectorID", "Timestamp", "DeviceID", "LogName", "RecordNumber", "EventID", "Source");
            var rows = csv.GetRecords<WindowsEventCsvRow>().ToList();
            foreach (var row in rows)
            {
                if (int.TryParse(row.EventCode, NumberStyles.Integer, CultureInfo.InvariantCulture, out int native))
                    row.EventID = native;
                else if (row.EventCode == "CollectionFailure" && row.Source == "SiztekCollector" && row.LogName == "Monitoring")
                    row.IsCollectionFailure = true;
                else if (!string.IsNullOrWhiteSpace(row.EventCode))
                    throw new InvalidDataException($"Unsupported Windows EventID: {row.EventCode}");
            }
            return rows;
        }

        // SQL occurrence schema uses BIGINT. Preserve native event record numbers;
        // map synthetic source IDs into the negative range deterministically.
        // Include the full synthetic ID in the digest; collisions remain theoretically possible.
        private static long NormalizeRecordNumber(string value)
        {
            value = value.Trim();
            if (long.TryParse(value, NumberStyles.Integer, CultureInfo.InvariantCulture, out long number))
                return number;
            byte[] digest = SHA256.HashData(Encoding.UTF8.GetBytes(value));
            ulong bits = System.Buffers.Binary.BinaryPrimitives.ReadUInt64BigEndian(digest.AsSpan(0, 8));
            return -1L - (long)(bits & 0x7FFFFFFFFFFFFFFFUL);
        }

        // Group identity is stable across CSV replays and across different RecordNumbers.
        // Synthetic collection failures have their own group and use NULL in the SQL integer column.
        private static byte[] ComputeWindowsEventHash(WindowsEventCsvRow row)
        {
            static string Field(string? value) => value?.Trim() ?? "";
            string key = string.Join("\u001f",
                Field(row.LogName).ToUpperInvariant(),
                row.IsCollectionFailure ? "CollectionFailure" : row.EventID?.ToString(CultureInfo.InvariantCulture) ?? "",
                Field(row.Source).ToUpperInvariant());
            return SHA256.HashData(Encoding.UTF8.GetBytes(key));
        }

        private static async Task<long> InsertWindowsServerFromEventAsync(
            SqlConnection connection, SqlTransaction transaction, int siteId,
            WindowsEventCsvRow row, CancellationToken cancellationToken)
        {
            await RejectNewWindowsIdentityCollisionAsync(connection, transaction, row.CollectorID,
                row.DeviceID, row.FQDN, cancellationToken);
            // This path is used only after AdmitRegisteredCollectorPacketAsync and
            // IsInventoryTargetAsync validation. No event counter changes are made here.
            const string sql = """
INSERT dbo.WindowsServers(SiteId,CollectorId,DeviceId,HostName,FQDN,IPAddress)
OUTPUT INSERTED.WindowsServerId
VALUES(@SiteId,@CollectorId,@DeviceId,@HostName,@FQDN,@HostIP);
""";
            await using var command = new SqlCommand(sql, connection, transaction);
            command.Parameters.AddWithValue("@SiteId", siteId);
            command.Parameters.AddWithValue("@CollectorId", row.CollectorID);
            command.Parameters.AddWithValue("@DeviceId", row.DeviceID);
            command.Parameters.AddWithValue("@HostName", string.IsNullOrWhiteSpace(row.HostName)
                ? row.DeviceID : row.HostName);
            AddNullable(command, "@FQDN", row.FQDN);
            AddNullable(command, "@HostIP", row.HostIP);
            return Convert.ToInt64(await command.ExecuteScalarAsync(cancellationToken));
        }

        private static async Task<bool> WindowsEventOccurrenceExistsAsync(
            SqlConnection connection, SqlTransaction transaction, long serverId, string logName,
            long recordNumber, DateTime eventTimeUtc, CancellationToken cancellationToken)
        {
            const string sql = """
SELECT TOP (1) 1 FROM dbo.WindowsEventOccurrences WITH (UPDLOCK, HOLDLOCK)
WHERE WindowsServerId=@ServerId AND LogName=@LogName
  AND RecordNumber=@RecordNumber AND EventTime=@EventTime;
""";
            await using SqlCommand command = new(sql, connection, transaction);
            command.Parameters.AddWithValue("@ServerId", serverId);
            command.Parameters.AddWithValue("@LogName", logName);
            command.Parameters.AddWithValue("@RecordNumber", recordNumber);
            command.Parameters.Add("@EventTime", System.Data.SqlDbType.DateTime2).Value = eventTimeUtc;
            return await command.ExecuteScalarAsync(cancellationToken) is not null;
        }

        private static async Task<long?> FindWindowsEventGroupAsync(
            SqlConnection connection, SqlTransaction transaction, long serverId, byte[] hash,
            CancellationToken cancellationToken)
        {
            const string sql = """
SELECT TOP (1) WindowsEventId FROM dbo.WindowsEvents WITH (UPDLOCK, HOLDLOCK)
WHERE WindowsServerId=@ServerId AND EventHash=@EventHash
ORDER BY WindowsEventId;
""";
            await using SqlCommand command = new(sql, connection, transaction);
            command.Parameters.AddWithValue("@ServerId", serverId);
            command.Parameters.Add("@EventHash", System.Data.SqlDbType.Binary, 32).Value = hash;
            object? result = await command.ExecuteScalarAsync(cancellationToken);
            return result is null || result is DBNull ? null : Convert.ToInt64(result);
        }

        private static async Task<long> InsertWindowsEventGroupAsync(
            SqlConnection connection, SqlTransaction transaction, long serverId, WindowsEventCsvRow row,
            byte[] hash, DateTime eventTimeUtc, CancellationToken cancellationToken)
        {
            const string sql = """
INSERT INTO dbo.WindowsEvents
(WindowsServerId,EventTime,LogName,EventId,Level,Provider,Message,CollectedAt,
 RecordNumber,FirstSeen,LastSeen,RepeatCount,EventHash)
OUTPUT INSERTED.WindowsEventId
VALUES
(@ServerId,@EventTime,@LogName,@EventId,@Level,@Provider,@Message,@CollectedAt,
 @RecordNumber,@EventTime,@EventTime,1,@EventHash);
""";
            await using SqlCommand command = new(sql, connection, transaction);
            command.Parameters.AddWithValue("@ServerId", serverId);
            command.Parameters.Add("@EventTime", System.Data.SqlDbType.DateTime2).Value = eventTimeUtc;
            AddNullable(command, "@LogName", row.LogName);
            command.Parameters.Add("@EventId", System.Data.SqlDbType.Int).Value = (object?)row.EventID ?? DBNull.Value;
            AddNullable(command, "@Level", row.Level);
            AddNullable(command, "@Provider", row.Source);
            AddNullable(command, "@Message", row.Message);
            command.Parameters.AddWithValue("@CollectedAt", DateTime.UtcNow);
            command.Parameters.AddWithValue("@RecordNumber", NormalizeRecordNumber(row.RecordNumber!));
            command.Parameters.Add("@EventHash", System.Data.SqlDbType.Binary, 32).Value = hash;
            return Convert.ToInt64(await command.ExecuteScalarAsync(cancellationToken));
        }

        private static async Task UpdateWindowsEventGroupAsync(
            SqlConnection connection, SqlTransaction transaction, long groupId, WindowsEventCsvRow row, DateTime eventTimeUtc,
            CancellationToken cancellationToken)
        {
            const string sql = """
UPDATE dbo.WindowsEvents
SET RepeatCount=RepeatCount+1,
    Level=CASE WHEN EventTime<=@EventTime THEN @Level ELSE Level END,
    Message=CASE WHEN EventTime<=@EventTime THEN @Message ELSE Message END,
    RecordNumber=CASE WHEN EventTime<=@EventTime THEN @RecordNumber ELSE RecordNumber END,
    FirstSeen=CASE WHEN FirstSeen IS NULL OR FirstSeen>@EventTime THEN @EventTime ELSE FirstSeen END,
    LastSeen=CASE WHEN LastSeen IS NULL OR LastSeen<@EventTime THEN @EventTime ELSE LastSeen END,
    EventTime=CASE WHEN EventTime<@EventTime THEN @EventTime ELSE EventTime END
WHERE WindowsEventId=@GroupId;
""";
            await using SqlCommand command = new(sql, connection, transaction);
            command.Parameters.AddWithValue("@GroupId", groupId);
            AddNullable(command, "@Level", row.Level);
            AddNullable(command, "@Message", row.Message);
            command.Parameters.AddWithValue("@RecordNumber", NormalizeRecordNumber(row.RecordNumber!));
            command.Parameters.Add("@EventTime", System.Data.SqlDbType.DateTime2).Value = eventTimeUtc;
            await command.ExecuteNonQueryAsync(cancellationToken);
        }

        private static async Task InsertWindowsEventOccurrenceAsync(
            SqlConnection connection, SqlTransaction transaction, long groupId, long serverId,
            string logName, long recordNumber, DateTime eventTimeUtc, CancellationToken cancellationToken)
        {
            const string sql = """
INSERT INTO dbo.WindowsEventOccurrences
(WindowsEventId,WindowsServerId,LogName,RecordNumber,EventTime)
VALUES (@GroupId,@ServerId,@LogName,@RecordNumber,@EventTime);
""";
            await using SqlCommand command = new(sql, connection, transaction);
            command.Parameters.AddWithValue("@GroupId", groupId);
            command.Parameters.AddWithValue("@ServerId", serverId);
            command.Parameters.AddWithValue("@LogName", logName);
            command.Parameters.AddWithValue("@RecordNumber", recordNumber);
            command.Parameters.Add("@EventTime", System.Data.SqlDbType.DateTime2).Value = eventTimeUtc;
            await command.ExecuteNonQueryAsync(cancellationToken);
        }

        private async Task CleanupEventsAsync(string connectionString, CancellationToken cancellationToken)
        {
            await using SqlConnection connection = new(connectionString);
            await connection.OpenAsync(cancellationToken);
            await using SqlTransaction transaction =
                (SqlTransaction)await connection.BeginTransactionAsync(cancellationToken);
            try
            {
                DateTime cutoffUtc = DateTime.UtcNow.AddDays(-30);
                const string sql = """
DELETE FROM dbo.WindowsEventOccurrences WHERE EventTime < @Cutoff;
UPDATE g
SET RepeatCount = x.Cnt,
    FirstSeen = x.FirstEvent,
    LastSeen = x.LastEvent,
    EventTime = x.LastEvent
FROM dbo.WindowsEvents AS g
CROSS APPLY
(
    SELECT COUNT_BIG(*) AS Cnt, MIN(o.EventTime) AS FirstEvent, MAX(o.EventTime) AS LastEvent
    FROM dbo.WindowsEventOccurrences AS o
    WHERE o.WindowsEventId=g.WindowsEventId
) AS x
WHERE x.Cnt > 0;
DELETE g FROM dbo.WindowsEvents AS g
WHERE NOT EXISTS
(
    SELECT 1 FROM dbo.WindowsEventOccurrences AS o
    WHERE o.WindowsEventId=g.WindowsEventId
);
DELETE FROM dbo.EventOccurrenceLedger WHERE EventTime < @Cutoff;
UPDATE g
SET RepeatCount=x.RepeatCount, FirstSeen=x.FirstSeen, LastSeen=x.LastSeen, EventTime=x.LastSeen
FROM dbo.ServerHardwareEvents g
JOIN (
    SELECT DeviceRowId,GroupHash,COUNT(*) RepeatCount,MIN(EventTime) FirstSeen,MAX(EventTime) LastSeen
    FROM dbo.EventOccurrenceLedger WHERE SourceType='Hardware'
    GROUP BY DeviceRowId,GroupHash
) x ON x.DeviceRowId=g.ServerHardwareId AND x.GroupHash=g.EventHash;
DELETE g FROM dbo.ServerHardwareEvents g
WHERE NOT EXISTS (
    SELECT 1 FROM dbo.EventOccurrenceLedger o
    WHERE o.SourceType='Hardware' AND o.DeviceRowId=g.ServerHardwareId AND o.GroupHash=g.EventHash
);
UPDATE g
SET RepeatCount=x.RepeatCount, FirstSeen=x.FirstSeen, LastSeen=x.LastSeen, EventTime=x.LastSeen
FROM dbo.VMwareEvents g
JOIN (
    SELECT DeviceRowId,GroupHash,COUNT(*) RepeatCount,MIN(EventTime) FirstSeen,MAX(EventTime) LastSeen
    FROM dbo.EventOccurrenceLedger WHERE SourceType='VMware'
    GROUP BY DeviceRowId,GroupHash
) x ON x.DeviceRowId=g.ESXiHostId AND x.GroupHash=g.EventHash;
DELETE g FROM dbo.VMwareEvents g
WHERE NOT EXISTS (
    SELECT 1 FROM dbo.EventOccurrenceLedger o
    WHERE o.SourceType='VMware' AND o.DeviceRowId=g.ESXiHostId AND o.GroupHash=g.EventHash
);
""";
                await using SqlCommand command = new(sql, connection, transaction);
                command.CommandTimeout = 180;
                command.Parameters.Add("@Cutoff", System.Data.SqlDbType.DateTime2).Value = cutoffUtc;
                await command.ExecuteNonQueryAsync(cancellationToken);
                await transaction.CommitAsync(cancellationToken);
                logger.LogInformation("Olayların 30 günlük retention tamamlandı. Cutoff UTC: {cutoff}", cutoffUtc);
            }
            catch
            {
                await transaction.RollbackAsync(cancellationToken);
                throw;
            }
        }


        private async Task ImportServerHardwareMetricsAsync(string filePath, string incomingRoot, string archiveRoot,
            string errorRoot, string connectionString, CancellationToken cancellationToken)
        {
            logger.LogInformation("ServerHardwareMetrics import başladı: {file}", filePath);

            try
            {
                List<ServerHardwareCsvRow> rows = ReadServerHardwareCsv(filePath);
                if (rows.Count == 0) throw new InvalidOperationException("ServerHardwareMetrics CSV içinde veri satırı yok.");

                bool full = rows.Any(row => row.ComponentSnapshotCount.HasValue);
                if (full) ValidateHardwareSnapshot(rows);
                Guid collectorId = rows[0].CollectorID;
                if (rows.Any(x => x.CollectorID != collectorId))
                    throw new InvalidOperationException("Aynı ServerHardwareMetrics CSV içinde birden fazla CollectorID bulundu.");

                await using SqlConnection connection = new(connectionString);
                await connection.OpenAsync(cancellationToken);
                await EnsureCollectorExistsAsync(connection, collectorId, cancellationToken);

                await using SqlTransaction transaction =
                    (SqlTransaction)await connection.BeginTransactionAsync(cancellationToken);

                try
                {
                    int hardwareInserted = 0, hardwareUpdated = 0;
                    int metricInserted = 0, duplicateSkipped = 0, invalidSkipped = 0;

                    long? snapshotDevice = null;
                    foreach (ServerHardwareCsvRow row in rows)
                    {
                        if (!await IsInventoryTargetAsync(connection, transaction, collectorId, "Server Hardware", row.DeviceID, null, cancellationToken))
                        { invalidSkipped++; continue; }
                        if (string.IsNullOrWhiteSpace(row.DeviceID))
                        {
                            invalidSkipped++;
                            continue;
                        }

                        long? hardwareId = await GetServerHardwareIdAsync(
                            connection, transaction, row.CollectorID, row.DeviceID, cancellationToken);

                        if (hardwareId.HasValue && !await CanApplyHardwareMetricAsync(connection, transaction, hardwareId.Value, row.Timestamp.UtcDateTime, cancellationToken))
                        { duplicateSkipped++; continue; }
                        if (hardwareId.HasValue)
                        {
                            await UpdateServerHardwareAsync(connection, transaction, hardwareId.Value, row, cancellationToken);
                            hardwareUpdated++;
                        }
                        else
                        {
                            hardwareId = await InsertServerHardwareAsync(connection, transaction, row, cancellationToken);
                            hardwareInserted++;
                        }

                        if (full) snapshotDevice = hardwareId;
                        DateTime collectedAt = row.Timestamp.UtcDateTime;

                        foreach (var metric in ExpandHardwareMetrics(row.Value))
                        {
                            bool exists = await ServerHardwareMetricExistsAsync(connection, transaction,
                                hardwareId.Value, collectedAt, row.Category, row.Component, metric.Key, cancellationToken);
                            if (exists)
                            {
                                duplicateSkipped++;
                                continue;
                            }
                            await UpsertServerHardwareMetricAsync(connection, transaction,
                                hardwareId.Value, collectedAt, row, metric.Key, metric.Value, cancellationToken);
                            metricInserted++;
                        }
                    }

                    if (snapshotDevice.HasValue)
                        await ApplyHardwareSnapshotAsync(connection, transaction, snapshotDevice.Value, rows, cancellationToken);
                    await transaction.CommitAsync(cancellationToken);
                    string archivedFile = MoveToArchiveByTypeAndCsvDate(filePath, incomingRoot, archiveRoot);

                    logger.LogInformation(
                        "ServerHardwareMetrics başarılı. Hardware Insert: {hardwareInserted}, Hardware Update: {hardwareUpdated}, " +
                        "Metric Upsert: {metricInserted}, Stale/Duplicate Skip: {duplicateSkipped}, Invalid Skip: {invalidSkipped}, Archive: {archive}",
                        hardwareInserted, hardwareUpdated, metricInserted, duplicateSkipped, invalidSkipped, archivedFile);
                }
                catch
                {
                    if (transaction.Connection is not null)
                        await transaction.RollbackAsync(CancellationToken.None);
                    throw;
                }
            }
            catch (Exception ex)
            {
                logger.LogError(ex, "ServerHardwareMetrics import BAŞARISIZ: {file}", filePath);
                try
                {
                    string errorFile = MovePreservingRelativePath(filePath, incomingRoot, errorRoot);
                    logger.LogWarning("Hatalı dosya Errors klasörüne taşındı: {file}", errorFile);
                }
                catch (Exception moveEx)
                {
                    logger.LogError(moveEx, "Hatalı CSV Errors klasörüne taşınamadı: {file}", filePath);
                }
            }
        }

        private async Task ImportServerHardwareEventsAsync(string filePath, string incomingRoot, string archiveRoot,
            string errorRoot, string connectionString, CancellationToken cancellationToken)
        {
            logger.LogInformation("ServerHardwareEvents import başladı: {file}", filePath);

            try
            {
                List<ServerHardwareCsvRow> rows = ReadServerHardwareCsv(filePath);
                if (rows.Count == 0) throw new InvalidOperationException("ServerHardwareEvents CSV içinde veri satırı yok.");

                Guid collectorId = rows[0].CollectorID;
                if (rows.Any(x => x.CollectorID != collectorId))
                    throw new InvalidOperationException("Aynı ServerHardwareEvents CSV içinde birden fazla CollectorID bulundu.");

                await using SqlConnection connection = new(connectionString);
                await connection.OpenAsync(cancellationToken);
                await EnsureCollectorExistsAsync(connection, collectorId, cancellationToken);

                await using SqlTransaction transaction =
                    (SqlTransaction)await connection.BeginTransactionAsync(cancellationToken);

                try
                {
                    int hardwareInserted = 0, hardwareUpdated = 0;
                    int eventInserted = 0, duplicateSkipped = 0, invalidSkipped = 0;

                    foreach (ServerHardwareCsvRow row in rows)
                    {
                        if (!await IsInventoryTargetAsync(connection, transaction, collectorId, "Server Hardware", row.DeviceID, null, cancellationToken))
                        { invalidSkipped++; continue; }
                        if (string.IsNullOrWhiteSpace(row.DeviceID))
                        {
                            invalidSkipped++;
                            continue;
                        }

                        long? hardwareId = await GetServerHardwareIdAsync(
                            connection, transaction, row.CollectorID, row.DeviceID, cancellationToken);

                        if (hardwareId.HasValue)
                        {
                            await UpdateServerHardwareAsync(connection, transaction, hardwareId.Value, row, cancellationToken);
                            hardwareUpdated++;
                        }
                        else
                        {
                            hardwareId = await InsertServerHardwareAsync(connection, transaction, row, cancellationToken);
                            hardwareInserted++;
                        }

                        // Hardware event satırında State alanı gerçek olay zamanını taşıyabiliyor.
                        DateTime eventTime = row.Timestamp.UtcDateTime;
                        if (!string.IsNullOrWhiteSpace(row.State) &&
                            DateTimeOffset.TryParse(row.State, CultureInfo.InvariantCulture,
                                DateTimeStyles.AllowWhiteSpaces | DateTimeStyles.AssumeUniversal, out DateTimeOffset parsedEventTime))
                        {
                            eventTime = parsedEventTime.UtcDateTime;
                        }

                        string? eventId = !string.IsNullOrWhiteSpace(row.EventTypeId) ? row.EventTypeId : row.Component;

                        // Identity of a physical occurrence is independent of its aggregate group.
                        // When State is an event timestamp it identifies a physical occurrence.
                        // Without a source event identifier/timestamp, a hardware snapshot must
                        // NOT be counted again on every collection cycle.
                        bool hasSourceEventTime = !string.IsNullOrWhiteSpace(row.State) &&
                            DateTimeOffset.TryParse(row.State, CultureInfo.InvariantCulture,
                                DateTimeStyles.AllowWhiteSpaces | DateTimeStyles.AssumeUniversal, out _);
                        string occurrenceId = hasSourceEventTime
                            ? string.Join("\u001f", "EVENT", eventTime.ToString("O", CultureInfo.InvariantCulture),
                                row.Category?.Trim(), row.Component?.Trim(), row.Message?.Trim())
                            : string.Join("\u001f", "SNAPSHOT", row.Category?.Trim(), row.Component?.Trim(),
                                row.Health?.Trim(), row.State?.Trim(), row.Message?.Trim());
                        occurrenceId = ResolveHardwareOccurrence(row, eventTime, hasSourceEventTime, occurrenceId);
                        string? source = occurrenceId.StartsWith("SourceHealth:", StringComparison.Ordinal) ? "/redfish/v1/" : row.EventSource;
                        byte[] hash = ComputeAggregateHash("Hardware", eventId, source ?? row.Category,
                            string.IsNullOrWhiteSpace(source) ? row.Component : null);
                        bool isNew = await RegisterEventOccurrenceAsync(connection, transaction, "Hardware",
                            hardwareId.Value, occurrenceId, eventTime, hash, cancellationToken);
                        if (!isNew) { duplicateSkipped++; continue; }
                        await UpsertHardwareEventGroupAsync(connection, transaction, hardwareId.Value,
                            eventTime, row, eventId, hash, cancellationToken);
                        eventInserted++;
                    }

                    await transaction.CommitAsync(cancellationToken);
                    string archivedFile = MoveToArchiveByTypeAndCsvDate(filePath, incomingRoot, archiveRoot);

                    logger.LogInformation(
                        "ServerHardwareEvents başarılı. Hardware Insert: {hardwareInserted}, Hardware Update: {hardwareUpdated}, " +
                        "Event Insert: {eventInserted}, Duplicate Skip: {duplicateSkipped}, Invalid Skip: {invalidSkipped}, Archive: {archive}",
                        hardwareInserted, hardwareUpdated, eventInserted, duplicateSkipped, invalidSkipped, archivedFile);
                }
                catch
                {
                    if (transaction.Connection is not null)
                        await transaction.RollbackAsync(CancellationToken.None);
                    throw;
                }
            }
            catch (Exception ex)
            {
                logger.LogError(ex, "ServerHardwareEvents import BAŞARISIZ: {file}", filePath);
                try
                {
                    string errorFile = MovePreservingRelativePath(filePath, incomingRoot, errorRoot);
                    logger.LogWarning("Hatalı dosya Errors klasörüne taşındı: {file}", errorFile);
                }
                catch (Exception moveEx)
                {
                    logger.LogError(moveEx, "Hatalı CSV Errors klasörüne taşınamadı: {file}", filePath);
                }
            }
        }

        private static List<ServerHardwareCsvRow> ReadServerHardwareCsv(string filePath)
        {
            CsvConfiguration config = new(CultureInfo.InvariantCulture)
            {
                HasHeaderRecord = true,
                Delimiter = ",",
                TrimOptions = TrimOptions.Trim,
                MissingFieldFound = null,
                HeaderValidated = null,
                DetectColumnCountChanges = true
            };

            using StreamReader reader = new(filePath);
            using CsvReader csv = new(reader, config);
            ReadRequiredHeader(csv, "CollectorID", "Timestamp", "DeviceID", "Category", "Component", "Health", "State", "Value", "Endpoint");
            return csv.GetRecords<ServerHardwareCsvRow>().ToList();
        }

        private static async Task<long?> GetServerHardwareIdAsync(SqlConnection connection, SqlTransaction transaction,
            Guid collectorId, string deviceId, CancellationToken cancellationToken)
        {
            const string sql = """
SELECT TOP (1) ServerHardwareId
FROM dbo.ServerHardware
WHERE CollectorId=@CollectorId AND DeviceId=@DeviceId;
""";
            await using SqlCommand command = new(sql, connection, transaction);
            command.Parameters.AddWithValue("@CollectorId", collectorId);
            command.Parameters.AddWithValue("@DeviceId", deviceId);
            object? result = await command.ExecuteScalarAsync(cancellationToken);
            return result is null || result == DBNull.Value ? null : Convert.ToInt64(result);
        }

        private static async Task<long> InsertServerHardwareAsync(SqlConnection connection, SqlTransaction transaction,
            ServerHardwareCsvRow row, CancellationToken cancellationToken)
        {
            const string sql = """
INSERT INTO dbo.ServerHardware
(CollectorId,DeviceId,HostName,IPAddress,Vendor,Model,ServiceTag,SerialNumber,ManagementIP,ManagementType,FirmwareVersion,OverallHealth,LastSeenAt,IsActive)
OUTPUT INSERTED.ServerHardwareId
VALUES
(@CollectorId,@DeviceId,@HostName,@IPAddress,@Vendor,@Model,@ServiceTag,@SerialNumber,@ManagementIP,@ManagementType,@FirmwareVersion,@OverallHealth,@LastSeenAt,1);
""";
            await using SqlCommand command = new(sql, connection, transaction);
            AddServerHardwareParameters(command, row);
            object? result = await command.ExecuteScalarAsync(cancellationToken);
            return Convert.ToInt64(result);
        }

        private static async Task UpdateServerHardwareAsync(SqlConnection connection, SqlTransaction transaction,
            long hardwareId, ServerHardwareCsvRow row, CancellationToken cancellationToken)
        {
            const string sql = """
UPDATE dbo.ServerHardware SET
HostName=COALESCE(@HostName,HostName),
IPAddress=COALESCE(@IPAddress,IPAddress),
Vendor=COALESCE(@Vendor,Vendor),
Model=COALESCE(@Model,Model),
ServiceTag=COALESCE(@ServiceTag,ServiceTag),
SerialNumber=COALESCE(@SerialNumber,SerialNumber),
ManagementIP=COALESCE(@ManagementIP,ManagementIP),
ManagementType=COALESCE(@ManagementType,ManagementType),
FirmwareVersion=COALESCE(@FirmwareVersion,FirmwareVersion),
OverallHealth=COALESCE(@OverallHealth,OverallHealth),
LastSeenAt=@LastSeenAt,
IsActive=1
WHERE ServerHardwareId=@ServerHardwareId;
""";
            await using SqlCommand command = new(sql, connection, transaction);
            command.Parameters.AddWithValue("@ServerHardwareId", hardwareId);
            AddServerHardwareParameters(command, row);
            await command.ExecuteNonQueryAsync(cancellationToken);
        }

        private static void AddServerHardwareParameters(SqlCommand command, ServerHardwareCsvRow row)
        {
            command.Parameters.AddWithValue("@CollectorId", row.CollectorID);
            command.Parameters.AddWithValue("@DeviceId", row.DeviceID);
            AddNullable(command, "@HostName", row.HostName);
            AddNullable(command, "@IPAddress", row.IPAddress);
            AddNullable(command, "@Vendor", row.Vendor);
            AddNullable(command, "@Model", row.Model);
            AddNullable(command, "@ServiceTag", row.ServiceTag);
            AddNullable(command, "@SerialNumber", row.SerialNumber);

            // Mevcut CSV'de ayrı ManagementIP/ManagementType/FirmwareVersion kolonları yok.
            // iDRAC/Redfish satırında IP ve Endpoint bilgisi mevcut olduğu için yönetim IP'si cihaz IP'si olarak tutulur.
            AddNullable(command, "@ManagementIP", row.IPAddress);
            AddNullable(command, "@ManagementType",
                !string.IsNullOrWhiteSpace(row.Endpoint) && row.Endpoint.Contains("redfish", StringComparison.OrdinalIgnoreCase)
                    ? "Redfish"
                    : null);
            AddNullable(command, "@FirmwareVersion", null);
            AddNullable(command, "@OverallHealth",
                string.Equals(row.Category, "System", StringComparison.OrdinalIgnoreCase) &&
                string.Equals(row.Component, "Overall Health", StringComparison.OrdinalIgnoreCase)
                    ? row.Health : null);
            command.Parameters.AddWithValue("@LastSeenAt", row.Timestamp.UtcDateTime);
        }

        private static async Task<bool> ServerHardwareMetricExistsAsync(SqlConnection connection, SqlTransaction transaction,
            long hardwareId, DateTime collectedAt, string? componentType, string? componentName, string kind,
            CancellationToken cancellationToken)
        {
            const string sql = """
SELECT COUNT(1)
FROM dbo.ServerHardwareMetrics WITH (UPDLOCK,HOLDLOCK)
WHERE ServerHardwareId=@ServerHardwareId AND MetricKind=@MetricKind
  AND CollectedAt>=@CollectedAt
  AND (ComponentType=@ComponentType OR (ComponentType IS NULL AND @ComponentType IS NULL))
  AND (ComponentName=@ComponentName OR (ComponentName IS NULL AND @ComponentName IS NULL));
""";
            await using SqlCommand command = new(sql, connection, transaction);
            command.Parameters.AddWithValue("@ServerHardwareId", hardwareId);
            command.Parameters.Add("@CollectedAt", System.Data.SqlDbType.DateTime2).Value = collectedAt;
            command.Parameters.Add("@MetricKind", System.Data.SqlDbType.NVarChar, 80).Value = kind;
            AddNullable(command, "@ComponentType", componentType);
            AddNullable(command, "@ComponentName", componentName);
            return Convert.ToInt32(await command.ExecuteScalarAsync(cancellationToken)) > 0;
        }

        private static async Task UpsertServerHardwareMetricAsync(SqlConnection connection, SqlTransaction transaction,
            long hardwareId, DateTime collectedAt, ServerHardwareCsvRow row, string kind, string? value, CancellationToken cancellationToken)
        {
            decimal? metricValue = TryExtractMetricNumber(value);
            string? metricUnit = TryExtractMetricUnit(value);

            const string sql = """
UPDATE dbo.ServerHardwareMetrics
SET CollectedAt=@CollectedAt, Health=@Health, State=@State, Model=@Model, SerialNumber=@SerialNumber,
    FirmwareVersion=@FirmwareVersion, MetricName=@MetricName, MetricValue=@MetricValue, MetricUnit=@MetricUnit
WHERE ServerHardwareId=@ServerHardwareId AND MetricKind=@MetricKind
  AND (ComponentType=@ComponentType OR (ComponentType IS NULL AND @ComponentType IS NULL))
  AND (ComponentName=@ComponentName OR (ComponentName IS NULL AND @ComponentName IS NULL));
IF @@ROWCOUNT=0
INSERT INTO dbo.ServerHardwareMetrics
(ServerHardwareId,CollectedAt,ComponentType,ComponentName,MetricKind,Health,State,Model,SerialNumber,FirmwareVersion,MetricName,MetricValue,MetricUnit)
VALUES
(@ServerHardwareId,@CollectedAt,@ComponentType,@ComponentName,@MetricKind,@Health,@State,@Model,@SerialNumber,@FirmwareVersion,@MetricName,@MetricValue,@MetricUnit);
""";
            await using SqlCommand command = new(sql, connection, transaction);
            command.Parameters.AddWithValue("@ServerHardwareId", hardwareId);
            command.Parameters.Add("@CollectedAt", System.Data.SqlDbType.DateTime2).Value = collectedAt;
            command.Parameters.Add("@MetricKind", System.Data.SqlDbType.NVarChar, 80).Value = kind;
            AddNullable(command, "@ComponentType", row.Category);
            AddNullable(command, "@ComponentName", row.Component);
            AddNullable(command, "@Health", row.Health);
            AddNullable(command, "@State", row.State);
            AddNullable(command, "@Model", row.PartNumber);
            AddNullable(command, "@SerialNumber", row.SerialNumber);
            AddNullable(command, "@FirmwareVersion", null);

            // MetricName içinde CSV'deki ham Value bilgisi korunur; sayısal bölüm ayrıca MetricValue'ya yazılır.
            AddNullable(command, "@MetricName", kind == "Summary" ? value : metricValue.HasValue ? kind : $"{kind}={value}");
            command.Parameters.AddWithValue("@MetricValue", (object?)metricValue ?? DBNull.Value);
            AddNullable(command, "@MetricUnit", metricUnit);
            await command.ExecuteNonQueryAsync(cancellationToken);
        }

        private static decimal? TryExtractMetricNumber(string? value)
        {
            if (string.IsNullOrWhiteSpace(value)) return null;

            int equals = value.LastIndexOf('=');
            string candidate = equals >= 0 ? value[(equals + 1)..].Trim() : value.Trim();

            int i = 0;
            while (i < candidate.Length && !(char.IsDigit(candidate[i]) || candidate[i] == '-' || candidate[i] == '+')) i++;
            if (i >= candidate.Length) return null;

            int start = i++;
            while (i < candidate.Length && (char.IsDigit(candidate[i]) || candidate[i] == '.' || candidate[i] == ',')) i++;

            string number = candidate[start..i].Replace(',', '.');
            return decimal.TryParse(number, NumberStyles.Number | NumberStyles.AllowLeadingSign,
                CultureInfo.InvariantCulture, out decimal parsed) ? parsed : null;
        }

        private static string? TryExtractMetricUnit(string? value)
        {
            if (string.IsNullOrWhiteSpace(value)) return null;
            string v = value.Trim();

            if (v.EndsWith("°C", StringComparison.OrdinalIgnoreCase) || v.EndsWith("C", StringComparison.OrdinalIgnoreCase))
                return "C";
            if (v.EndsWith("RPM", StringComparison.OrdinalIgnoreCase)) return "RPM";
            if (v.EndsWith("W", StringComparison.OrdinalIgnoreCase)) return "W";
            if (v.EndsWith("V", StringComparison.OrdinalIgnoreCase)) return "V";
            if (v.EndsWith("%", StringComparison.OrdinalIgnoreCase)) return "%";
            return null;
        }

        private static async Task<bool> ServerHardwareEventExistsAsync(SqlConnection connection, SqlTransaction transaction,
            long hardwareId, DateTime eventTime, string? eventId, string? message, CancellationToken cancellationToken)
        {
            const string sql = """
SELECT COUNT(1)
FROM dbo.ServerHardwareEvents
WHERE ServerHardwareId=@ServerHardwareId
  AND EventTime=@EventTime
  AND ISNULL(EventId,'')=ISNULL(@EventId,'')
  AND ISNULL(Message,'')=ISNULL(@Message,'');
""";
            await using SqlCommand command = new(sql, connection, transaction);
            command.Parameters.AddWithValue("@ServerHardwareId", hardwareId);
            command.Parameters.AddWithValue("@EventTime", eventTime);
            AddNullable(command, "@EventId", eventId);
            AddNullable(command, "@Message", message);
            return Convert.ToInt32(await command.ExecuteScalarAsync(cancellationToken)) > 0;
        }

        private static async Task InsertServerHardwareEventAsync(SqlConnection connection, SqlTransaction transaction,
            long hardwareId, DateTime eventTime, ServerHardwareCsvRow row, string? eventId,
            CancellationToken cancellationToken)
        {
            const string sql = """
INSERT INTO dbo.ServerHardwareEvents
(ServerHardwareId,EventTime,Severity,ComponentType,ComponentName,EventId,Message,CollectedAt)
VALUES
(@ServerHardwareId,@EventTime,@Severity,@ComponentType,@ComponentName,@EventId,@Message,@CollectedAt);
""";
            await using SqlCommand command = new(sql, connection, transaction);
            command.Parameters.AddWithValue("@ServerHardwareId", hardwareId);
            command.Parameters.AddWithValue("@EventTime", eventTime);
            AddNullable(command, "@Severity", row.Health);
            AddNullable(command, "@ComponentType", row.Category);
            AddNullable(command, "@ComponentName", row.Component);
            AddNullable(command, "@EventId", eventId);
            AddNullable(command, "@Message", row.Message);
            command.Parameters.AddWithValue("@CollectedAt", row.Timestamp.UtcDateTime);
            await command.ExecuteNonQueryAsync(cancellationToken);
        }



        // =========================
        // VMware Metrics + Events
        // =========================

        private async Task ImportVMwareMetricsAsync(string filePath, string incomingRoot, string archiveRoot,
            string errorRoot, string connectionString, CancellationToken cancellationToken)
        {
            logger.LogInformation("VMwareMetrics import başladı: {file}", filePath);

            try
            {
                List<VMwareMetricsCsvRow> rows = ReadVMwareMetricsCsv(filePath);
                if (rows.Count == 0) throw new InvalidOperationException("VMwareMetrics CSV içinde veri satırı yok.");

                Guid collectorId = rows[0].CollectorID;
                if (rows.Any(x => x.CollectorID != collectorId))
                    throw new InvalidOperationException("Aynı VMwareMetrics CSV içinde birden fazla CollectorID bulundu.");

                await using SqlConnection connection = new(connectionString);
                await connection.OpenAsync(cancellationToken);
                await EnsureCollectorExistsAsync(connection, collectorId, cancellationToken);
                int siteId = await GetCollectorSiteIdAsync(connection, collectorId, cancellationToken);

                await using SqlTransaction transaction =
                    (SqlTransaction)await connection.BeginTransactionAsync(cancellationToken);

                try
                {
                    int hostInserted = 0, hostUpdated = 0, hostMetricInserted = 0, hostMetricDuplicate = 0;
                    int vmInserted = 0, vmUpdated = 0, datastoreInserted = 0, datastoreUpdated = 0;
                    int invalidSkipped = 0;
                    int vmDeleted = 0;

                    bool hasHostAuthority = rows.Any(row => row.HostSnapshotCount.HasValue);
                    if (hasHostAuthority && !HasCompleteVMwareSource(rows))
                        throw new InvalidDataException("VMware host snapshot is incomplete.");
                    string? sourceEndpoint = SourceVMwareEndpoint(rows[0].Endpoint);
                    DateTime? sourceRevision = string.IsNullOrWhiteSpace(sourceEndpoint) ? null :
                        await ReadVMwareSourceRevisionAsync(connection, transaction, collectorId, sourceEndpoint, cancellationToken);
                    if (sourceRevision.HasValue && rows.Any(row => row.Timestamp.UtcDateTime < sourceRevision.Value))
                    {
                        await transaction.CommitAsync(cancellationToken);
                        MoveToArchiveByTypeAndCsvDate(filePath, incomingRoot, archiveRoot);
                        return;
                    }

                    var accepted = new List<VMwareMetricsCsvRow>();
                    foreach (var endpoint in rows.GroupBy(row => row.Endpoint, StringComparer.OrdinalIgnoreCase))
                    {
                        if (string.IsNullOrWhiteSpace(endpoint.Key) ||
                            !await IsInventoryTargetAsync(connection, transaction, collectorId, "VMware ESXi", null, endpoint.Key, cancellationToken))
                            continue;

                        long? existing = await GetESXiHostIdByCollectorEndpointAsync(connection, transaction, collectorId, endpoint.Key, cancellationToken);
                        if (existing.HasValue && await ESXiMetricExistsAsync(connection, transaction, existing.Value,
                            endpoint.Min(row => row.Timestamp.UtcDateTime), cancellationToken, strict: true))
                            continue;

                        if (endpoint.Any(row => row.VmSnapshotCount.HasValue || row.DatastoreSnapshotCount.HasValue) &&
                            !HasCompleteVMwareSnapshot(endpoint.ToList()))
                            throw new InvalidDataException("VMware snapshot sayıları veya kimlikleri tutarsız.");
                        accepted.AddRange(endpoint);
                    }

                    bool complete = hasHostAuthority && accepted.Count == rows.Count;
                    bool enableDelete = configuration.GetValue<bool>("Monitoring:VMwareReconciliation:EnableDelete", false);
                    decimal maxDeletePercent = configuration.GetValue<decimal>("Monitoring:VMwareReconciliation:MaxDeletePercent", 0);
                    bool allowSourceDelete = false;
                    var objectCounts = new Dictionary<string, VMwareObjectCounts>(StringComparer.OrdinalIgnoreCase);
                    if (complete && enableDelete)
                    {
                        var hostCounts = await CountMissingVMwareHostsAsync(connection, transaction, collectorId,
                            sourceEndpoint!, rows, cancellationToken);
                        allowSourceDelete = CanDeleteVMwareInventory(true, true, maxDeletePercent, hostCounts);
                        if (!allowSourceDelete)
                            logger.LogWarning("VMware host cleanup suppressed at {Endpoint}: {Missing}/{Existing}, limit {Limit} percent.",
                                sourceEndpoint, hostCounts.Missing, hostCounts.Existing, maxDeletePercent);
                        if (allowSourceDelete)
                        {
                            foreach (var host in accepted.GroupBy(row => row.Endpoint!, StringComparer.OrdinalIgnoreCase))
                                objectCounts[host.Key] = await CountMissingVMwareObjectsAsync(connection, transaction,
                                    collectorId, host.Key, host.ToList(), cancellationToken);
                        }
                    }

                    foreach (VMwareMetricsCsvRow row in accepted)
                    {

                        if (string.IsNullOrWhiteSpace(row.Endpoint) || string.IsNullOrWhiteSpace(row.RecordType))
                        {
                            invalidSkipped++;
                            continue;
                        }

                        long esxiHostId = await EnsureESXiHostAsync(
                            connection, transaction, siteId, row, cancellationToken,
                            () => hostInserted++, () => hostUpdated++);

                        DateTime collectedAt = row.Timestamp.UtcDateTime;

                        if (row.RecordType.Equals("HostSystem", StringComparison.OrdinalIgnoreCase))
                        {
                            bool exists = await ESXiMetricExistsAsync(connection, transaction, esxiHostId, collectedAt, cancellationToken);
                            if (exists)
                                hostMetricDuplicate++;
                            else
                            {
                                await UpsertESXiMetricAsync(connection, transaction, esxiHostId, collectedAt, row, cancellationToken);
                                hostMetricInserted++;
                            }
                        }
                        else if (row.RecordType.Equals("VirtualMachine", StringComparison.OrdinalIgnoreCase))
                        {
                            if (string.IsNullOrWhiteSpace(row.ObjectName))
                            {
                                invalidSkipped++;
                                continue;
                            }

                            long? vmId = await GetVirtualMachineIdAsync(connection, transaction, esxiHostId, row.ObjectName, row.ObjectId, cancellationToken);
                            if (vmId.HasValue)
                            {
                                await UpdateVirtualMachineAsync(connection, transaction, vmId.Value, row, cancellationToken);
                                vmUpdated++;
                            }
                            else
                            {
                                await InsertVirtualMachineAsync(connection, transaction, esxiHostId, row, cancellationToken);
                                vmInserted++;
                            }
                        }
                        else if (row.RecordType.Equals("Datastore", StringComparison.OrdinalIgnoreCase))
                        {
                            if (string.IsNullOrWhiteSpace(row.ObjectName))
                            {
                                invalidSkipped++;
                                continue;
                            }

                            long? datastoreId = await GetDatastoreIdAsync(connection, transaction, esxiHostId, row.ObjectName, row.ObjectId, cancellationToken);
                            if (datastoreId.HasValue)
                            {
                                await UpdateDatastoreAsync(connection, transaction, datastoreId.Value, collectedAt, row, cancellationToken);
                                datastoreUpdated++;
                            }
                            else
                            {
                                await InsertDatastoreAsync(connection, transaction, esxiHostId, collectedAt, row, cancellationToken);
                                datastoreInserted++;
                            }
                        }
                        else
                        {
                            invalidSkipped++;
                        }
                    }

                    foreach (var group in accepted.GroupBy(row => row.Endpoint!, StringComparer.OrdinalIgnoreCase))
                    {
                        if (!objectCounts.TryGetValue(group.Key, out var counts)) continue;
                        if (!CanDeleteVMwareInventory(enableDelete, complete, maxDeletePercent, counts.Vms, counts.Datastores))
                        {
                            logger.LogWarning("VMware object cleanup suppressed at {Host}: VMs {MissingVMs}/{ExistingVMs}, datastores {MissingDatastores}/{ExistingDatastores}, limit {Limit} percent.",
                                group.Key, counts.Vms.Missing, counts.Vms.Existing,
                                counts.Datastores.Missing, counts.Datastores.Existing, maxDeletePercent);
                            continue;
                        }
                        if (counts.Vms.Missing == 0 && counts.Datastores.Missing == 0) continue;
                        long? hostId = await GetESXiHostIdByCollectorEndpointAsync(connection, transaction, collectorId, group.Key, cancellationToken);
                        if (hostId.HasValue)
                            vmDeleted += await RemoveMissingVMwareObjectsAsync(connection, transaction, hostId.Value, group.ToList(), cancellationToken);
                    }

                    if (complete)
                        await ApplyVMwareSourceSnapshotAsync(connection, transaction, collectorId, sourceEndpoint!,
                            rows[0].Timestamp.UtcDateTime, rows, allowSourceDelete, cancellationToken);

                    await transaction.CommitAsync(cancellationToken);
                    string archivedFile = MoveToArchiveByTypeAndCsvDate(filePath, incomingRoot, archiveRoot);

                    logger.LogInformation(
                        "VMwareMetrics başarılı. Host Insert: {hostInserted}, Host Update: {hostUpdated}, " +
                        "Host Metric Upsert: {hostMetricInserted}, Metric Stale/Duplicate Skip: {hostMetricDuplicate}, " +
                        "VM Insert: {vmInserted}, VM Update: {vmUpdated}, Datastore Insert: {datastoreInserted}, " +
                        "Datastore Update: {datastoreUpdated}, VM Delete: {vmDeleted}, Invalid Skip: {invalidSkipped}, Archive: {archive}",
                        hostInserted, hostUpdated, hostMetricInserted, hostMetricDuplicate,
                        vmInserted, vmUpdated, datastoreInserted, datastoreUpdated, vmDeleted, invalidSkipped, archivedFile);
                }
                catch
                {
                    if (transaction.Connection is not null)
                        await transaction.RollbackAsync(CancellationToken.None);
                    throw;
                }
            }
            catch (Exception ex)
            {
                logger.LogError(ex, "VMwareMetrics import BAŞARISIZ: {file}", filePath);
                try
                {
                    string errorFile = MovePreservingRelativePath(filePath, incomingRoot, errorRoot);
                    logger.LogWarning("Hatalı dosya Errors klasörüne taşındı: {file}", errorFile);
                }
                catch (Exception moveEx)
                {
                    logger.LogError(moveEx, "Hatalı CSV Errors klasörüne taşınamadı: {file}", filePath);
                }
            }
        }

        private async Task ImportVMwareEventsAsync(string filePath, string incomingRoot, string archiveRoot,
            string errorRoot, string connectionString, CancellationToken cancellationToken)
        {
            logger.LogInformation("VMwareEvents import başladı: {file}", filePath);

            try
            {
                List<VMwareEventCsvRow> rows = ReadVMwareEventsCsv(filePath);
                if (rows.Count == 0) throw new InvalidOperationException("VMwareEvents CSV içinde veri satırı yok.");

                Guid collectorId = rows[0].CollectorID;
                if (collectorId == Guid.Empty || rows.Any(row => row.CollectorID != collectorId))
                    throw new InvalidOperationException("VMwareEvents CSV tek ve geçerli bir CollectorID içermelidir.");

                await using SqlConnection connection = new(connectionString);
                await connection.OpenAsync(cancellationToken);

                await using SqlTransaction transaction =
                    (SqlTransaction)await connection.BeginTransactionAsync(cancellationToken);

                try
                {
                    int inserted = 0, duplicateSkipped = 0, hostNotFoundSkipped = 0, invalidSkipped = 0;

                    foreach (VMwareEventCsvRow row in rows)
                    {
                        if (!await IsInventoryTargetAsync(connection, transaction, collectorId, "VMware ESXi", null, row.Endpoint, cancellationToken))
                        { invalidSkipped++; continue; }

                        if (string.IsNullOrWhiteSpace(row.Endpoint) || string.IsNullOrWhiteSpace(row.EventKey) || row.EventKey!.Trim().Length > 255)
                        {
                            invalidSkipped++;
                            continue;
                        }

                        long? esxiHostId = await GetActiveESXiHostIdByCollectorEndpointAsync(
                            connection, transaction, collectorId, row.Endpoint, cancellationToken);

                        if (!esxiHostId.HasValue)
                        {
                            hostNotFoundSkipped++;
                            continue;
                        }

                        byte[] hash = ComputeAggregateHash("VMware", row.EventType, row.ObjectName);
                        bool isNew = await RegisterEventOccurrenceAsync(connection, transaction, "VMware",
                            esxiHostId.Value, row.EventKey!.Trim(), row.Timestamp.UtcDateTime, hash, cancellationToken);
                        if (!isNew) { duplicateSkipped++; continue; }
                        await UpsertVMwareEventGroupAsync(connection, transaction, esxiHostId.Value,
                            row, hash, cancellationToken);
                        inserted++;
                    }

                    await transaction.CommitAsync(cancellationToken);
                    string archivedFile = MoveToArchiveByTypeAndCsvDate(filePath, incomingRoot, archiveRoot);

                    logger.LogInformation(
                        "VMwareEvents başarılı. Insert: {inserted}, Duplicate Skip: {duplicateSkipped}, " +
                        "Host Not Found Skip: {hostNotFoundSkipped}, Invalid Skip: {invalidSkipped}, Archive: {archive}",
                        inserted, duplicateSkipped, hostNotFoundSkipped, invalidSkipped, archivedFile);
                }
                catch
                {
                    if (transaction.Connection is not null)
                        await transaction.RollbackAsync(CancellationToken.None);
                    throw;
                }
            }
            catch (Exception ex)
            {
                logger.LogError(ex, "VMwareEvents import BAŞARISIZ: {file}", filePath);
                try
                {
                    string errorFile = MovePreservingRelativePath(filePath, incomingRoot, errorRoot);
                    logger.LogWarning("Hatalı dosya Errors klasörüne taşındı: {file}", errorFile);
                }
                catch (Exception moveEx)
                {
                    logger.LogError(moveEx, "Hatalı CSV Errors klasörüne taşınamadı: {file}", filePath);
                }
            }
        }

        private static List<VMwareMetricsCsvRow> ReadVMwareMetricsCsv(string filePath)
        {
            CsvConfiguration config = new(CultureInfo.InvariantCulture)
            {
                HasHeaderRecord = true,
                Delimiter = ",",
                TrimOptions = TrimOptions.Trim,
                MissingFieldFound = null,
                HeaderValidated = null,
                DetectColumnCountChanges = true
            };
            using StreamReader reader = new(filePath);
            using CsvReader csv = new(reader, config);
            ReadRequiredHeader(csv, "CollectorID", "Timestamp", "Endpoint", "RecordType", "ObjectName");
            return csv.GetRecords<VMwareMetricsCsvRow>().ToList();
        }

        private static List<VMwareEventCsvRow> ReadVMwareEventsCsv(string filePath)
        {
            CsvConfiguration config = new(CultureInfo.InvariantCulture)
            {
                HasHeaderRecord = true,
                Delimiter = ",",
                TrimOptions = TrimOptions.Trim,
                MissingFieldFound = null,
                HeaderValidated = null,
                DetectColumnCountChanges = true
            };
            using StreamReader reader = new(filePath);
            using CsvReader csv = new(reader, config);
            ReadRequiredHeader(csv, "CollectorID", "Timestamp", "Endpoint", "EventKey", "EventType", "ObjectName");
            return csv.GetRecords<VMwareEventCsvRow>().ToList();
        }

        private static async Task<long> EnsureESXiHostAsync(SqlConnection connection, SqlTransaction transaction,
            int siteId, VMwareMetricsCsvRow row, CancellationToken cancellationToken,
            Action onInsert, Action onUpdate)
        {
            long? hostId = await GetESXiHostIdByCollectorEndpointAsync(
                connection, transaction, row.CollectorID, row.Endpoint!, cancellationToken);

            if (hostId.HasValue)
            {
                await UpdateESXiHostAsync(connection, transaction, hostId.Value, row, cancellationToken);
                onUpdate();
                return hostId.Value;
            }

            long id = await InsertESXiHostAsync(connection, transaction, siteId, row, cancellationToken);
            onInsert();
            return id;
        }

        private static async Task<long?> GetESXiHostIdByCollectorEndpointAsync(SqlConnection connection, SqlTransaction transaction,
            Guid collectorId, string endpoint, CancellationToken cancellationToken)
        {
            const string sql = """
SELECT TOP (1) ESXiHostId
FROM dbo.ESXiHosts
WHERE CollectorId=@CollectorId AND Endpoint=@Endpoint;
""";
            await using SqlCommand command = new(sql, connection, transaction);
            command.Parameters.AddWithValue("@CollectorId", collectorId);
            command.Parameters.AddWithValue("@Endpoint", endpoint);
            object? result = await command.ExecuteScalarAsync(cancellationToken);
            return result is null || result == DBNull.Value ? null : Convert.ToInt64(result);
        }

        private static async Task<long?> GetActiveESXiHostIdByCollectorEndpointAsync(SqlConnection connection, SqlTransaction transaction,
            Guid collectorId, string endpoint, CancellationToken cancellationToken)
        {
            const string sql = """
SELECT TOP (1) ESXiHostId
FROM dbo.ESXiHosts
WHERE CollectorId=@CollectorId AND Endpoint=@Endpoint AND IsActive=1;
""";
            await using SqlCommand command = new(sql, connection, transaction);
            command.Parameters.AddWithValue("@CollectorId", collectorId);
            command.Parameters.AddWithValue("@Endpoint", endpoint);
            object? result = await command.ExecuteScalarAsync(cancellationToken);
            return result is null || result == DBNull.Value ? null : Convert.ToInt64(result);
        }

        private static async Task<long> InsertESXiHostAsync(SqlConnection connection, SqlTransaction transaction,
            int siteId, VMwareMetricsCsvRow row, CancellationToken cancellationToken)
        {
            const string sql = """
INSERT INTO dbo.ESXiHosts
(SiteId,CollectorId,Endpoint,HostName,IPAddress,ESXiVersion,IsActive,LastSeenAt,ESXiBuild,OverallStatus,MaintenanceMode)
OUTPUT INSERTED.ESXiHostId
VALUES
(@SiteId,@CollectorId,@Endpoint,@HostName,@IPAddress,@ESXiVersion,1,@LastSeenAt,@ESXiBuild,@OverallStatus,@MaintenanceMode);
""";
            await using SqlCommand command = new(sql, connection, transaction);
            command.Parameters.AddWithValue("@SiteId", siteId);
            AddESXiHostParameters(command, row);
            object? result = await command.ExecuteScalarAsync(cancellationToken);
            return Convert.ToInt64(result);
        }

        private static async Task UpdateESXiHostAsync(SqlConnection connection, SqlTransaction transaction,
            long hostId, VMwareMetricsCsvRow row, CancellationToken cancellationToken)
        {
            const string sql = """
UPDATE dbo.ESXiHosts SET
HostName=COALESCE(@HostName,HostName),
IPAddress=COALESCE(@IPAddress,IPAddress),
ESXiVersion=COALESCE(@ESXiVersion,ESXiVersion),
ESXiBuild=COALESCE(@ESXiBuild,ESXiBuild),
OverallStatus=COALESCE(@OverallStatus,OverallStatus),
MaintenanceMode=COALESCE(@MaintenanceMode,MaintenanceMode),
LastSeenAt=@LastSeenAt,
IsActive=1
WHERE ESXiHostId=@ESXiHostId;
""";
            await using SqlCommand command = new(sql, connection, transaction);
            command.Parameters.AddWithValue("@ESXiHostId", hostId);
            AddESXiHostParameters(command, row);
            await command.ExecuteNonQueryAsync(cancellationToken);
        }

        private static void AddESXiHostParameters(SqlCommand command, VMwareMetricsCsvRow row)
        {
            command.Parameters.AddWithValue("@CollectorId", row.CollectorID);
            command.Parameters.AddWithValue("@Endpoint", row.Endpoint!);
            AddNullable(command, "@HostName",
                row.RecordType?.Equals("HostSystem", StringComparison.OrdinalIgnoreCase) == true ? row.ObjectName : null);
            AddNullable(command, "@IPAddress", SourceVMwareEndpoint(row.Endpoint));
            AddNullable(command, "@ESXiVersion", row.ESXiVersion);
            AddNullable(command, "@ESXiBuild", row.ESXiBuild);
            AddNullable(command, "@OverallStatus", row.OverallStatus);
            command.Parameters.AddWithValue("@MaintenanceMode", (object?)row.MaintenanceMode ?? DBNull.Value);
            command.Parameters.AddWithValue("@LastSeenAt", row.Timestamp.UtcDateTime);
        }

        private static async Task<bool> ESXiMetricExistsAsync(SqlConnection connection, SqlTransaction transaction,
            long hostId, DateTime collectedAt, CancellationToken cancellationToken, bool strict = false)
        {
            const string sql = """
SELECT COUNT(1)
FROM dbo.ESXiMetrics WITH (UPDLOCK,HOLDLOCK)
WHERE ESXiHostId=@ESXiHostId AND (CollectedAt>@CollectedAt OR (@Strict=0 AND CollectedAt=@CollectedAt));
""";
            await using SqlCommand command = new(sql, connection, transaction);
            command.Parameters.AddWithValue("@ESXiHostId", hostId);
            command.Parameters.Add("@CollectedAt", System.Data.SqlDbType.DateTime2).Value = collectedAt;
            command.Parameters.Add("@Strict", System.Data.SqlDbType.Bit).Value = strict;
            return Convert.ToInt32(await command.ExecuteScalarAsync(cancellationToken)) > 0;
        }

        private static async Task UpsertESXiMetricAsync(SqlConnection connection, SqlTransaction transaction,
            long hostId, DateTime collectedAt, VMwareMetricsCsvRow row, CancellationToken cancellationToken)
        {
            decimal? cpuPercent = null;
            if (row.CpuUsageMHz.HasValue && row.CpuTotalMHz.HasValue && row.CpuTotalMHz.Value > 0)
                cpuPercent = Math.Round((decimal)row.CpuUsageMHz.Value * 100m / row.CpuTotalMHz.Value, 2);

            decimal? memoryPercent = null;
            if (row.MemoryUsageMB.HasValue && row.MemoryTotalMB.HasValue && row.MemoryTotalMB.Value > 0)
                memoryPercent = Math.Round((decimal)row.MemoryUsageMB.Value * 100m / row.MemoryTotalMB.Value, 2);

            const string sql = """
UPDATE dbo.ESXiMetrics
SET CollectedAt=@CollectedAt, CpuPercent=@CpuPercent, MemoryPercent=@MemoryPercent,
    UptimeSeconds=@UptimeSeconds, CpuUsageMHz=@CpuUsageMHz, CpuTotalMHz=@CpuTotalMHz,
    MemoryUsageMB=@MemoryUsageMB, MemoryTotalMB=@MemoryTotalMB
WHERE ESXiHostId=@ESXiHostId;
IF @@ROWCOUNT=0
INSERT INTO dbo.ESXiMetrics
(ESXiHostId,CollectedAt,CpuPercent,MemoryPercent,UptimeSeconds,CpuUsageMHz,CpuTotalMHz,MemoryUsageMB,MemoryTotalMB)
VALUES
(@ESXiHostId,@CollectedAt,@CpuPercent,@MemoryPercent,@UptimeSeconds,@CpuUsageMHz,@CpuTotalMHz,@MemoryUsageMB,@MemoryTotalMB);
""";
            await using SqlCommand command = new(sql, connection, transaction);
            command.Parameters.AddWithValue("@ESXiHostId", hostId);
            command.Parameters.Add("@CollectedAt", System.Data.SqlDbType.DateTime2).Value = collectedAt;
            command.Parameters.AddWithValue("@CpuPercent", (object?)cpuPercent ?? DBNull.Value);
            command.Parameters.AddWithValue("@MemoryPercent", (object?)memoryPercent ?? DBNull.Value);
            command.Parameters.AddWithValue("@UptimeSeconds", (object?)row.UptimeSeconds ?? DBNull.Value);
            command.Parameters.AddWithValue("@CpuUsageMHz", (object?)row.CpuUsageMHz ?? DBNull.Value);
            command.Parameters.AddWithValue("@CpuTotalMHz", (object?)row.CpuTotalMHz ?? DBNull.Value);
            command.Parameters.AddWithValue("@MemoryUsageMB", (object?)row.MemoryUsageMB ?? DBNull.Value);
            command.Parameters.AddWithValue("@MemoryTotalMB", (object?)row.MemoryTotalMB ?? DBNull.Value);
            await command.ExecuteNonQueryAsync(cancellationToken);
        }

        private static async Task<long?> GetVirtualMachineIdAsync(SqlConnection connection, SqlTransaction transaction,
            long hostId, string vmName, string? externalId, CancellationToken cancellationToken)
        {
            const string sql = """
SELECT TOP (1) VirtualMachineId
FROM dbo.VirtualMachines
WHERE ESXiHostId=@ESXiHostId AND (ExternalObjectId=@ObjectId OR (VMName=@VMName AND (@ObjectId IS NULL OR ExternalObjectId IS NULL)))
ORDER BY CASE WHEN ExternalObjectId=@ObjectId THEN 0 ELSE 1 END, VirtualMachineId;
""";
            await using SqlCommand command = new(sql, connection, transaction);
            command.Parameters.AddWithValue("@ESXiHostId", hostId);
            command.Parameters.AddWithValue("@VMName", vmName);
            AddNullable(command, "@ObjectId", externalId);
            object? result = await command.ExecuteScalarAsync(cancellationToken);
            return result is null || result == DBNull.Value ? null : Convert.ToInt64(result);
        }

        private static async Task InsertVirtualMachineAsync(SqlConnection connection, SqlTransaction transaction,
            long hostId, VMwareMetricsCsvRow row, CancellationToken cancellationToken)
        {
            const string sql = """
INSERT INTO dbo.VirtualMachines
(ESXiHostId,VMName,ExternalObjectId,PowerState,CpuCount,MemoryMB,IsActive,FirstSeenAt,LastSeenAt,GuestOS,VMwareToolsStatus,IPAddress,OverallStatus)
VALUES
(@ESXiHostId,@VMName,@ObjectId,@PowerState,@CpuCount,@MemoryMB,1,@SeenAt,@SeenAt,@GuestOS,@VMwareToolsStatus,NULL,@OverallStatus);
""";
            await using SqlCommand command = new(sql, connection, transaction);
            command.Parameters.AddWithValue("@ESXiHostId", hostId);
            AddVirtualMachineParameters(command, row);
            await command.ExecuteNonQueryAsync(cancellationToken);
        }

        private static async Task UpdateVirtualMachineAsync(SqlConnection connection, SqlTransaction transaction,
            long vmId, VMwareMetricsCsvRow row, CancellationToken cancellationToken)
        {
            const string sql = """
UPDATE dbo.VirtualMachines SET
VMName=@VMName, ExternalObjectId=COALESCE(@ObjectId,ExternalObjectId),
PowerState=@PowerState,
CpuCount=@CpuCount,
MemoryMB=@MemoryMB,
GuestOS=@GuestOS,
VMwareToolsStatus=@VMwareToolsStatus,
OverallStatus=@OverallStatus,
LastSeenAt=@SeenAt,
IsActive=1
WHERE VirtualMachineId=@VirtualMachineId AND (LastSeenAt IS NULL OR LastSeenAt<=@SeenAt);
""";
            await using SqlCommand command = new(sql, connection, transaction);
            command.Parameters.AddWithValue("@VirtualMachineId", vmId);
            AddVirtualMachineParameters(command, row);
            await command.ExecuteNonQueryAsync(cancellationToken);
        }

        private static void AddVirtualMachineParameters(SqlCommand command, VMwareMetricsCsvRow row)
        {
            command.Parameters.AddWithValue("@VMName", row.ObjectName!);
            AddNullable(command, "@ObjectId", row.ObjectId);
            AddNullable(command, "@PowerState", row.PowerState);
            command.Parameters.AddWithValue("@CpuCount", (object?)row.vCPU ?? DBNull.Value);
            command.Parameters.AddWithValue("@MemoryMB", (object?)row.AssignedMemoryMB ?? DBNull.Value);
            AddNullable(command, "@GuestOS", row.GuestOS);
            AddNullable(command, "@VMwareToolsStatus", row.ToolsStatus);
            AddNullable(command, "@OverallStatus", row.OverallStatus);
            command.Parameters.AddWithValue("@SeenAt", row.Timestamp.UtcDateTime);
        }

        private static async Task<long?> GetDatastoreIdAsync(SqlConnection connection, SqlTransaction transaction,
            long hostId, string datastoreName, string? externalId, CancellationToken cancellationToken)
        {
            const string sql = """
SELECT TOP (1) DatastoreId
FROM dbo.ESXiDatastores
WHERE ESXiHostId=@ESXiHostId AND (ExternalObjectId=@ObjectId OR (DatastoreName=@DatastoreName AND (@ObjectId IS NULL OR ExternalObjectId IS NULL)))
ORDER BY CASE WHEN ExternalObjectId=@ObjectId THEN 0 ELSE 1 END, DatastoreId;
""";
            await using SqlCommand command = new(sql, connection, transaction);
            command.Parameters.AddWithValue("@ESXiHostId", hostId);
            command.Parameters.AddWithValue("@DatastoreName", datastoreName);
            AddNullable(command, "@ObjectId", externalId);
            object? result = await command.ExecuteScalarAsync(cancellationToken);
            return result is null || result == DBNull.Value ? null : Convert.ToInt64(result);
        }

        private static async Task InsertDatastoreAsync(SqlConnection connection, SqlTransaction transaction,
            long hostId, DateTime collectedAt, VMwareMetricsCsvRow row, CancellationToken cancellationToken)
        {
            const string sql = """
INSERT INTO dbo.ESXiDatastores
(ESXiHostId,DatastoreName,ExternalObjectId,CapacityGB,FreeGB,CollectedAt,IsAccessible,DatastoreType)
VALUES
(@ESXiHostId,@DatastoreName,@ObjectId,@CapacityGB,@FreeGB,@CollectedAt,@IsAccessible,NULL);
""";
            await using SqlCommand command = new(sql, connection, transaction);
            command.Parameters.AddWithValue("@ESXiHostId", hostId);
            AddDatastoreParameters(command, collectedAt, row);
            await command.ExecuteNonQueryAsync(cancellationToken);
        }

        private static async Task UpdateDatastoreAsync(SqlConnection connection, SqlTransaction transaction,
            long datastoreId, DateTime collectedAt, VMwareMetricsCsvRow row, CancellationToken cancellationToken)
        {
            const string sql = """
UPDATE dbo.ESXiDatastores SET
DatastoreName=@DatastoreName, ExternalObjectId=COALESCE(@ObjectId,ExternalObjectId),
CapacityGB=@CapacityGB,
FreeGB=@FreeGB,
CollectedAt=@CollectedAt,
IsAccessible=@IsAccessible
WHERE DatastoreId=@DatastoreId AND CollectedAt<@CollectedAt;
""";
            await using SqlCommand command = new(sql, connection, transaction);
            command.Parameters.AddWithValue("@DatastoreId", datastoreId);
            AddDatastoreParameters(command, collectedAt, row);
            await command.ExecuteNonQueryAsync(cancellationToken);
        }

        private static void AddDatastoreParameters(SqlCommand command, DateTime collectedAt, VMwareMetricsCsvRow row)
        {
            command.Parameters.AddWithValue("@DatastoreName", row.ObjectName!);
            AddNullable(command, "@ObjectId", row.ObjectId);
            decimal? capacityGB = row.CapacityBytes.HasValue ? Math.Round(row.CapacityBytes.Value / 1073741824m, 2) : null;
            decimal? freeGB = row.FreeBytes.HasValue ? Math.Round(row.FreeBytes.Value / 1073741824m, 2) : null;
            command.Parameters.AddWithValue("@CapacityGB", (object?)capacityGB ?? DBNull.Value);
            command.Parameters.AddWithValue("@FreeGB", (object?)freeGB ?? DBNull.Value);
            command.Parameters.Add("@CollectedAt", System.Data.SqlDbType.DateTime2).Value = collectedAt;
            command.Parameters.AddWithValue("@IsAccessible", (object?)row.Accessible ?? DBNull.Value);
        }

        private static async Task<bool> VMwareEventExistsAsync(SqlConnection connection, SqlTransaction transaction,
            long hostId, string eventKey, CancellationToken cancellationToken)
        {
            const string sql = """
SELECT COUNT(1)
FROM dbo.VMwareEvents
WHERE ESXiHostId=@ESXiHostId AND EventKey=@EventKey;
""";
            await using SqlCommand command = new(sql, connection, transaction);
            command.Parameters.AddWithValue("@ESXiHostId", hostId);
            command.Parameters.AddWithValue("@EventKey", eventKey);
            return Convert.ToInt32(await command.ExecuteScalarAsync(cancellationToken)) > 0;
        }

        private static async Task InsertVMwareEventAsync(SqlConnection connection, SqlTransaction transaction,
            long hostId, VMwareEventCsvRow row, CancellationToken cancellationToken)
        {
            const string sql = """
INSERT INTO dbo.VMwareEvents
(ESXiHostId,EventTime,EventType,Severity,Message,CollectedAt,EventKey,UserName,ObjectName)
VALUES
(@ESXiHostId,@EventTime,@EventType,@Severity,@Message,@CollectedAt,@EventKey,@UserName,@ObjectName);
""";
            await using SqlCommand command = new(sql, connection, transaction);
            command.Parameters.AddWithValue("@ESXiHostId", hostId);
            command.Parameters.AddWithValue("@EventTime", row.Timestamp.UtcDateTime);
            AddNullable(command, "@EventType", row.EventType);
            AddNullable(command, "@Severity", row.Severity);
            AddNullable(command, "@Message", row.Message);
            command.Parameters.AddWithValue("@CollectedAt", DateTime.UtcNow);
            command.Parameters.AddWithValue("@EventKey", row.EventKey!.Trim());
            AddNullable(command, "@UserName", row.UserName);
            AddNullable(command, "@ObjectName", row.ObjectName);
            await command.ExecuteNonQueryAsync(cancellationToken);
        }



        // Shared occurrence ledger: replay protection, independent of aggregate rows.
        private static byte[] ComputeAggregateHash(params string?[] parts) =>
            SHA256.HashData(Encoding.UTF8.GetBytes(string.Join("\u001f",
                parts.Select(x => (x ?? "").Trim().ToUpperInvariant()))));

        private static async Task<bool> RegisterEventOccurrenceAsync(SqlConnection connection,
            SqlTransaction transaction, string source, long deviceId, string occurrenceId,
            DateTime eventTime, byte[] groupHash, CancellationToken cancellationToken)
        {
            byte[] hash = SHA256.HashData(Encoding.UTF8.GetBytes(occurrenceId));
            const string sql = """
IF @Time >= DATEADD(DAY,-30,SYSUTCDATETIME()) AND NOT EXISTS (SELECT 1 FROM dbo.EventOccurrenceLedger WITH (UPDLOCK, HOLDLOCK)
               WHERE SourceType=@Source AND DeviceRowId=@Device AND OccurrenceHash=@Hash)
BEGIN
 INSERT dbo.EventOccurrenceLedger(SourceType,DeviceRowId,OccurrenceHash,EventTime,GroupHash)
 VALUES(@Source,@Device,@Hash,@Time,@GroupHash);
 SELECT CAST(1 AS int);
END
ELSE SELECT CAST(0 AS int);
""";
            await using SqlCommand cmd = new(sql, connection, transaction);
            cmd.Parameters.AddWithValue("@Source", source);
            cmd.Parameters.AddWithValue("@Device", deviceId);
            cmd.Parameters.Add("@Hash", System.Data.SqlDbType.Binary, 32).Value = hash;
            cmd.Parameters.Add("@Time", System.Data.SqlDbType.DateTime2).Value = eventTime;
            cmd.Parameters.Add("@GroupHash", System.Data.SqlDbType.Binary, 32).Value = groupHash;
            return Convert.ToInt32(await cmd.ExecuteScalarAsync(cancellationToken)) == 1;
        }

        private static async Task UpsertHardwareEventGroupAsync(SqlConnection connection,
            SqlTransaction transaction, long hardwareId, DateTime eventTime, ServerHardwareCsvRow row,
            string? eventId, byte[] hash, CancellationToken cancellationToken)
        {
            const string sql = """
UPDATE dbo.ServerHardwareEvents WITH (UPDLOCK, SERIALIZABLE)
SET Severity=CASE WHEN LastSeen IS NULL OR LastSeen<=@Time THEN @Severity ELSE Severity END,
    ComponentType=CASE WHEN LastSeen IS NULL OR LastSeen<=@Time THEN @Category ELSE ComponentType END,
    ComponentName=CASE WHEN LastSeen IS NULL OR LastSeen<=@Time THEN @Component ELSE ComponentName END,
    EventId=CASE WHEN LastSeen IS NULL OR LastSeen<=@Time THEN @EventId ELSE EventId END,
    Message=CASE WHEN LastSeen IS NULL OR LastSeen<=@Time THEN @Message ELSE Message END,
    CollectedAt=CASE WHEN LastSeen IS NULL OR LastSeen<=@Time THEN @Collected ELSE CollectedAt END,
    RepeatCount=ISNULL(RepeatCount,1)+1,
    FirstSeen=CASE WHEN FirstSeen IS NULL OR FirstSeen>@Time THEN @Time ELSE FirstSeen END,
    LastSeen=CASE WHEN LastSeen IS NULL OR LastSeen<@Time THEN @Time ELSE LastSeen END,
    EventTime=CASE WHEN EventTime<@Time THEN @Time ELSE EventTime END
WHERE ServerHardwareId=@Device AND EventHash=@Hash;
IF @@ROWCOUNT=0
 INSERT dbo.ServerHardwareEvents
 (ServerHardwareId,EventTime,Severity,ComponentType,ComponentName,EventId,Message,CollectedAt,
  FirstSeen,LastSeen,RepeatCount,EventHash)
 VALUES(@Device,@Time,@Severity,@Category,@Component,@EventId,@Message,@Collected,
        @Time,@Time,1,@Hash);
""";
            await using SqlCommand cmd = new(sql, connection, transaction);
            cmd.Parameters.AddWithValue("@Device", hardwareId);
            cmd.Parameters.Add("@Time", System.Data.SqlDbType.DateTime2).Value = eventTime;
            cmd.Parameters.AddWithValue("@Collected", row.Timestamp.UtcDateTime);
            cmd.Parameters.Add("@Hash", System.Data.SqlDbType.Binary, 32).Value = hash;
            AddNullable(cmd, "@Severity", row.Health);
            AddNullable(cmd, "@Category", row.Category);
            AddNullable(cmd, "@Component", row.Component);
            AddNullable(cmd, "@EventId", eventId);
            AddNullable(cmd, "@Message", row.Message);
            await cmd.ExecuteNonQueryAsync(cancellationToken);
        }

        private static async Task UpsertVMwareEventGroupAsync(SqlConnection connection,
            SqlTransaction transaction, long hostId, VMwareEventCsvRow row, byte[] hash,
            CancellationToken cancellationToken)
        {
            const string sql = """
UPDATE dbo.VMwareEvents WITH (UPDLOCK, SERIALIZABLE)
SET EventType=CASE WHEN LastSeen IS NULL OR LastSeen<=@Time THEN @Type ELSE EventType END,
    Severity=CASE WHEN LastSeen IS NULL OR LastSeen<=@Time THEN @Severity ELSE Severity END,
    Message=CASE WHEN LastSeen IS NULL OR LastSeen<=@Time THEN @Message ELSE Message END,
    EventKey=CASE WHEN LastSeen IS NULL OR LastSeen<=@Time THEN @EventKey ELSE EventKey END,
    UserName=CASE WHEN LastSeen IS NULL OR LastSeen<=@Time THEN @User ELSE UserName END,
    ObjectName=CASE WHEN LastSeen IS NULL OR LastSeen<=@Time THEN @Object ELSE ObjectName END,
    CollectedAt=CASE WHEN LastSeen IS NULL OR LastSeen<=@Time THEN SYSUTCDATETIME() ELSE CollectedAt END,
    RepeatCount=ISNULL(RepeatCount,1)+1,
    FirstSeen=CASE WHEN FirstSeen IS NULL OR FirstSeen>@Time THEN @Time ELSE FirstSeen END,
    LastSeen=CASE WHEN LastSeen IS NULL OR LastSeen<@Time THEN @Time ELSE LastSeen END,
    EventTime=CASE WHEN EventTime<@Time THEN @Time ELSE EventTime END
WHERE ESXiHostId=@Device AND EventHash=@Hash;
IF @@ROWCOUNT=0
 INSERT dbo.VMwareEvents
 (ESXiHostId,EventTime,EventType,Severity,Message,CollectedAt,EventKey,UserName,ObjectName,
  FirstSeen,LastSeen,RepeatCount,EventHash)
 VALUES(@Device,@Time,@Type,@Severity,@Message,SYSUTCDATETIME(),@EventKey,@User,@Object,
        @Time,@Time,1,@Hash);
""";
            await using SqlCommand cmd = new(sql, connection, transaction);
            cmd.Parameters.AddWithValue("@Device", hostId);
            cmd.Parameters.AddWithValue("@Time", row.Timestamp.UtcDateTime);
            cmd.Parameters.Add("@Hash", System.Data.SqlDbType.Binary, 32).Value = hash;
            AddNullable(cmd, "@Type", row.EventType);
            AddNullable(cmd, "@Severity", row.Severity);
            AddNullable(cmd, "@Message", row.Message);
            AddNullable(cmd, "@EventKey", row.EventKey?.Trim());
            AddNullable(cmd, "@User", row.UserName);
            AddNullable(cmd, "@Object", row.ObjectName);
            await cmd.ExecuteNonQueryAsync(cancellationToken);
        }

        // =========================
        // Backup Metrics
        // =========================

        // =========================
        // Backup Metrics V2: one latest Job + its latest-session Tasks
        // =========================

        private async Task ImportBackupMetricsAsync(string filePath, string incomingRoot, string archiveRoot,
            string errorRoot, string connectionString, CancellationToken cancellationToken)
        {
            logger.LogInformation("BackupMetrics V2 import başladı: {file}", filePath);
            try
            {
                List<BackupMetricsCsvRow> rows = ReadBackupMetricsCsv(filePath);
                if (rows.Count == 0) throw new InvalidOperationException("BackupMetrics CSV boş.");
                Guid collectorId = rows[0].CollectorID;
                if (collectorId == Guid.Empty || rows.Any(x => x.CollectorID != collectorId))
                    throw new InvalidOperationException("BackupMetrics CSV CollectorID eksik veya birden fazla CollectorID içeriyor.");
                if (rows.Any(x => !x.JobID.HasValue || x.JobID == Guid.Empty || string.IsNullOrWhiteSpace(x.JobName)))
                    throw new InvalidOperationException("BackupMetrics V2 için her satırda JobID ve JobName zorunludur.");

                string backupServer = rows[0].BackupServer?.Trim() ?? "";
                if (string.IsNullOrWhiteSpace(backupServer) || rows.Any(x =>
                    !string.Equals(x.BackupServer?.Trim(), backupServer, StringComparison.OrdinalIgnoreCase)))
                    throw new InvalidOperationException("CSV tek bir BackupServer içermelidir.");
                ValidateBackupSessions(rows);
                DateTime snapshotTime = rows.Max(x => x.Timestamp.UtcDateTime);
                if (snapshotTime > DateTime.UtcNow.AddMinutes(15) ||
                    snapshotTime - rows.Min(x => x.Timestamp.UtcDateTime) > TimeSpan.FromMinutes(10))
                    throw new InvalidOperationException("Backup CSV snapshot zamanı tutarsız.");

                await using SqlConnection connection = new(connectionString);
                await connection.OpenAsync(cancellationToken);
                await EnsureCollectorExistsAsync(connection, collectorId, cancellationToken);
                await using SqlTransaction transaction =
                    (SqlTransaction)await connection.BeginTransactionAsync(System.Data.IsolationLevel.Serializable, cancellationToken);
                try
                {
                    if (!await IsInventoryTargetAsync(connection, transaction, collectorId, "Backup",
                        rows[0].BackupServerDeviceID, backupServer, cancellationToken))
                    {
                        await transaction.CommitAsync(cancellationToken);
                        MoveToArchiveByTypeAndCsvDate(filePath, incomingRoot, archiveRoot);
                        logger.LogWarning("Envanter dışı backup paketi atlandı: {File}", filePath);
                        return;
                    }

                    // A stale file must not remove newer job/task snapshots.
                    DateTime? latestSqlSnapshot;
                    const string latestSql = "SELECT MAX(CollectedAt) FROM dbo.BackupJobs WITH (UPDLOCK,HOLDLOCK) WHERE CollectorId=@CollectorId AND BackupServer=@BackupServer;";
                    await using (SqlCommand cmd = new(latestSql, connection, transaction))
                    {
                        cmd.Parameters.AddWithValue("@CollectorId", collectorId);
                        cmd.Parameters.AddWithValue("@BackupServer", backupServer);
                        object? value = await cmd.ExecuteScalarAsync(cancellationToken);
                        latestSqlSnapshot = value is null || value == DBNull.Value ? null : Convert.ToDateTime(value);
                    }
                    if (latestSqlSnapshot.HasValue && snapshotTime <= latestSqlSnapshot.Value)
                    {
                        await transaction.CommitAsync(cancellationToken);
                        string archivedOld = MoveToArchiveByTypeAndCsvDate(filePath, incomingRoot, archiveRoot);
                        logger.LogInformation("BackupMetrics eski snapshot atlandı: {File}, Archive={Archive}", filePath, archivedOld);
                        return;
                    }
                    // Current job IDs are staged for scoped reconciliation.
                    await using (SqlCommand cmd = new("CREATE TABLE #CurrentBackupJobIds (JobId uniqueidentifier NOT NULL PRIMARY KEY);", connection, transaction))
                        await cmd.ExecuteNonQueryAsync(cancellationToken);
                    foreach (Guid id in rows.Select(x => x.JobID!.Value).Distinct())
                    {
                        await using SqlCommand cmd = new("INSERT #CurrentBackupJobIds(JobId) VALUES (@Id);", connection, transaction);
                        cmd.Parameters.AddWithValue("@Id", id);
                        await cmd.ExecuteNonQueryAsync(cancellationToken);
                    }
                    int jobsInserted = 0, jobsUpdated = 0, staleSkipped = 0, tasksInserted = 0;
                    foreach (var group in rows.GroupBy(x => x.JobID!.Value))
                    {
                        // A packet must describe exactly one job session, with all its VM tasks.
                        Guid? sessionId = group.First().SessionID;
                        if (group.Any(x => x.SessionID != sessionId))
                            throw new InvalidOperationException($"Job {group.Key}: tek CSV içinde farklı SessionID bulundu.");
                        if (group.Where(x => x.TaskSessionID.HasValue && x.TaskSessionID != Guid.Empty)
                            .GroupBy(x => x.TaskSessionID!.Value).Any(x => x.Count() > 1))
                            throw new InvalidOperationException($"Job {group.Key}: yinelenen TaskSessionID bulundu.");

                        BackupMetricsCsvRow job = group.First();
                        DateTime incomingRun = job.LastStart?.UtcDateTime ?? DateTime.MinValue;
                        DateTime incomingCollected = group.Max(x => x.Timestamp.UtcDateTime);
                        const string lookup = """
SELECT TOP (1) BackupJobId, LastRun, CollectedAt, SessionId
FROM dbo.BackupJobs WITH (UPDLOCK, HOLDLOCK)
WHERE CollectorId=@CollectorId AND BackupServer=@BackupServer AND JobIdExternal=@JobIdExternal
ORDER BY BackupJobId DESC;
""";
                        long? backupJobId = null;
                        DateTime? existingRun = null, existingCollected = null;
                        Guid? existingSession = null;
                        await using (SqlCommand cmd = new(lookup, connection, transaction))
                        {
                            cmd.Parameters.AddWithValue("@CollectorId", collectorId);
                            cmd.Parameters.AddWithValue("@BackupServer", backupServer);
                            cmd.Parameters.AddWithValue("@JobIdExternal", group.Key);
                            await using var reader = await cmd.ExecuteReaderAsync(cancellationToken);
                            if (await reader.ReadAsync(cancellationToken))
                            {
                                backupJobId = reader.GetInt64(0);
                                existingRun = reader.IsDBNull(1) ? null : reader.GetDateTime(1);
                                existingCollected = reader.IsDBNull(2) ? null : reader.GetDateTime(2);
                                existingSession = reader.IsDBNull(3) ? null : reader.GetGuid(3);
                            }
                        }
                        const string upsert = """
UPDATE dbo.BackupJobs SET
 JobName=@JobName,JobType=@JobType,Platform=@Platform,LastRun=@LastRun,
 LastResult=@LastResult,DurationSeconds=@DurationSeconds,CollectedAt=@CollectedAt,
 DeviceId=@DeviceId,ProtectedServer=NULL,ProtectedFQDN=NULL,InventoryMatched=NULL,
 BackupServer=@BackupServer,BackupServerDeviceId=@BackupServerDeviceId,
 Provider=@Provider,ProviderVersion=@ProviderVersion,SessionId=@SessionId,
 TaskSessionId=NULL,Enabled=@Enabled,LastEnd=@LastEnd,State=@State,
 ErrorMessage=@ErrorMessage,BackupMode=@BackupMode,BackupSizeBytes=@BackupSizeBytes,IsFullMode=@IsFullMode
WHERE BackupJobId=@BackupJobId;
""";
                        const string insert = """
INSERT dbo.BackupJobs
(CollectorId,JobIdExternal,JobName,JobType,Platform,LastRun,LastResult,DurationSeconds,CollectedAt,
 DeviceId,BackupServer,BackupServerDeviceId,Provider,ProviderVersion,SessionId,Enabled,LastEnd,State,
 ErrorMessage,BackupMode,BackupSizeBytes,IsFullMode)
OUTPUT INSERTED.BackupJobId
VALUES
(@CollectorId,@JobIdExternal,@JobName,@JobType,@Platform,@LastRun,@LastResult,@DurationSeconds,@CollectedAt,
 @DeviceId,@BackupServer,@BackupServerDeviceId,@Provider,@ProviderVersion,@SessionId,@Enabled,@LastEnd,@State,
 @ErrorMessage,@BackupMode,@BackupSizeBytes,@IsFullMode);
""";
                        await using (SqlCommand cmd = new(backupJobId.HasValue ? upsert : insert, connection, transaction))
                        {
                            cmd.Parameters.AddWithValue("@CollectorId", collectorId);
                            cmd.Parameters.AddWithValue("@JobIdExternal", group.Key);
                            cmd.Parameters.AddWithValue("@BackupJobId", (object?)backupJobId ?? DBNull.Value);
                            AddNullable(cmd, "@JobName", job.JobName);
                            AddNullable(cmd, "@JobType", job.JobType);
                            AddNullable(cmd, "@Platform", job.Platform ?? job.Provider);
                            cmd.Parameters.AddWithValue("@LastRun", (object?)job.LastStart?.UtcDateTime ?? DBNull.Value);
                            AddNullable(cmd, "@LastResult", job.Result);
                            cmd.Parameters.AddWithValue("@DurationSeconds", (object?)BackupDuration(job) ?? DBNull.Value);
                            cmd.Parameters.AddWithValue("@CollectedAt", incomingCollected);
                            AddNullable(cmd, "@DeviceId", job.DeviceID);
                            AddNullable(cmd, "@BackupServer", job.BackupServer);
                            AddNullable(cmd, "@BackupServerDeviceId", job.BackupServerDeviceID);
                            AddNullable(cmd, "@Provider", job.Provider);
                            AddNullable(cmd, "@ProviderVersion", job.ProviderVersion);
                            cmd.Parameters.AddWithValue("@SessionId", (object?)sessionId ?? DBNull.Value);
                            cmd.Parameters.AddWithValue("@Enabled", (object?)job.Enabled ?? DBNull.Value);
                            cmd.Parameters.AddWithValue("@LastEnd", (object?)job.LastEnd?.UtcDateTime ?? DBNull.Value);
                            AddNullable(cmd, "@State", job.State);
                            AddNullable(cmd, "@ErrorMessage", job.ErrorMessage);
                            AddNullable(cmd, "@BackupMode", job.BackupMode);
                            cmd.Parameters.AddWithValue("@BackupSizeBytes", (object?)job.BackupSizeBytes ?? DBNull.Value);
                            cmd.Parameters.AddWithValue("@IsFullMode", (object?)job.IsFullMode ?? DBNull.Value);
                            if (backupJobId.HasValue)
                            {
                                await cmd.ExecuteNonQueryAsync(cancellationToken);
                                jobsUpdated++;
                            }
                            else
                            {
                                backupJobId = Convert.ToInt64(await cmd.ExecuteScalarAsync(cancellationToken));
                                jobsInserted++;
                            }
                        }

                        // Old row-per-task imports can leave multiple BackupJobs per JobID.
                        // Keep the selected parent and remove legacy duplicates after their children.
                        const string deleteDuplicateTasks = "DELETE t FROM dbo.BackupTasks t JOIN dbo.BackupJobs b ON b.BackupJobId=t.BackupJobId WHERE b.CollectorId=@CollectorId AND b.BackupServer=@BackupServer AND b.JobIdExternal=@JobIdExternal AND b.BackupJobId<>@KeepId;";
                        const string deleteDuplicateJobs = "DELETE FROM dbo.BackupJobs WHERE CollectorId=@CollectorId AND BackupServer=@BackupServer AND JobIdExternal=@JobIdExternal AND BackupJobId<>@KeepId;";
                        foreach (string sql in new[] { deleteDuplicateTasks, deleteDuplicateJobs })
                        {
                            await using SqlCommand cleanup = new(sql, connection, transaction);
                            cleanup.Parameters.AddWithValue("@CollectorId", collectorId);
                            cleanup.Parameters.AddWithValue("@BackupServer", backupServer);
                            cleanup.Parameters.AddWithValue("@JobIdExternal", group.Key);
                            cleanup.Parameters.AddWithValue("@KeepId", backupJobId!.Value);
                            await cleanup.ExecuteNonQueryAsync(cancellationToken);
                        }
                        // Replace the child snapshot atomically, including same-session retransmissions.
                        await using (SqlCommand delete = new("DELETE FROM dbo.BackupTasks WHERE BackupJobId=@BackupJobId;", connection, transaction))
                        {
                            delete.Parameters.AddWithValue("@BackupJobId", backupJobId.Value);
                            await delete.ExecuteNonQueryAsync(cancellationToken);
                        }
                        const string insertTask = """
INSERT dbo.BackupTasks
(BackupJobId,SessionId,TaskSessionId,ProtectedServer,ObjectId,Platform,BackupMode,IsFullMode,
 StartTime,EndTime,DurationSeconds,Result,State,ErrorMessage,ProcessedBytes,ReadBytes,
 TransferredBytes,TotalBytes,CollectedAt)
VALUES
(@BackupJobId,@SessionId,@TaskSessionId,@ProtectedServer,@ObjectId,@Platform,@BackupMode,@IsFullMode,
 @StartTime,@EndTime,@DurationSeconds,@Result,@State,@ErrorMessage,@ProcessedBytes,@ReadBytes,
 @TransferredBytes,@TotalBytes,@CollectedAt);
""";
                        foreach (BackupMetricsCsvRow task in group.Where(x => x.TaskSessionID.HasValue && x.TaskSessionID != Guid.Empty))
                        {
                            if (string.IsNullOrWhiteSpace(task.ProtectedServer))
                                throw new InvalidOperationException($"Job {group.Key}: TaskSessionID mevcut fakat ProtectedServer boş.");
                            await using SqlCommand cmd = new(insertTask, connection, transaction);
                            cmd.Parameters.AddWithValue("@BackupJobId", backupJobId.Value);
                            cmd.Parameters.AddWithValue("@SessionId", (object?)task.SessionID ?? DBNull.Value);
                            cmd.Parameters.AddWithValue("@TaskSessionId", task.TaskSessionID!.Value);
                            AddNullable(cmd, "@ProtectedServer", task.ProtectedServer);
                            AddNullable(cmd, "@ObjectId", task.ObjectID);
                            AddNullable(cmd, "@Platform", task.TaskPlatform ?? task.Platform ?? task.Provider);
                            AddNullable(cmd, "@BackupMode", task.TaskBackupMode ?? task.BackupMode);
                            cmd.Parameters.AddWithValue("@IsFullMode", (object?)task.TaskIsFullMode ?? task.IsFullMode ?? (object)DBNull.Value);
                            cmd.Parameters.AddWithValue("@StartTime", (object?)task.TaskStart?.UtcDateTime ?? DBNull.Value);
                            cmd.Parameters.AddWithValue("@EndTime", (object?)task.TaskEnd?.UtcDateTime ?? DBNull.Value);
                            cmd.Parameters.AddWithValue("@DurationSeconds", (object?)task.TaskDurationSeconds ?? DBNull.Value);
                            AddNullable(cmd, "@Result", task.TaskResult);
                            AddNullable(cmd, "@State", task.TaskState);
                            AddNullable(cmd, "@ErrorMessage", task.TaskErrorMessage);
                            cmd.Parameters.AddWithValue("@ProcessedBytes", (object?)task.ProcessedBytes ?? DBNull.Value);
                            cmd.Parameters.AddWithValue("@ReadBytes", (object?)task.ReadBytes ?? DBNull.Value);
                            cmd.Parameters.AddWithValue("@TransferredBytes", (object?)task.TransferredBytes ?? DBNull.Value);
                            cmd.Parameters.AddWithValue("@TotalBytes", (object?)task.TotalBytes ?? DBNull.Value);
                            cmd.Parameters.AddWithValue("@CollectedAt", task.Timestamp.UtcDateTime);
                            await cmd.ExecuteNonQueryAsync(cancellationToken);
                            tasksInserted++;
                        }
                    }
                    // Delete only jobs absent from the authoritative snapshot, within this server scope.
                    const string removeStaleTasks = "DELETE t FROM dbo.BackupTasks t JOIN dbo.BackupJobs b ON b.BackupJobId=t.BackupJobId WHERE b.CollectorId=@CollectorId AND b.BackupServer=@BackupServer AND NOT EXISTS (SELECT 1 FROM #CurrentBackupJobIds k WHERE k.JobId=b.JobIdExternal);";
                    const string removeStaleJobs = "DELETE b FROM dbo.BackupJobs b WHERE b.CollectorId=@CollectorId AND b.BackupServer=@BackupServer AND NOT EXISTS (SELECT 1 FROM #CurrentBackupJobIds k WHERE k.JobId=b.JobIdExternal);";
                    foreach (string sql in new[] { removeStaleTasks, removeStaleJobs })
                    {
                        await using SqlCommand cleanup = new(sql, connection, transaction);
                        cleanup.Parameters.AddWithValue("@CollectorId", collectorId);
                        cleanup.Parameters.AddWithValue("@BackupServer", backupServer);
                        await cleanup.ExecuteNonQueryAsync(cancellationToken);
                    }
                    await transaction.CommitAsync(cancellationToken);
                    string archivedFile = MoveToArchiveByTypeAndCsvDate(filePath, incomingRoot, archiveRoot);
                    logger.LogInformation("BackupMetrics V2 başarılı. Jobs Insert={Inserted}, Update={Updated}, Stale={Stale}, Tasks={Tasks}, Archive={Archive}",
                        jobsInserted, jobsUpdated, staleSkipped, tasksInserted, archivedFile);
                }
                catch
                {
                    if (transaction.Connection is not null)
                        await transaction.RollbackAsync(CancellationToken.None);
                    throw;
                }
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                throw;
            }
            catch (Exception ex) when (IsTransientSqlFailure(ex))
            {
                logger.LogWarning(ex, "SQL geçici olarak erişilemiyor. CSV Incoming klasöründe korunuyor; sonraki taramada yeniden denenecek: {File}", filePath);
            }
            catch (Exception ex)
            {
                logger.LogError(ex, "BackupMetrics V2 import BAŞARISIZ: {File}", filePath);
                try { MovePreservingRelativePath(filePath, incomingRoot, errorRoot); }
                catch (Exception moveEx) { logger.LogError(moveEx, "BackupMetrics CSV Errors klasörüne taşınamadı: {File}", filePath); }
            }
        }

        private static int? BackupDuration(BackupMetricsCsvRow row) =>
            row.DurationSeconds ?? (row.DurationMinutes.HasValue
                ? (int?)Math.Round(row.DurationMinutes.Value * 60m, MidpointRounding.AwayFromZero)
                : null);

        private static void ReadRequiredHeader(CsvReader csv, params string[] required)
        {
            if (!csv.Read()) throw new InvalidDataException("CSV header is missing.");
            csv.ReadHeader();
            ValidateCsvHeader(csv.HeaderRecord, required);
        }

        internal static void ValidateCsvHeader(string[]? header, string[] required)
        {
            var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            if (header is null || header.Any(name => string.IsNullOrWhiteSpace(name) || !names.Add(name.Trim())))
                throw new InvalidDataException("CSV header contains empty or duplicate names.");
            string[] missing = required.Where(name => !names.Contains(name)).ToArray();
            if (missing.Length != 0)
                throw new InvalidDataException("CSV headers missing: " + string.Join(", ", missing));
        }

        internal static string ResolveHardwareOccurrence(ServerHardwareCsvRow row, DateTime eventTime, bool hasSourceTime, string fallback)
        {
            const string prefix = "SourceHealth:";
            string? incident = row.EventOccurrenceId?.StartsWith(prefix, StringComparison.Ordinal) == true ? row.EventOccurrenceId :
                row.Value?.StartsWith(prefix, StringComparison.Ordinal) == true ? row.Value : null;
            if (row.Component == "CollectionFailure" && !string.IsNullOrEmpty(incident)) return incident;
            if (!string.IsNullOrWhiteSpace(row.EventOccurrenceId) && hasSourceTime)
                return row.EventOccurrenceId + "|" + eventTime.ToString("O", CultureInfo.InvariantCulture);
            return fallback;
        }
        internal static void ValidateBackupSessions(IReadOnlyList<BackupMetricsCsvRow> rows)
        {
            if (rows.Any(x => x.Timestamp == default || x.SessionID == Guid.Empty ||
                (x.TaskSessionID.HasValue && (x.TaskSessionID == Guid.Empty || !x.SessionID.HasValue))))
                throw new InvalidOperationException("Backup CSV zaman/session alanları geçersiz.");
            foreach (var group in rows.GroupBy(x => x.JobID!.Value))
            {
                if (group.Select(x => x.SessionID).Distinct().Count() != 1 ||
                    group.Where(x => x.TaskSessionID.HasValue && x.TaskSessionID != Guid.Empty)
                         .GroupBy(x => x.TaskSessionID).Any(x => x.Count() > 1))
                    throw new InvalidOperationException($"Job {group.Key}: tutarsız veya mükerrer task/session.");
                if (group.Any(x => x.TaskSessionID.HasValue && x.TaskSessionID != Guid.Empty &&
                                   string.IsNullOrWhiteSpace(x.ProtectedServer)))
                    throw new InvalidOperationException($"Job {group.Key}: task ProtectedServer eksik.");
            }
        }

        private static List<BackupMetricsCsvRow> ReadBackupMetricsCsv(string filePath)
        {
            CsvConfiguration config = new(CultureInfo.InvariantCulture)
            {
                HasHeaderRecord = true, Delimiter = ",", TrimOptions = TrimOptions.Trim,
                MissingFieldFound = null, HeaderValidated = null, DetectColumnCountChanges = true
            };
            using StreamReader reader = new(filePath);
            using CsvReader csv = new(reader, config);
            ReadRequiredHeader(csv, "CollectorID", "Timestamp", "BackupServer", "JobID", "SessionID", "TaskSessionID");
            string[] headers = csv.HeaderRecord ?? [];
            // Prevent old-format CSV from silently overwriting the V2 hierarchy.
            string[] required = ["CollectorID", "JobID", "SessionID", "JobName", "BackupMode", "IsFullMode",
                "TaskSessionID", "TaskStart", "TaskEnd", "TaskResult", "ProcessedBytes", "ReadBytes", "TransferredBytes"];
            string[] missing = required.Where(x => !headers.Contains(x, StringComparer.OrdinalIgnoreCase)).ToArray();
            if (missing.Length > 0)
                throw new InvalidOperationException("BackupMetrics V2 kolonları eksik: " + string.Join(", ", missing));
            return csv.GetRecords<BackupMetricsCsvRow>().ToList();
        }

        private static List<InventoryCsvRow> ReadInventoryCsv(string filePath, bool full = false)
        {
            CsvConfiguration config = new(CultureInfo.InvariantCulture)
            {
                HasHeaderRecord = true,
                Delimiter = ",",
                TrimOptions = TrimOptions.Trim,
                MissingFieldFound = null,
                HeaderValidated = null,
                DetectColumnCountChanges = true
            };

            if (full)
            {
                config = new CsvConfiguration(CultureInfo.InvariantCulture) { DetectColumnCountChanges = true };
            }
            using StreamReader reader = new(filePath);
            using CsvReader csv = new(reader, config);
            ReadRequiredHeader(csv, "CollectorID", "DeviceID", "IPAddress", "Category");
            if (full && (csv.HeaderRecord is null || !csv.HeaderRecord.Contains("SnapshotUtc") ||
                !csv.HeaderRecord.Contains("SnapshotCount") || csv.HeaderRecord.Distinct(StringComparer.OrdinalIgnoreCase).Count() != csv.HeaderRecord.Length))
                throw new InvalidDataException("Envanter snapshot başlığı geçersiz.");
            bool hasOtherIps = csv.HeaderRecord?.Any(h =>
                string.Equals(h?.Trim(), "OtherIPAddresses", StringComparison.OrdinalIgnoreCase)) == true;
            var rows = csv.GetRecords<InventoryCsvRow>().ToList();
            foreach (var row in rows) row.HasOtherIPAddressesColumn = hasOtherIps;
            return rows;
        }

        private static async Task EnsureCollectorExistsAsync(SqlConnection connection, Guid collectorId,
            CancellationToken cancellationToken)
        {
            const string sql = "SELECT COUNT(1) FROM dbo.Collectors WHERE CollectorId=@CollectorId AND IsActive=1;";
            await using SqlCommand command = new(sql, connection);
            command.Parameters.AddWithValue("@CollectorId", collectorId);
            int count = Convert.ToInt32(await command.ExecuteScalarAsync(cancellationToken));
            if (count == 0) throw new InvalidOperationException($"Collector SQL'de bulunamadı veya pasif: {collectorId}");
        }

        private static async Task<bool> InventoryExistsAsync(SqlConnection connection, SqlTransaction transaction,
            Guid collectorId, string deviceId, CancellationToken cancellationToken)
        {
            const string sql = "SELECT COUNT(1) FROM dbo.InventoryDevices WHERE CollectorId=@CollectorId AND DeviceId=@DeviceId;";
            await using SqlCommand command = new(sql, connection, transaction);
            command.Parameters.AddWithValue("@CollectorId", collectorId);
            command.Parameters.AddWithValue("@DeviceId", deviceId);
            return Convert.ToInt32(await command.ExecuteScalarAsync(cancellationToken)) > 0;
        }

        // Safety guard: same collector + verified FQDN must not acquire another DeviceId.
        // Existing rows are deliberately not merged/deleted; operator review is required.
        private static async Task RejectNewWindowsIdentityCollisionAsync(
            SqlConnection connection, SqlTransaction transaction, Guid collectorId,
            string deviceId, string? fqdn, CancellationToken cancellationToken)
        {
            if (string.IsNullOrWhiteSpace(deviceId) || string.IsNullOrWhiteSpace(fqdn)) return;
            const string sql = """
SELECT CASE WHEN EXISTS (
    SELECT 1 FROM dbo.WindowsServers WITH (UPDLOCK, HOLDLOCK)
    WHERE CollectorId=@Collector AND DeviceId<>@Device
      AND NULLIF(LTRIM(RTRIM(FQDN)), N'') IS NOT NULL
      AND UPPER(LTRIM(RTRIM(FQDN)))=UPPER(@Fqdn)
) OR EXISTS (
    SELECT 1 FROM dbo.InventoryDevices WITH (UPDLOCK, HOLDLOCK)
    WHERE CollectorId=@Collector AND Category=N'Windows Server' AND DeviceId<>@Device
      AND NULLIF(LTRIM(RTRIM(FQDN)), N'') IS NOT NULL
      AND UPPER(LTRIM(RTRIM(FQDN)))=UPPER(@Fqdn)
) THEN 1 ELSE 0 END;
""";
            await using var command = new SqlCommand(sql, connection, transaction);
            command.Parameters.Add("@Collector", System.Data.SqlDbType.UniqueIdentifier).Value = collectorId;
            command.Parameters.Add("@Device", System.Data.SqlDbType.NVarChar, 100).Value = deviceId;
            command.Parameters.Add("@Fqdn", System.Data.SqlDbType.NVarChar, 500).Value = fqdn.Trim();
            if (Convert.ToInt32(await command.ExecuteScalarAsync(cancellationToken)) != 0)
                throw new InvalidDataException(
                    $"Windows identity conflict: Collector={collectorId}, FQDN={fqdn}, incoming DeviceId={deviceId}. " +
                    "Existing records must be reviewed; no automatic merge or deletion was performed.");
        }

        private static async Task InsertInventoryAsync(SqlConnection connection, SqlTransaction transaction,
            InventoryCsvRow row, CancellationToken cancellationToken)
        {
            if (string.Equals(row.Category, "Windows Server", StringComparison.OrdinalIgnoreCase))
                await RejectNewWindowsIdentityCollisionAsync(connection, transaction, row.CollectorID,
                    row.DeviceID, row.FQDN, cancellationToken);
            const string sql = """
INSERT INTO dbo.InventoryDevices
(CollectorId,DeviceId,IPAddress,HostName,FQDN,Category,Vendor,Product,Model,OS,Version,Protocol,Endpoint,Confidence,Evidence,
 ServiceTag,SerialNumber,ManagerMac,OpenPorts,CredentialRequired,DiscoverySource,DnsResolved,WmiAccess,MonitoringStatus,LastSeen,LastDiscovered,OtherIPAddresses)
VALUES
(@CollectorId,@DeviceId,@IPAddress,@HostName,@FQDN,@Category,@Vendor,@Product,@Model,@OS,@Version,@Protocol,@Endpoint,@Confidence,@Evidence,
 @ServiceTag,@SerialNumber,@ManagerMac,@OpenPorts,@CredentialRequired,@DiscoverySource,@DnsResolved,@WmiAccess,@MonitoringStatus,@LastSeen,@LastDiscovered,@OtherIPAddresses);
""";
            await using SqlCommand command = new(sql, connection, transaction);
            AddInventoryParameters(command, row);
            await command.ExecuteNonQueryAsync(cancellationToken);
        }

        private static async Task UpdateInventoryAsync(SqlConnection connection, SqlTransaction transaction,
            InventoryCsvRow row, CancellationToken cancellationToken)
        {
            const string sql = """
UPDATE dbo.InventoryDevices SET
IPAddress=@IPAddress,OtherIPAddresses=CASE WHEN @HasOtherIPAddressesColumn=1 THEN @OtherIPAddresses ELSE OtherIPAddresses END,
HostName=@HostName,FQDN=@FQDN,Category=@Category,Vendor=@Vendor,Product=@Product,Model=@Model,OS=@OS,
Version=@Version,Protocol=@Protocol,Endpoint=@Endpoint,Confidence=@Confidence,Evidence=@Evidence,ServiceTag=@ServiceTag,
SerialNumber=@SerialNumber,ManagerMac=@ManagerMac,OpenPorts=@OpenPorts,CredentialRequired=@CredentialRequired,
DiscoverySource=@DiscoverySource,DnsResolved=@DnsResolved,WmiAccess=@WmiAccess,
MonitoringStatus=CASE WHEN MonitoringStatus='Active' AND ISNULL(@MonitoringStatus,'')='Discovered'
                      THEN 'Active' ELSE COALESCE(@MonitoringStatus,MonitoringStatus) END,
LastSeen=@LastSeen,LastDiscovered=@LastDiscovered
WHERE CollectorId=@CollectorId AND DeviceId=@DeviceId;
""";
            await using SqlCommand command = new(sql, connection, transaction);
            AddInventoryParameters(command, row);
            await command.ExecuteNonQueryAsync(cancellationToken);
        }

        private static void AddInventoryParameters(SqlCommand command, InventoryCsvRow row)
        {
            command.Parameters.AddWithValue("@CollectorId", row.CollectorID);
            command.Parameters.AddWithValue("@DeviceId", row.DeviceID);
            AddNullable(command, "@IPAddress", row.IPAddress);
            AddNullable(command, "@OtherIPAddresses", NormalizeOtherIpAddresses(row.OtherIPAddresses, row.IPAddress));
            command.Parameters.AddWithValue("@HasOtherIPAddressesColumn", row.HasOtherIPAddressesColumn);
            AddNullable(command, "@HostName", row.HostName);
            AddNullable(command, "@FQDN", row.FQDN); AddNullable(command, "@Category", row.Category);
            AddNullable(command, "@Vendor", row.Vendor); AddNullable(command, "@Product", row.Product);
            AddNullable(command, "@Model", row.Model); AddNullable(command, "@OS", row.OS);
            AddNullable(command, "@Version", row.Version); AddNullable(command, "@Protocol", row.Protocol);
            AddNullable(command, "@Endpoint", row.Endpoint); AddNullable(command, "@Confidence", row.Confidence);
            AddNullable(command, "@Evidence", row.Evidence); AddNullable(command, "@ServiceTag", row.ServiceTag);
            AddNullable(command, "@SerialNumber", row.SerialNumber); AddNullable(command, "@ManagerMac", row.ManagerMac);
            AddNullable(command, "@OpenPorts", row.OpenPorts); AddNullable(command, "@DiscoverySource", row.DiscoverySource);
            AddNullable(command, "@MonitoringStatus", row.MonitoringStatus);
            command.Parameters.AddWithValue("@CredentialRequired", (object?)row.CredentialRequired ?? DBNull.Value);
            command.Parameters.AddWithValue("@DnsResolved", (object?)row.DnsResolved ?? DBNull.Value);
            command.Parameters.AddWithValue("@WmiAccess", (object?)row.WmiAccess ?? DBNull.Value);
            command.Parameters.AddWithValue("@LastSeen", (object?)row.LastSeen?.UtcDateTime ?? DBNull.Value);
            command.Parameters.AddWithValue("@LastDiscovered", (object?)row.LastDiscovered?.UtcDateTime ?? DBNull.Value);
        }

        // An accepted Inventory revision owns the Windows Server primary IP. Metrics must not
        // overwrite that address with an older address carried in a delayed CSV packet.
        // Secondary IPs are updated only when the incoming CSV explicitly contains that column.
        private static async Task SyncWindowsSecondaryIpsAsync(
            SqlConnection connection, SqlTransaction transaction, InventoryCsvRow row,
            CancellationToken cancellationToken)
        {
            if (!string.Equals(row.Category?.Replace(" ", ""), "WindowsServer", StringComparison.OrdinalIgnoreCase))
                return;

            const string sql = """
UPDATE dbo.WindowsServers SET
    IPAddress=COALESCE(NULLIF(LTRIM(RTRIM(@IPAddress)), ''), IPAddress),
    OtherIPAddresses=CASE WHEN @HasOtherIPAddressesColumn=1 THEN @OtherIPAddresses ELSE OtherIPAddresses END
WHERE CollectorId=@CollectorId AND DeviceId=@DeviceId;
""";
            await using SqlCommand command = new(sql, connection, transaction);
            command.Parameters.AddWithValue("@CollectorId", row.CollectorID);
            command.Parameters.AddWithValue("@DeviceId", row.DeviceID);
            AddNullable(command, "@IPAddress", row.IPAddress);
            command.Parameters.AddWithValue("@HasOtherIPAddressesColumn", row.HasOtherIPAddressesColumn);
            AddNullable(command, "@OtherIPAddresses", NormalizeOtherIpAddresses(row.OtherIPAddresses, row.IPAddress));
            await command.ExecuteNonQueryAsync(cancellationToken);
        }

        private static string? NormalizeOtherIpAddresses(string? value, string? primary)
        {
            if (string.IsNullOrWhiteSpace(value) || value.Trim() == "-") return null;
            System.Net.IPAddress.TryParse(primary, out var mainIp);
            var ips = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var address in value.Split(new[] { ',', ';', '|' },
                         StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
            {
                if (!System.Net.IPAddress.TryParse(address, out var ip) ||
                    ip.AddressFamily != System.Net.Sockets.AddressFamily.InterNetwork ||
                    System.Net.IPAddress.IsLoopback(ip) ||
                    ip.Equals(mainIp))
                    continue;
                byte[] octets = ip.GetAddressBytes();
                if (octets[0] == 0 || octets[0] >= 224 ||
                    (octets[0] == 169 && octets[1] == 254)) continue;
                ips.Add(ip.ToString());
            }
            return ips.Count == 0 ? null : string.Join(",", ips.OrderBy(ip => ip, StringComparer.OrdinalIgnoreCase));
        }

        // MonitoringStatus = enrolled/monitored, HealthStatus = freshness of actual metric samples.
        // Historical metrics can prove enrollment, but only recent metrics make a device Online.
        // The reconciliation never demotes Active to Discovered just because metrics stopped.
        // No CSV schema changes are required; HealthStatus is SQL-managed.
        private async Task RefreshInventoryHealthAsync(string connectionString, CancellationToken cancellationToken)
        {
            int windowsMinutes = Math.Max(1, configuration.GetValue<int>("Monitoring:Health:WindowsStaleMinutes", 15));
            int vmwareMinutes = Math.Max(1, configuration.GetValue<int>("Monitoring:Health:VMwareStaleMinutes", 15));
            int hardwareMinutes = Math.Max(1, configuration.GetValue<int>("Monitoring:Health:HardwareStaleMinutes", 90));

            const string sql = """
;WITH Latest AS
(
    SELECT i.CollectorId, i.DeviceId, i.Category, i.MonitoringStatus,
           CASE
             WHEN i.Category = 'Windows Server' THEN wm.LastMetric
             WHEN i.Category = 'Server Hardware' THEN hm.LastMetric
             WHEN i.Category = 'VMware ESXi' THEN em.LastMetric
             ELSE NULL
           END AS LastMetric,
           CASE
             WHEN i.Category = 'Windows Server' THEN @WindowsMinutes
             WHEN i.Category = 'Server Hardware' THEN @HardwareMinutes
             WHEN i.Category = 'VMware ESXi' THEN @VMwareMinutes
             ELSE NULL
           END AS StaleMinutes
    FROM dbo.InventoryDevices i
    OUTER APPLY
    (
        SELECT MAX(m.CollectedAt) AS LastMetric
        FROM dbo.WindowsServers w
        INNER JOIN dbo.WindowsMetrics m ON m.WindowsServerId=w.WindowsServerId
        WHERE i.Category='Windows Server'
          AND w.CollectorId=i.CollectorId AND w.DeviceId=i.DeviceId
    ) wm
    OUTER APPLY
    (
        SELECT MAX(m.CollectedAt) AS LastMetric
        FROM dbo.ServerHardware h
        INNER JOIN dbo.ServerHardwareMetrics m ON m.ServerHardwareId=h.ServerHardwareId
        WHERE i.Category='Server Hardware' AND h.CollectorId=i.CollectorId
          AND (h.DeviceId=i.DeviceId OR
               (NULLIF(i.IPAddress,'') IS NOT NULL AND h.IPAddress=i.IPAddress
                AND NOT EXISTS
                (SELECT 1 FROM dbo.ServerHardware hx
                 WHERE hx.CollectorId=i.CollectorId AND hx.DeviceId=i.DeviceId)))
    ) hm
    OUTER APPLY
    (
        SELECT MAX(m.CollectedAt) AS LastMetric
        FROM dbo.ESXiHosts h
        INNER JOIN dbo.ESXiMetrics m ON m.ESXiHostId=h.ESXiHostId
        WHERE i.Category='VMware ESXi' AND h.CollectorId=i.CollectorId
          AND (h.Endpoint=i.Endpoint OR h.Endpoint=i.IPAddress OR h.IPAddress=i.IPAddress)
    ) em
)
UPDATE i SET
    MonitoringStatus=CASE WHEN l.LastMetric IS NOT NULL THEN 'Active' ELSE i.MonitoringStatus END,
    HealthStatus=CASE
        WHEN l.LastMetric IS NULL THEN 'Unknown'
        WHEN l.LastMetric >= DATEADD(MINUTE,-l.StaleMinutes,GETUTCDATE())
             AND l.LastMetric <= DATEADD(MINUTE,5,GETUTCDATE()) THEN 'Online'
        ELSE 'Stale'
    END
FROM dbo.InventoryDevices i
INNER JOIN Latest l ON l.CollectorId=i.CollectorId AND l.DeviceId=i.DeviceId
WHERE (l.LastMetric IS NOT NULL AND ISNULL(i.MonitoringStatus,'') <> 'Active')
   OR i.HealthStatus <> CASE
        WHEN l.LastMetric IS NULL THEN 'Unknown'
        WHEN l.LastMetric >= DATEADD(MINUTE,-l.StaleMinutes,GETUTCDATE())
             AND l.LastMetric <= DATEADD(MINUTE,5,GETUTCDATE()) THEN 'Online'
        ELSE 'Stale'
    END;
""";
            await using SqlConnection connection = new(connectionString);
            await connection.OpenAsync(cancellationToken);
            await using SqlCommand command = new(sql, connection);
            command.CommandTimeout = 120;
            command.Parameters.AddWithValue("@WindowsMinutes", windowsMinutes);
            command.Parameters.AddWithValue("@VMwareMinutes", vmwareMinutes);
            command.Parameters.AddWithValue("@HardwareMinutes", hardwareMinutes);
            int changed = await command.ExecuteNonQueryAsync(cancellationToken);
            if (changed > 0)
                logger.LogInformation("Inventory HealthStatus yenilendi. Değişen cihaz: {Count}", changed);
        }

        private static void AddNullable(SqlCommand command, string name, string? value) =>
            command.Parameters.AddWithValue(name, string.IsNullOrWhiteSpace(value) ? DBNull.Value : value);

        private static string MoveToArchiveByTypeAndCsvDate(string sourceFile, string sourceRoot, string archiveRoot)
        {
            string relativePath = Path.GetRelativePath(sourceRoot, sourceFile);
            string[] parts = relativePath.Split(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);

            // Expected Incoming layout: <Site>\<CollectorId>\<file.csv>
            string site = parts.Length >= 3 ? parts[0] : "UnknownSite";
            string collector = parts.Length >= 3 ? parts[1] : "UnknownCollector";
            string fileName = Path.GetFileName(sourceFile);
            string type = GetCsvType(fileName);
            DateTime producedAt = GetCsvProducedAt(fileName, sourceFile);
            string month = GetTurkishMonthName(producedAt.Month);

            string destinationDir = Path.Combine(archiveRoot, site, collector, type, producedAt.Year.ToString(CultureInfo.InvariantCulture), month);
            Directory.CreateDirectory(destinationDir);

            string destinationFile = Path.Combine(destinationDir, fileName);
            if (File.Exists(destinationFile))
            {
                string name = Path.GetFileNameWithoutExtension(fileName);
                string ext = Path.GetExtension(fileName);
                destinationFile = Path.Combine(destinationDir, $"{name}_{DateTime.Now:yyyyMMdd_HHmmssfff}{ext}");
            }

            File.Move(sourceFile, destinationFile);
            return destinationFile;
        }

        private static string GetCsvType(string fileName)
        {
            string[] types =
            {
                "BackupMetrics", "Heartbeat", "InventorySnapshot", "Inventory", "ServerHardwareEvents", "ServerHardwareMetrics",
                "VMwareEvents", "VMwareMetrics", "WindowsEvents", "WindowsMetrics"
            };

            return types.FirstOrDefault(t => fileName.StartsWith(t, StringComparison.OrdinalIgnoreCase))
                   ?? "Unknown";
        }

        private static DateTime GetCsvProducedAt(string fileName, string sourceFile)
        {
            string name = Path.GetFileNameWithoutExtension(fileName);
            string[] formats = { "yyyyMMdd_HHmmss", "yyyyMMdd_HHmmss_fff", "yyyy-MM-dd" };

            // New Collector names contain yyyyMMdd_HHmmss (optionally milliseconds / suffix).
            for (int i = 0; i <= name.Length - 15; i++)
            {
                string candidate = name.Substring(i, 15);
                if (DateTime.TryParseExact(candidate, "yyyyMMdd_HHmmss", CultureInfo.InvariantCulture, DateTimeStyles.None, out DateTime dt))
                    return dt;
            }

            // Legacy daily files contain yyyy-MM-dd.
            for (int i = 0; i <= name.Length - 10; i++)
            {
                string candidate = name.Substring(i, 10);
                if (DateTime.TryParseExact(candidate, "yyyy-MM-dd", CultureInfo.InvariantCulture, DateTimeStyles.None, out DateTime dt))
                    return dt;
            }

            // Legacy Inventory.csv has no date in its name.
            return File.GetLastWriteTime(sourceFile);
        }

        private static string GetTurkishMonthName(int month) => month switch
        {
            1 => "Ocak", 2 => "Subat", 3 => "Mart", 4 => "Nisan",
            5 => "Mayis", 6 => "Haziran", 7 => "Temmuz", 8 => "Agustos",
            9 => "Eylul", 10 => "Ekim", 11 => "Kasim", 12 => "Aralik",
            _ => month.ToString(CultureInfo.InvariantCulture)
        };

        private static string MovePreservingRelativePath(string sourceFile, string sourceRoot, string destinationRoot)
        {
            string relativePath = Path.GetRelativePath(sourceRoot, sourceFile);
            string destinationFile = Path.Combine(destinationRoot, relativePath);
            Directory.CreateDirectory(Path.GetDirectoryName(destinationFile)!);

            if (File.Exists(destinationFile))
            {
                string dir = Path.GetDirectoryName(destinationFile)!;
                string name = Path.GetFileNameWithoutExtension(destinationFile);
                string ext = Path.GetExtension(destinationFile);
                destinationFile = Path.Combine(dir, $"{name}_{DateTime.Now:yyyyMMdd_HHmmssfff}{ext}");
            }

            File.Move(sourceFile, destinationFile);
            return destinationFile;
        }
    // SQL bağlantı/erişilebilirlik kaynaklı geçici hatalarda CSV dosyasını koru.
    private static bool IsTransientSqlFailure(Exception ex)
    {
        for (Exception? current = ex; current is not null; current = current.InnerException)
        {
            if (current is SqlException sqlException)
            {
                foreach (SqlError error in sqlException.Errors)
                {
                    if (error.Number is -2 or 2 or 53 or 64 or 233 or 4060 or 10928 or 10929 or 40197 or 40501 or 40613 or 10053 or 10054 or 10060)
                        return true;
                }
            }
            if (current is TimeoutException)
                return true;
        }
        return false;
    }

    }

    public sealed class InventoryCsvRow
    {
        [CsvHelper.Configuration.Attributes.Optional]
        public DateTimeOffset? ScopeApprovedUtc { get; set; }
        [CsvHelper.Configuration.Attributes.Optional]
        public DateTimeOffset? SnapshotUtc { get; set; }
        [CsvHelper.Configuration.Attributes.Optional]
        public int? SnapshotCount { get; set; }
        public Guid CollectorID { get; set; }
        public string DeviceID { get; set; } = "";
        public string? IPAddress { get; set; }
        public string? OtherIPAddresses { get; set; }
        [CsvHelper.Configuration.Attributes.Ignore]
        public bool HasOtherIPAddressesColumn { get; set; }
        public string? HostName { get; set; }
        public string? FQDN { get; set; }
        public string? Category { get; set; }
        public string? Vendor { get; set; }
        public string? Product { get; set; }
        public string? Model { get; set; }
        public string? OS { get; set; }
        public string? Version { get; set; }
        public string? Protocol { get; set; }
        public string? Endpoint { get; set; }
        public string? Confidence { get; set; }
        public string? Evidence { get; set; }
        public string? ServiceTag { get; set; }
        public string? SerialNumber { get; set; }
        public string? ManagerMac { get; set; }
        public string? OpenPorts { get; set; }
        public bool? CredentialRequired { get; set; }
        public string? DiscoverySource { get; set; }
        public bool? DnsResolved { get; set; }
        public bool? WmiAccess { get; set; }
        public string? MonitoringStatus { get; set; }
        public DateTimeOffset? LastSeen { get; set; }
        public DateTimeOffset? LastDiscovered { get; set; }
    }

    public sealed class WindowsMetricsCsvRow
    {
        [CsvHelper.Configuration.Attributes.Optional]
        public int? DiskSnapshotCount { get; set; }

        public Guid CollectorID { get; set; }
        public DateTimeOffset Timestamp { get; set; }
        public string DeviceID { get; set; } = "";
        public string? DeviceType { get; set; }
        public string? HostName { get; set; }
        public string? FQDN { get; set; }
        public string? HostIP { get; set; }
        public string? OS { get; set; }
        public string? OSVersion { get; set; }
        public DateTimeOffset? LastBoot { get; set; }
        public decimal? UptimeHours { get; set; }
        public string? CPUName { get; set; }
        public int? CPUCores { get; set; }
        public int? CPULogicalProcessors { get; set; }
        public decimal? CPUPercent { get; set; }
        public decimal? RAMTotalGB { get; set; }
        public decimal? RAMUsedGB { get; set; }
        public decimal? RAMFreeGB { get; set; }
        public decimal? RAMUsedPercent { get; set; }
        public string? Drive { get; set; }
        public decimal? DiskSizeGB { get; set; }
        public decimal? DiskUsedGB { get; set; }
        public decimal? DiskFreeGB { get; set; }
        public decimal? DiskUsedPercent { get; set; }
        public string? Winmgmt { get; set; }
        public string? EventLog { get; set; }
        public string? LanmanServer { get; set; }
    }


    public sealed class WindowsEventCsvRow
    {
        public Guid CollectorID { get; set; }
        public DateTimeOffset Timestamp { get; set; }
        public string DeviceID { get; set; } = "";
        public string? DeviceType { get; set; }
        public string? HostName { get; set; }
        public string? FQDN { get; set; }
        public string? HostIP { get; set; }
        public string? LogName { get; set; }
        public string? RecordNumber { get; set; }
        public string? Level { get; set; }
        [CsvHelper.Configuration.Attributes.Name("EventID")]
        public string? EventCode { get; set; }
        [CsvHelper.Configuration.Attributes.Ignore]
        public int? EventID { get; set; }
        [CsvHelper.Configuration.Attributes.Ignore]
        public bool IsCollectionFailure { get; set; }
        public string? Source { get; set; }
        public string? Message { get; set; }
    }


    public sealed class ServerHardwareCsvRow
    {
        [CsvHelper.Configuration.Attributes.Optional]
        public string? EventTypeId { get; set; }
        [CsvHelper.Configuration.Attributes.Optional]
        public string? EventOccurrenceId { get; set; }
        [CsvHelper.Configuration.Attributes.Optional]
        public string? EventSource { get; set; }
        [CsvHelper.Configuration.Attributes.Optional]
        public int? ComponentSnapshotCount { get; set; }
        public Guid CollectorID { get; set; }
        public DateTimeOffset Timestamp { get; set; }
        public string DeviceID { get; set; } = "";
        public string? IPAddress { get; set; }
        public string? Vendor { get; set; }
        public string? HostName { get; set; }
        public string? Model { get; set; }
        public string? ServiceTag { get; set; }
        public string? Category { get; set; }
        public string? Component { get; set; }
        public string? Health { get; set; }
        public string? State { get; set; }
        public string? Value { get; set; }
        public string? PartNumber { get; set; }
        public string? SerialNumber { get; set; }
        public string? Message { get; set; }
        public string? Endpoint { get; set; }
    }

    public sealed class VMwareMetricsCsvRow
    {
        [CsvHelper.Configuration.Attributes.Optional]
        public int? HostSnapshotCount { get; set; }
        [CsvHelper.Configuration.Attributes.Optional]
        public string? ObjectId { get; set; }
        [CsvHelper.Configuration.Attributes.Optional]
        public int? VmSnapshotCount { get; set; }
        [CsvHelper.Configuration.Attributes.Optional]
        public int? DatastoreSnapshotCount { get; set; }
        public Guid CollectorID { get; set; }
        public DateTimeOffset Timestamp { get; set; }
        public string? Endpoint { get; set; }
        public string? RecordType { get; set; }
        public string? ObjectName { get; set; }
        public string? PowerState { get; set; }
        public int? vCPU { get; set; }
        public long? AssignedMemoryMB { get; set; }
        public string? ToolsStatus { get; set; }
        public string? GuestOS { get; set; }
        public decimal? CapacityBytes { get; set; }
        public decimal? FreeBytes { get; set; }
        public bool? Accessible { get; set; }
        public string? ESXiVersion { get; set; }
        public string? ESXiBuild { get; set; }
        public long? CpuUsageMHz { get; set; }
        public long? CpuTotalMHz { get; set; }
        public long? MemoryUsageMB { get; set; }
        public long? MemoryTotalMB { get; set; }
        public long? UptimeSeconds { get; set; }
        public string? MaintenanceMode { get; set; }
        public string? OverallStatus { get; set; }
    }

    public sealed class VMwareEventCsvRow
    {
        public Guid CollectorID { get; set; }
        public DateTimeOffset Timestamp { get; set; }
        public string? Endpoint { get; set; }
        public string? EventKey { get; set; }
        public string? EventType { get; set; }
        public string? Severity { get; set; }
        public string? UserName { get; set; }
        public string? ObjectName { get; set; }
        public string? Message { get; set; }
    }

    public sealed class BackupMetricsCsvRow
    {
        public Guid CollectorID { get; set; }
        public DateTimeOffset Timestamp { get; set; }
        public string? DeviceID { get; set; }
        public string? ProtectedServer { get; set; }
        public string? ProtectedFQDN { get; set; }
        public bool? InventoryMatched { get; set; }
        public string? BackupServer { get; set; }
        public string? BackupServerDeviceID { get; set; }
        public string? Provider { get; set; }
        public string? ProviderVersion { get; set; }
        public Guid? JobID { get; set; }
        public Guid? SessionID { get; set; }
        public Guid? TaskSessionID { get; set; }
        public string JobName { get; set; } = "";
        public string? JobType { get; set; }
        public string? Platform { get; set; }
        public bool? Enabled { get; set; }
        public DateTimeOffset? LastStart { get; set; }
        public DateTimeOffset? LastEnd { get; set; }
        public decimal? DurationMinutes { get; set; }
        public int? DurationSeconds { get; set; }
        public string? Result { get; set; }
        public string? State { get; set; }
        public string? ErrorMessage { get; set; }
        public string? BackupMode { get; set; }
        public bool? IsFullMode { get; set; }
        public long? BackupSizeBytes { get; set; }
        public string? ObjectID { get; set; }
        public string? TaskPlatform { get; set; }
        public string? TaskBackupMode { get; set; }
        public bool? TaskIsFullMode { get; set; }
        public DateTimeOffset? TaskStart { get; set; }
        public DateTimeOffset? TaskEnd { get; set; }
        public int? TaskDurationSeconds { get; set; }
        public string? TaskResult { get; set; }
        public string? TaskState { get; set; }
        public string? TaskErrorMessage { get; set; }
        public long? ProcessedBytes { get; set; }
        public long? ReadBytes { get; set; }
        public long? TransferredBytes { get; set; }
        public long? TotalBytes { get; set; }
    }



}
