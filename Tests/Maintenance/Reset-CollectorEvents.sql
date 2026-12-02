-- DANGEROUS MAINTENANCE: deletes historical events for selected collector and creates GLOBAL indexes.
-- Select correct database in SSMS. Full backup, stop ingestion, verify scope and replay policy first.
-- Use only in authorized maintenance window. Default is preview. Set @Apply=1 AND @Confirm only after review.
SET NOCOUNT ON;
SET XACT_ABORT ON;
DECLARE @CollectorId uniqueidentifier = NULL;
DECLARE @Apply bit = 0;
DECLARE @Confirm nvarchar(40) = N'';
IF @CollectorId IS NULL THROW 51000, 'Set CollectorId explicitly.', 1;
IF @Apply=1 AND @Confirm<>N'RESET COLLECTOR EVENTS' THROW 51003, 'Explicit confirmation required.', 1;
IF NOT EXISTS (SELECT 1 FROM dbo.Collectors WHERE CollectorId=@CollectorId) THROW 51004, 'Collector not found.', 1;

IF OBJECT_ID('dbo.WindowsEvents','U') IS NULL OR OBJECT_ID('dbo.WindowsEventOccurrences','U') IS NULL
 OR OBJECT_ID('dbo.VMwareEvents','U') IS NULL OR OBJECT_ID('dbo.ServerHardwareEvents','U') IS NULL
 OR OBJECT_ID('dbo.WindowsServers','U') IS NULL OR OBJECT_ID('dbo.ESXiHosts','U') IS NULL
 OR OBJECT_ID('dbo.ServerHardware','U') IS NULL
 THROW 51001, 'Required tables missing. No changes made.', 1;

SELECT 'WindowsEvents' AS SourceType,COUNT_BIG(*) AS CollectorRows FROM dbo.WindowsEvents e
 JOIN dbo.WindowsServers d ON d.WindowsServerId=e.WindowsServerId WHERE d.CollectorId=@CollectorId
UNION ALL SELECT 'WindowsEventOccurrences',COUNT_BIG(*) FROM dbo.WindowsEventOccurrences o
 JOIN dbo.WindowsServers d ON d.WindowsServerId=o.WindowsServerId WHERE d.CollectorId=@CollectorId
UNION ALL SELECT 'VMwareEvents',COUNT_BIG(*) FROM dbo.VMwareEvents e
 JOIN dbo.ESXiHosts d ON d.ESXiHostId=e.ESXiHostId WHERE d.CollectorId=@CollectorId
UNION ALL SELECT 'ServerHardwareEvents',COUNT_BIG(*) FROM dbo.ServerHardwareEvents e
 JOIN dbo.ServerHardware d ON d.ServerHardwareId=e.ServerHardwareId WHERE d.CollectorId=@CollectorId;
IF @Apply=0 BEGIN PRINT 'DRY RUN: no data changed. After backup and stopping service, set @Apply=1.'; RETURN; END;

BEGIN TRY
 BEGIN TRANSACTION;
 IF OBJECT_ID('dbo.EventOccurrenceLedger','U') IS NULL
 BEGIN
   CREATE TABLE dbo.EventOccurrenceLedger (
     EventOccurrenceLedgerId bigint IDENTITY(1,1) NOT NULL PRIMARY KEY,
     SourceType varchar(20) NOT NULL,
     DeviceRowId bigint NOT NULL,
     OccurrenceHash binary(32) NOT NULL,
     EventTime datetime2 NOT NULL
   );
 END;
 /* Scope the deletion strictly to the selected collector. */
 DELETE o FROM dbo.WindowsEventOccurrences o
 JOIN dbo.WindowsServers d ON d.WindowsServerId=o.WindowsServerId WHERE d.CollectorId=@CollectorId;
 DELETE e FROM dbo.WindowsEvents e
 JOIN dbo.WindowsServers d ON d.WindowsServerId=e.WindowsServerId WHERE d.CollectorId=@CollectorId;
 DELETE e FROM dbo.VMwareEvents e
 JOIN dbo.ESXiHosts d ON d.ESXiHostId=e.ESXiHostId WHERE d.CollectorId=@CollectorId;
 DELETE e FROM dbo.ServerHardwareEvents e
 JOIN dbo.ServerHardware d ON d.ServerHardwareId=e.ServerHardwareId WHERE d.CollectorId=@CollectorId;
 DELETE l FROM dbo.EventOccurrenceLedger l WHERE
   (l.SourceType='VMware' AND EXISTS(SELECT 1 FROM dbo.ESXiHosts d WHERE d.ESXiHostId=l.DeviceRowId AND d.CollectorId=@CollectorId))
   OR (l.SourceType='Hardware' AND EXISTS(SELECT 1 FROM dbo.ServerHardware d WHERE d.ServerHardwareId=l.DeviceRowId AND d.CollectorId=@CollectorId));

 /* Enforce one aggregate row per device + event hash across all customers.
    Abort transaction if other customers have duplicates: do not delete their data. */
 IF EXISTS (SELECT 1 FROM dbo.WindowsEvents WHERE EventHash IS NOT NULL
            GROUP BY WindowsServerId,EventHash HAVING COUNT_BIG(*)>1)
 OR EXISTS (SELECT 1 FROM dbo.VMwareEvents WHERE EventHash IS NOT NULL
            GROUP BY ESXiHostId,EventHash HAVING COUNT_BIG(*)>1)
 OR EXISTS (SELECT 1 FROM dbo.ServerHardwareEvents WHERE EventHash IS NOT NULL
            GROUP BY ServerHardwareId,EventHash HAVING COUNT_BIG(*)>1)
 THROW 51002, 'Duplicates remain outside selected collector scope; uniqueness constraints not installed. Rolled back.', 1;

 IF NOT EXISTS(SELECT 1 FROM sys.indexes WHERE object_id=OBJECT_ID('dbo.WindowsEvents') AND name='UX_Siztek_WindowsEvent_Group')
 CREATE UNIQUE INDEX UX_Siztek_WindowsEvent_Group ON dbo.WindowsEvents(WindowsServerId,EventHash) WHERE EventHash IS NOT NULL;
 IF NOT EXISTS(SELECT 1 FROM sys.indexes WHERE object_id=OBJECT_ID('dbo.VMwareEvents') AND name='UX_Siztek_VMwareEvent_Group')
 CREATE UNIQUE INDEX UX_Siztek_VMwareEvent_Group ON dbo.VMwareEvents(ESXiHostId,EventHash) WHERE EventHash IS NOT NULL;
 IF NOT EXISTS(SELECT 1 FROM sys.indexes WHERE object_id=OBJECT_ID('dbo.ServerHardwareEvents') AND name='UX_Siztek_HardwareEvent_Group')
 CREATE UNIQUE INDEX UX_Siztek_HardwareEvent_Group ON dbo.ServerHardwareEvents(ServerHardwareId,EventHash) WHERE EventHash IS NOT NULL;
 IF NOT EXISTS(SELECT 1 FROM sys.indexes WHERE object_id=OBJECT_ID('dbo.EventOccurrenceLedger') AND name='UX_EventOccurrenceLedger_Identity')
 CREATE UNIQUE INDEX UX_EventOccurrenceLedger_Identity ON dbo.EventOccurrenceLedger(SourceType,DeviceRowId,OccurrenceHash);
 IF NOT EXISTS(SELECT 1 FROM sys.indexes WHERE object_id=OBJECT_ID('dbo.WindowsEventOccurrences') AND name='UX_Siztek_WindowsEvent_Occurrence')
 CREATE UNIQUE INDEX UX_Siztek_WindowsEvent_Occurrence ON dbo.WindowsEventOccurrences(WindowsServerId,LogName,RecordNumber,EventTime);
 COMMIT TRANSACTION;
 PRINT 'COLLECTOR EVENT RESET COMPLETED. Event inventory/metrics untouched.';
END TRY
BEGIN CATCH
 IF @@TRANCOUNT>0 ROLLBACK TRANSACTION;
 THROW;
END CATCH;

SELECT 'WindowsEvents' SourceType,COUNT_BIG(*) Remaining FROM dbo.WindowsEvents e JOIN dbo.WindowsServers d ON d.WindowsServerId=e.WindowsServerId WHERE d.CollectorId=@CollectorId
UNION ALL SELECT 'VMwareEvents',COUNT_BIG(*) FROM dbo.VMwareEvents e JOIN dbo.ESXiHosts d ON d.ESXiHostId=e.ESXiHostId WHERE d.CollectorId=@CollectorId
UNION ALL SELECT 'ServerHardwareEvents',COUNT_BIG(*) FROM dbo.ServerHardwareEvents e JOIN dbo.ServerHardware d ON d.ServerHardwareId=e.ServerHardwareId WHERE d.CollectorId=@CollectorId;
