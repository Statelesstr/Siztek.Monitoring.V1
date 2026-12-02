-- READ ONLY. Select monitoring database in SSMS.
SET NOCOUNT ON;
SET XACT_ABORT ON;
DECLARE @CollectorId uniqueidentifier = NULL; -- NULL = all collectors


IF OBJECT_ID('dbo.WindowsEvents','U') IS NULL OR OBJECT_ID('dbo.WindowsEventOccurrences','U') IS NULL
 OR OBJECT_ID('dbo.VMwareEvents','U') IS NULL OR OBJECT_ID('dbo.ServerHardwareEvents','U') IS NULL
 OR OBJECT_ID('dbo.WindowsServers','U') IS NULL OR OBJECT_ID('dbo.ESXiHosts','U') IS NULL
 OR OBJECT_ID('dbo.ServerHardware','U') IS NULL
 THROW 51001, 'Required tables missing. No changes made.', 1;

SELECT 'WindowsEvents' AS SourceType,COUNT_BIG(*) AS EventRows FROM dbo.WindowsEvents e
 JOIN dbo.WindowsServers d ON d.WindowsServerId=e.WindowsServerId WHERE (@CollectorId IS NULL OR d.CollectorId=@CollectorId)
UNION ALL SELECT 'WindowsEventOccurrences',COUNT_BIG(*) FROM dbo.WindowsEventOccurrences o
 JOIN dbo.WindowsServers d ON d.WindowsServerId=o.WindowsServerId WHERE (@CollectorId IS NULL OR d.CollectorId=@CollectorId)
UNION ALL SELECT 'VMwareEvents',COUNT_BIG(*) FROM dbo.VMwareEvents e
 JOIN dbo.ESXiHosts d ON d.ESXiHostId=e.ESXiHostId WHERE (@CollectorId IS NULL OR d.CollectorId=@CollectorId)
UNION ALL SELECT 'ServerHardwareEvents',COUNT_BIG(*) FROM dbo.ServerHardwareEvents e
 JOIN dbo.ServerHardware d ON d.ServerHardwareId=e.ServerHardwareId WHERE (@CollectorId IS NULL OR d.CollectorId=@CollectorId);

SELECT 'Windows' AS SourceType, COUNT_BIG(*) AS DuplicateGroups FROM (SELECT WindowsServerId,EventHash FROM dbo.WindowsEvents WHERE EventHash IS NOT NULL GROUP BY WindowsServerId,EventHash HAVING COUNT_BIG(*)>1) d
UNION ALL SELECT 'VMware',COUNT_BIG(*) FROM (SELECT ESXiHostId,EventHash FROM dbo.VMwareEvents WHERE EventHash IS NOT NULL GROUP BY ESXiHostId,EventHash HAVING COUNT_BIG(*)>1) d
UNION ALL SELECT 'Hardware',COUNT_BIG(*) FROM (SELECT ServerHardwareId,EventHash FROM dbo.ServerHardwareEvents WHERE EventHash IS NOT NULL GROUP BY ServerHardwareId,EventHash HAVING COUNT_BIG(*)>1) d;
-- Duplicate counts above are global, regardless of CollectorId filter.
SELECT OBJECT_NAME(object_id) AS TableName,name,is_unique,is_disabled,has_filter,filter_definition FROM sys.indexes WHERE object_id IN (OBJECT_ID('dbo.WindowsEvents'),OBJECT_ID('dbo.VMwareEvents'),OBJECT_ID('dbo.ServerHardwareEvents'),OBJECT_ID('dbo.WindowsEventOccurrences'),OBJECT_ID('dbo.EventOccurrenceLedger')) AND is_unique=1;
