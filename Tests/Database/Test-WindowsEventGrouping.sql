-- Windows event grouping check. READ ONLY.
-- Select the monitoring database in SSMS before executing.
SELECT TOP (100)
    c.CollectorName, w.HostName, e.LogName, e.EventId, e.Provider,
    e.FirstSeen, e.LastSeen, e.RepeatCount,
    COUNT_BIG(o.WindowsEventOccurrenceId) AS OccurrencesRecorded,
    CASE WHEN e.RepeatCount=COUNT_BIG(o.WindowsEventOccurrenceId) THEN 'OK' ELSE 'CHECK' END AS CounterCheck
FROM dbo.WindowsEvents e
JOIN dbo.WindowsServers w ON w.WindowsServerId=e.WindowsServerId
JOIN dbo.Collectors c ON c.CollectorId=w.CollectorId
LEFT JOIN dbo.WindowsEventOccurrences o ON o.WindowsEventId=e.WindowsEventId
GROUP BY c.CollectorName, w.HostName, e.WindowsEventId,
         e.LogName, e.EventId, e.Provider, e.FirstSeen, e.LastSeen, e.RepeatCount
ORDER BY e.LastSeen DESC;
GO
-- The grouping index should be present. No DDL is performed.
SELECT name, is_unique, is_disabled
FROM sys.indexes
WHERE object_id=OBJECT_ID(N'dbo.WindowsEvents') AND name LIKE N'%Event%Group%';
GO
