using Microsoft.Data.SqlClient;
using System.Data;

namespace Siztek.Infrastructure.AlertV1;

public sealed class Snapshot
{
    public List<Alert> Alerts { get; } = [];
    public Dictionary<string,string> ConfirmedHealthy { get; } = new(StringComparer.Ordinal);
    public Dictionary<string,ReviewHost> Reviews { get; } = new(StringComparer.Ordinal);
    public Dictionary<string,VmObservation> Vms { get; } = new(StringComparer.Ordinal);
    public Dictionary<string,string> HostGates { get; } = new(StringComparer.Ordinal);
    public HashSet<string> HardwareHostsFresh { get; } = new(StringComparer.Ordinal);
    public HashSet<string> Customers { get; } = new(StringComparer.Ordinal);
}
public sealed record VmObservation(string Id,string Name,string HostId,string HostName,string Endpoint,string Customer,string Power,DateTime SeenUtc);

public sealed class AlertRepository(ILogger<AlertRepository> logger)
{
    private static string Str(DataRow r,string col) => r.IsNull(col)?"":Convert.ToString(r[col])??"";
    private static double Num(DataRow r,string col) => r.IsNull(col)?0:Convert.ToDouble(r[col]);
    private static DateTime? Dt(DataRow r,string col) => r.IsNull(col)?null:DateTime.SpecifyKind(Convert.ToDateTime(r[col]),DateTimeKind.Utc);
    private static string Stamp(DateTime d) => d.ToString("yyyy-MM-dd HH:mm:ss")+" UTC";
    private static string Id(DataRow r,string field) => Str(r,field);
    private static bool Fresh(DateTime? time,int ageMinutes,DateTime now) => time.HasValue && (now-time.Value).TotalMinutes <= ageMinutes && (now-time.Value).TotalMinutes >= -5;
    private static void Add(Snapshot s,string key,string severity,string category,string customer,string host,string ip,string details,DateTime date) => s.Alerts.Add(new(key,severity,category,customer,host,ip,details,date));
    private static async Task<DataTable> Query(SqlConnection con,string sql,CancellationToken ct)
    {
        await using var cmd=new SqlCommand(sql,con) {CommandTimeout=45};
        await using var reader=await cmd.ExecuteReaderAsync(ct);
        var dt=new DataTable();dt.Load(reader);
        return dt;
    }
    // No SQL writes. All source failures abort snapshot; missing data must never be treated as recovery.
    public async Task<Snapshot> ReadAsync(AlertOptions cfg,CancellationToken ct)
    {
        var now=DateTime.UtcNow;
        var s=new Snapshot();
        await using var con=new SqlConnection(cfg.ConnectionString);
        await con.OpenAsync(ct);
        // An empty alarm list still needs a customer-level daily status message.
        foreach(DataRow customer in (await Query(con,"SELECT CustomerName FROM dbo.Customers WHERE CustomerName IS NOT NULL",ct)).Rows)
            if(!string.IsNullOrWhiteSpace(Str(customer,"CustomerName"))) s.Customers.Add(Str(customer,"CustomerName"));
        foreach(DataRow r in (await Query(con,$@"
WITH M AS (
 SELECT w.WindowsServerId,w.HostName,w.IPAddress,w.CollectorId,
 COUNT(*) Samples,MIN(m.CollectedAt) FirstAt,MAX(m.CollectedAt) LastAt,
 MIN(CASE WHEN m.CpuPercent >= {cfg.CpuWarningPercent} THEN 1 ELSE 0 END) CpuAllHigh,
 MIN(CASE WHEN m.CpuPercent >= {cfg.CpuCriticalPercent} THEN 1 ELSE 0 END) CpuAllCritical,
 MIN(CASE WHEN m.MemoryPercent >= {cfg.MemoryWarningPercent} THEN 1 ELSE 0 END) RamAllHigh,
 MIN(CASE WHEN m.MemoryPercent >= {cfg.MemoryCriticalPercent} THEN 1 ELSE 0 END) RamAllCritical,
 MAX(m.CpuPercent) MaxCpu, MAX(m.MemoryPercent) MaxRam
 FROM dbo.WindowsServers w JOIN dbo.WindowsMetrics m ON m.WindowsServerId=w.WindowsServerId
 WHERE w.IsActive=1 AND m.CollectedAt>=DATEADD(MINUTE,-{cfg.SustainedMinutes},SYSUTCDATETIME())
 GROUP BY w.WindowsServerId,w.HostName,w.IPAddress,w.CollectorId)
SELECT M.*,c.CustomerName FROM M JOIN dbo.Collectors co ON co.CollectorId=M.CollectorId
JOIN dbo.Sites si ON si.SiteId=co.SiteId JOIN dbo.Customers c ON c.CustomerId=si.CustomerId
WHERE Samples >= {cfg.MinSamples} AND DATEDIFF(MINUTE,FirstAt,LastAt)>={Math.Max(1,cfg.SustainedMinutes-5)}",ct)).Rows)
        {
            string id=Id(r,"WindowsServerId"),customer=Str(r,"CustomerName"),host=Str(r,"HostName"),ip=Str(r,"IPAddress");
            var when=Dt(r,"LastAt")!.Value;
            if(Str(r,"CpuAllHigh")=="1") Add(s,$"WIN:{id}:CPU",Str(r,"CpuAllCritical")=="1"?"CRITICAL":"WARNING","CPU",customer,host,ip,$"CPU >= {cfg.CpuWarningPercent}% sustained; max {Num(r,"MaxCpu"):0.0}%",when);
            if(Str(r,"RamAllHigh")=="1") Add(s,$"WIN:{id}:RAM",Str(r,"RamAllCritical")=="1"?"CRITICAL":"WARNING","MEMORY",customer,host,ip,$"RAM >= {cfg.MemoryWarningPercent}% sustained; max {Num(r,"MaxRam"):0.0}%",when);
        }
        // Confirmed healthy CPU/RAM requires a fresh measurement from an active Collector.
        // Do not infer a recovery from a missing sample or a stopped Collector.
        foreach(DataRow r in (await Query(con,$@"
WITH M AS (SELECT m.WindowsServerId,m.CpuPercent,m.MemoryPercent,m.CollectedAt,
 ROW_NUMBER() OVER(PARTITION BY m.WindowsServerId ORDER BY m.CollectedAt DESC) rn
 FROM dbo.WindowsMetrics m)
SELECT m.WindowsServerId,m.CpuPercent,m.MemoryPercent,m.CollectedAt,co.LastHeartbeat
FROM M m JOIN dbo.WindowsServers w ON w.WindowsServerId=m.WindowsServerId
JOIN dbo.Collectors co ON co.CollectorId=w.CollectorId
WHERE m.rn=1 AND w.IsActive=1 AND co.IsActive=1",ct)).Rows)
        {
            if(!Fresh(Dt(r,"CollectedAt"),cfg.MetricFreshMinutes,now)||
               !Fresh(Dt(r,"LastHeartbeat"),cfg.CollectorOfflineMinutes,now)) continue;
            var id=Id(r,"WindowsServerId");
            if(!r.IsNull("CpuPercent") && Num(r,"CpuPercent")<cfg.CpuWarningPercent) s.ConfirmedHealthy[$"WIN:{id}:CPU"]="Fresh CPU below threshold";
            if(!r.IsNull("MemoryPercent") && Num(r,"MemoryPercent")<cfg.MemoryWarningPercent) s.ConfirmedHealthy[$"WIN:{id}:RAM"]="Fresh RAM below threshold";
        }
        // Disk: latest known observation (same principle as dashboard), never silently drop a
        // critical disk simply because Collector stopped. Mark stale explicitly in the mail.
        foreach(DataRow r in (await Query(con,$@"
WITH D AS (SELECT d.*,ROW_NUMBER() OVER(PARTITION BY d.WindowsServerId,d.Drive ORDER BY d.CollectedAt DESC,d.WindowsDiskMetricId DESC) rn
 FROM dbo.WindowsDiskMetrics d)
SELECT D.Drive,D.DiskUsedPercent,D.CollectedAt,w.WindowsServerId,w.HostName,w.IPAddress,c.CustomerName,co.LastHeartbeat
FROM D JOIN dbo.WindowsServers w ON w.WindowsServerId=D.WindowsServerId
JOIN dbo.Collectors co ON co.CollectorId=w.CollectorId JOIN dbo.Sites si ON si.SiteId=co.SiteId JOIN dbo.Customers c ON c.CustomerId=si.CustomerId
WHERE D.rn=1 AND w.IsActive=1 AND co.IsActive=1",ct)).Rows)
        {
            string drive=Str(r,"Drive"), key=$"WIN:{Id(r,"WindowsServerId")}:DISK:{drive}";
            if(r.IsNull("DiskUsedPercent") || r.IsNull("CollectedAt")) continue;
            double used=Num(r,"DiskUsedPercent"); var when=Dt(r,"CollectedAt")!.Value;
            bool fresh=Fresh(when,cfg.MetricFreshMinutes,now) && Fresh(Dt(r,"LastHeartbeat"),cfg.CollectorOfflineMinutes,now);
            if(used>=cfg.DiskWarningPercent)
                Add(s,key,used>=cfg.DiskCriticalPercent?"CRITICAL":"WARNING","DISK",Str(r,"CustomerName"),Str(r,"HostName"),Str(r,"IPAddress"),
                    $"Drive {drive}: {used:0.0}% used"+(fresh?"":" [LAST KNOWN - telemetry stale; current status unverified]"),when);
            else if(fresh) s.ConfirmedHealthy[key]=$"Fresh disk utilization {used:0.0}% below threshold";
        }

        // Keep track of hardware hosts receiving fresh samples, independently of their issue rows.
        // Without a complete per-component verification this is NOT enough to clear older findings.
        foreach(DataRow r in (await Query(con,@"
SELECT h.ServerHardwareId,MAX(m.CollectedAt) LatestAt,co.LastHeartbeat
FROM dbo.ServerHardware h
JOIN dbo.Collectors co ON co.CollectorId=h.CollectorId
JOIN dbo.ServerHardwareMetrics m ON m.ServerHardwareId=h.ServerHardwareId
WHERE h.IsActive=1 GROUP BY h.ServerHardwareId,co.LastHeartbeat",ct)).Rows)
            if(Fresh(Dt(r,"LatestAt"),cfg.MetricFreshMinutes,now) &&
               Fresh(Dt(r,"LastHeartbeat"),cfg.CollectorOfflineMinutes,now))
                s.HardwareHostsFresh.Add("HW:"+Id(r,"ServerHardwareId"));

        // Distinguish fresh component faults from stale historical findings. Component duplicated by metric kind is deduplicated.
        var freshHardware=new Dictionary<string,ReviewHost>(StringComparer.Ordinal);
        foreach(DataRow r in (await Query(con,@"
WITH H AS (SELECT m.*,ROW_NUMBER() OVER(PARTITION BY m.ServerHardwareId,ISNULL(m.ComponentType,''),ISNULL(m.ComponentName,''),ISNULL(m.MetricKind,'')
ORDER BY m.CollectedAt DESC,m.ServerHardwareMetricId DESC) rn FROM dbo.ServerHardwareMetrics m),
LAST_READING AS (SELECT ServerHardwareId,MAX(CollectedAt) LastReadingAt FROM dbo.ServerHardwareMetrics GROUP BY ServerHardwareId)
SELECT h.ServerHardwareId,h.ComponentType,h.ComponentName,h.Health,h.State,h.CollectedAt,
s.HostName,s.IPAddress,c.CustomerName,lr.LastReadingAt,co.LastHeartbeat
FROM H h JOIN dbo.ServerHardware s ON s.ServerHardwareId=h.ServerHardwareId
JOIN dbo.Collectors co ON co.CollectorId=s.CollectorId JOIN dbo.Sites si ON si.SiteId=co.SiteId
JOIN dbo.Customers c ON c.CustomerId=si.CustomerId
LEFT JOIN LAST_READING lr ON lr.ServerHardwareId=h.ServerHardwareId
WHERE h.rn=1 AND s.IsActive=1
AND LOWER(ISNULL(h.ComponentType,'')) NOT IN ('monitoring','collection','hardware logs')
AND (LOWER(ISNULL(h.Health,'')) IN ('critical','failed','error','degraded','warning')
OR LOWER(ISNULL(h.State,'')) IN ('critical','failed','error','degraded','warning'))",ct)).Rows)
        {
            string hostKey="HW:"+Id(r,"ServerHardwareId"),type=Str(r,"ComponentType"),component=Str(r,"ComponentName");
            string health=(Str(r,"Health")+" "+Str(r,"State")).Trim();
            string severity=System.Text.RegularExpressions.Regex.IsMatch(health,"critical|failed|error|degraded",System.Text.RegularExpressions.RegexOptions.IgnoreCase)?"CRITICAL":"WARNING";
            var reading=Dt(r,"CollectedAt")!.Value;
            bool isFresh=Fresh(reading,cfg.MetricFreshMinutes,now) && Fresh(Dt(r,"LastHeartbeat"),cfg.CollectorOfflineMinutes,now);
            var dictionary=isFresh?freshHardware:s.Reviews;
            if(!dictionary.TryGetValue(hostKey,out var group))
            {
                group=new ReviewHost {HostKey=hostKey,Customer=Str(r,"CustomerName"),IP=Str(r,"IPAddress"),LastReadingUtc=Dt(r,"LastReadingAt")??reading};
                dictionary[hostKey]=group;
            }
            if(!group.Findings.Any(f=>f.Component.Equals(type+" / "+component,StringComparison.OrdinalIgnoreCase)))
                group.Findings.Add(new(severity,type+" / "+component,$"{health} (last component reading {Stamp(reading)})"));
        }
        foreach(var h in freshHardware.Values)
            Add(s,h.HostKey,h.Findings.Any(f=>f.Severity=="CRITICAL")?"CRITICAL":"WARNING","HARDWARE",h.Customer,"HOST IP - "+h.IP,h.IP,string.Join("; ",h.Findings.Select(f=>f.Description)),h.LastReadingUtc);

        // V1.3: no ServerHardwareEvents consumption. Events are manual reports only.
        foreach(DataRow r in (await Query(con,$@"
SELECT b.BackupJobId,b.JobName,b.BackupServer,b.LastResult,b.LastEnd,b.LastRun,b.ErrorMessage,b.CollectedAt,co.LastHeartbeat,c.CustomerName
FROM dbo.BackupJobs b JOIN dbo.Collectors co ON co.CollectorId=b.CollectorId
JOIN dbo.Sites si ON si.SiteId=co.SiteId JOIN dbo.Customers c ON c.CustomerId=si.CustomerId
WHERE b.LastEnd IS NOT NULL OR b.LastRun IS NOT NULL
",ct)).Rows)
        {
            string result=Str(r,"LastResult").Trim().ToLowerInvariant();
            var backupKey=$"BACKUP:{Id(r,"BackupJobId")}";
            if(result is not ("failed" or "error" or "warning"))
            {
                // A new successful backup is positive recovery evidence.
                if(result is "success" or "successful" or "completed" or "ok")
                    if(Fresh(Dt(r,"CollectedAt"),cfg.BackupFreshMinutes,now) && Fresh(Dt(r,"LastHeartbeat"),cfg.CollectorOfflineMinutes,now))
                        s.ConfirmedHealthy[backupKey]="Fresh backup collection reports success";
                continue;
            }
            var when=Dt(r,"LastEnd")??Dt(r,"LastRun");if(when is null)continue;
            string job=Str(r,"JobName"),server=Str(r,"BackupServer");
            string extra=Str(r,"ErrorMessage");
            bool fresh=Fresh(Dt(r,"CollectedAt"),cfg.BackupFreshMinutes,now) && Fresh(Dt(r,"LastHeartbeat"),cfg.CollectorOfflineMinutes,now);
            string details=$"Backup job {result}; job: {job}; backup server: {server}; last execution: {Stamp(when.Value)}"+(string.IsNullOrWhiteSpace(extra)?"":"; details: "+extra)+
                (fresh?"":" [LAST KNOWN - backup collection stale; current status unverified]");
            Add(s,backupKey,result=="warning"?"WARNING":"CRITICAL","BACKUP",Str(r,"CustomerName"),server+" / "+job,"",details,when.Value);
        }
        foreach(DataRow r in (await Query(con,@"
SELECT co.CollectorId,co.CollectorName,co.LastHeartbeat,c.CustomerName
FROM dbo.Collectors co JOIN dbo.Sites si ON si.SiteId=co.SiteId
JOIN dbo.Customers c ON c.CustomerId=si.CustomerId WHERE co.IsActive=1",ct)).Rows)
        {
            var beat=Dt(r,"LastHeartbeat");if(!beat.HasValue) continue;
            string key="COLLECTOR:"+Id(r,"CollectorId");double mins=(now-beat.Value).TotalMinutes;
            if(mins>cfg.CollectorOfflineMinutes)
                Add(s,key,"CRITICAL","COLLECTOR_OFFLINE",Str(r,"CustomerName"),Str(r,"CollectorName"),"",$"No recent Collector heartbeat for {mins:0.0} minutes; monitored server states UNKNOWN, not confirmed offline.",beat.Value);
            else s.ConfirmedHealthy[key]=$"Fresh collector heartbeat ({mins:0.0} minutes old)";
        }
        foreach(DataRow r in (await Query(con,$@"
SELECT w.WindowsServerId,w.HostName,w.IPAddress,c.CustomerName,
(SELECT MAX(m.CollectedAt) FROM dbo.WindowsMetrics m WHERE m.WindowsServerId=w.WindowsServerId) MetricAt,
(SELECT MAX(d.CollectedAt) FROM dbo.WindowsDiskMetrics d WHERE d.WindowsServerId=w.WindowsServerId) DiskAt
FROM dbo.WindowsServers w JOIN dbo.Collectors co ON co.CollectorId=w.CollectorId
JOIN dbo.Sites si ON si.SiteId=co.SiteId JOIN dbo.Customers c ON c.CustomerId=si.CustomerId
WHERE w.IsActive=1 AND co.IsActive=1 AND co.LastHeartbeat>=DATEADD(MINUTE,-{cfg.CollectorOfflineMinutes},SYSUTCDATETIME())",ct)).Rows)
        {
            var dates=new[]{Dt(r,"MetricAt"),Dt(r,"DiskAt")}.Where(x=>x.HasValue).Select(x=>x!.Value).ToList();
            if(dates.Count==0)continue;
            var last=dates.Max();var mins=(now-last).TotalMinutes;
            if(mins<=cfg.WindowsDataStaleMinutes)
                s.ConfirmedHealthy["WIN:"+Id(r,"WindowsServerId")+":DATA_STALE"]="Current Windows telemetry received";
            else
                Add(s,"WIN:"+Id(r,"WindowsServerId")+":DATA_STALE","WARNING","WINDOWS_DATA_STALE",Str(r,"CustomerName"),Str(r,"HostName"),Str(r,"IPAddress"),$"Windows telemetry has not refreshed for {mins:0.0} minutes; Collector heartbeat fresh. NOT confirmed host offline.",last);
        }
        var schema=await Query(con,"SELECT CASE WHEN COL_LENGTH('dbo.ESXiHosts','CollectorId') IS NOT NULL THEN 1 ELSE 0 END HasCollector, CASE WHEN COL_LENGTH('dbo.ESXiHosts','SiteId') IS NOT NULL THEN 1 ELSE 0 END HasSite",ct);
        if(schema.Rows.Count!=1) throw new InvalidDataException("ESXi schema unknown");
        string scope=Convert.ToInt32(schema.Rows[0]["HasCollector"])==1
            ?"JOIN dbo.Collectors co ON co.CollectorId=h.CollectorId JOIN dbo.Sites si ON si.SiteId=co.SiteId"
            :Convert.ToInt32(schema.Rows[0]["HasSite"])==1
            ?"JOIN dbo.Sites si ON si.SiteId=h.SiteId JOIN dbo.Collectors co ON co.SiteId=si.SiteId"
            :throw new InvalidDataException("Neither CollectorId nor SiteId exists in ESXiHosts");
        foreach(DataRow r in (await Query(con,$@"
SELECT h.ESXiHostId,h.HostName,h.Endpoint,h.LastSeenAt,m.LastMetricAt,c.CustomerName
FROM dbo.ESXiHosts h {scope} JOIN dbo.Customers c ON c.CustomerId=si.CustomerId
OUTER APPLY(SELECT MAX(x.CollectedAt) LastMetricAt FROM dbo.ESXiMetrics x WHERE x.ESXiHostId=h.ESXiHostId) m
WHERE h.IsActive=1 AND co.IsActive=1 AND co.LastHeartbeat>=DATEADD(MINUTE,-{cfg.CollectorOfflineMinutes},SYSUTCDATETIME())",ct)).Rows)
        {
            var dates=new[]{Dt(r,"LastSeenAt"),Dt(r,"LastMetricAt")}.Where(x=>x.HasValue).Select(x=>x!.Value).ToList();
            if(dates.Count==0)continue;
            var last=dates.Max();var age=(now-last).TotalMinutes;
            if(age<=cfg.ESXiDataStaleMinutes)
                s.ConfirmedHealthy["ESXI:"+Id(r,"ESXiHostId")+":DATA_STALE"]="Current ESXi telemetry received";
            else
                Add(s,"ESXI:"+Id(r,"ESXiHostId")+":DATA_STALE","WARNING","ESXI_DATA_STALE",Str(r,"CustomerName"),Str(r,"HostName"),Str(r,"Endpoint"),$"ESXi telemetry stale for {age:0.0} minutes. Offline NOT confirmed.",last);
        }
        foreach(DataRow r in (await Query(con,$@"
SELECT h.ESXiHostId,h.LastSeenAt,co.LastHeartbeat,m.LastMetricAt
FROM dbo.ESXiHosts h {scope} OUTER APPLY(SELECT MAX(x.CollectedAt) LastMetricAt FROM dbo.ESXiMetrics x WHERE x.ESXiHostId=h.ESXiHostId) m
WHERE h.IsActive=1 AND co.IsActive=1",ct)).Rows)
        {
            string id=Id(r,"ESXiHostId");var dates=new[]{Dt(r,"LastSeenAt"),Dt(r,"LastMetricAt")}.Where(x=>x.HasValue).Select(x=>x!.Value).ToList();
            bool recent=Fresh(Dt(r,"LastHeartbeat"),cfg.CollectorOfflineMinutes,now)
                && dates.Count>0 && Fresh(dates.Max(),cfg.ESXiDataStaleMinutes,now);
            s.HostGates[id]=recent?"FRESH":"STALE_OR_UNKNOWN";
        }
        foreach(DataRow r in (await Query(con,$@"
SELECT v.VirtualMachineId,v.VMName,v.PowerState,v.LastSeenAt,h.ESXiHostId,h.HostName AS ESXiHostName,h.Endpoint,c.CustomerName
FROM dbo.VirtualMachines v JOIN dbo.ESXiHosts h ON h.ESXiHostId=v.ESXiHostId
{scope} JOIN dbo.Customers c ON c.CustomerId=si.CustomerId
WHERE v.IsActive=1 AND h.IsActive=1 AND co.IsActive=1",ct)).Rows)
        {
            var seen=Dt(r,"LastSeenAt");
            if(!Fresh(seen,cfg.VmStateFreshMinutes,now))continue;
            string id=Id(r,"VirtualMachineId"),hostId=Id(r,"ESXiHostId");
            if(!s.HostGates.TryGetValue(hostId,out var gate)||gate!="FRESH")continue;
            string raw=Str(r,"PowerState").Trim().ToLowerInvariant();
            string power=raw switch {"on" or "poweredon" or "poweron" or "running" or "true"=>"ON",
                "off" or "poweredoff" or "poweroff" or "stopped" or "false"=>"OFF",_=>""};
            if(power=="")continue;
            s.Vms[id]=new(id,Str(r,"VMName"),hostId,Str(r,"ESXiHostName"),Str(r,"Endpoint"),Str(r,"CustomerName"),power,seen!.Value);
        }
        logger.LogInformation("Snapshot read: {Alerts} active alarms, {Reviews} historical review hosts, {VMs} verified VM states",s.Alerts.Count,s.Reviews.Count,s.Vms.Count);
        return s;
    }
}
