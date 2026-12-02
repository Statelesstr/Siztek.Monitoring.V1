using Microsoft.Data.SqlClient;
using System.Globalization;

var builder = WebApplication.CreateBuilder(args);
var access = new CustomerAccess(builder.Configuration);
var app = builder.Build();

app.UseDefaultFiles();
app.UseStaticFiles(new StaticFileOptions
{
    OnPrepareResponse = ctx =>
    {
        // Dashboard static files must always be revalidated after a publish.
        // This prevents browsers/proxies from running an old app.js/app.css.
        var headers = ctx.Context.Response.Headers;
        headers.CacheControl = "no-store, no-cache, must-revalidate, max-age=0";
        headers.Pragma = "no-cache";
        headers.Expires = "0";
    }
});

var connectionString = builder.Configuration.GetConnectionString("SiztekMonitoring")
    ?? throw new InvalidOperationException("ConnectionStrings:SiztekMonitoring bulunamadı.");

app.Use(async (context, next) =>
{
    if (!context.Request.Path.StartsWithSegments("/api"))
    {
        await next(context);
        return;
    }

    // IIS Windows Authentication sets the request identity before ASP.NET Core runs.
    if (context.User.Identity?.IsAuthenticated != true)
    {
        context.Response.StatusCode = StatusCodes.Status401Unauthorized;
        return;
    }
    if (!access.CanEnter(context.User))
    {
        app.Logger.LogWarning("Dashboard API access denied: Windows identity={Identity}; identityType={IdentityType}; authenticated={Authenticated}; configured operator group={OperatorGroup}",
            context.User.Identity?.Name ?? "(none)",
            context.User.Identity?.GetType().FullName ?? "(none)",
            context.User.Identity?.IsAuthenticated == true,
            builder.Configuration["Dashboard:OperatorGroup"] ?? "(missing)");
        context.Response.StatusCode = StatusCodes.Status403Forbidden;
        return;
    }

    await next(context);
});
var api = app.MapGroup("/api");
EventReportFeature.Map(api, connectionString, access, builder.Configuration, app.Logger);
api.MapGet("/dashboard", async (int? customerId, HttpContext context) =>
{
    if (customerId is null || customerId <= 0)
        return Results.BadRequest(new { message = "customerId zorunludur." });
    if (!access.CanRead(context.User, customerId.Value))
        return Results.StatusCode(StatusCodes.Status403Forbidden);
    return Results.Ok(await new SqlStore(connectionString).BuildDashboardAsync(customerId.Value));
});

// Query and authorize while the request is active, then serialize a concrete collection.
// Returning a deferred LINQ iterator from Results.Ok could produce HTTP 200 with
// an empty response when enumeration/serialization fails after headers are sent.
api.MapGet("/central/customers", async Task<IResult> (HttpContext context) =>
{
    try
    {
        var rows = await new CentralStore(connectionString).GetCustomersAsync();
        var visible = rows.Where(row => access.CanRead(
            context.User,
            Convert.ToInt32(row["CustomerId"], CultureInfo.InvariantCulture)))
            .ToList();
        return Results.Json(visible);
    }
    catch (Exception ex)
    {
        app.Logger.LogError(ex, "Dashboard customers API failed");
        return Results.Problem(title: "Müşteri listesi okunamadı.",
            statusCode: StatusCodes.Status500InternalServerError);
    }
});
api.MapGet("/central/customers/{id:int}", async (int id, HttpContext context) => {
    if (!access.CanRead(context.User, id))
        return Results.StatusCode(StatusCodes.Status403Forbidden);
    var item = await new CentralStore(connectionString).GetCustomerAsync(id);
    return item is null ? Results.NotFound() : Results.Ok(item);
});
api.MapPost("/central/customers", async (CustomerCreateRequest request, HttpContext context) => {
    if (!access.IsOperator(context.User))
        return Results.StatusCode(StatusCodes.Status403Forbidden);
    if (string.IsNullOrWhiteSpace(request.CustomerName) || string.IsNullOrWhiteSpace(request.SiteName) || string.IsNullOrWhiteSpace(request.CollectorName))
        return Results.BadRequest(new { message = "Müşteri, lokasyon ve Collector adı zorunludur." });
    return Results.Ok(await new CentralStore(connectionString).CreateCustomerAsync(request));
});
api.MapGet("/central/collectors", async Task<IResult> (HttpContext context) =>
{
    try
    {
        var rows = await new CentralStore(connectionString).GetCollectorsAsync();
        var visible = rows.Where(row => access.CanRead(
            context.User,
            Convert.ToInt32(row["CustomerId"], CultureInfo.InvariantCulture)))
            .ToList();
        return Results.Json(visible);
    }
    catch (Exception ex)
    {
        app.Logger.LogError(ex, "Dashboard collectors API failed");
        return Results.Problem(title: "Collector listesi okunamadı.",
            statusCode: StatusCodes.Status500InternalServerError);
    }
});
api.MapGet("/central/collectors/{collectorId:guid}/config", async (Guid collectorId, HttpContext context) => {
    if (!access.IsOperator(context.User))
        return Results.StatusCode(StatusCodes.Status403Forbidden);
    var cfg = await new CentralStore(connectionString).BuildCollectorConfigAsync(collectorId);
    return cfg is null ? Results.NotFound() : Results.File(System.Text.Encoding.UTF8.GetBytes(cfg.Value.Content), "text/plain; charset=utf-8", cfg.Value.FileName);
});

app.MapFallbackToFile("index.html");
app.Run();

sealed record CustomerCreateRequest(string CustomerName, string SiteName, string CollectorName, string? Notes);

sealed class CentralStore(string connectionString)
{
    // Tek kaynak: dbo.Customers -> dbo.Sites -> dbo.Collectors.
    // Telemetri tablolarındaki mevcut CollectorId değerleri korunur.
    public async Task<List<Dictionary<string, object?>>> GetCustomersAsync()
    {
        await using var cn = new SqlConnection(connectionString);
        await cn.OpenAsync();
        return await QueryObjAsync(cn, """
            SELECT c.CustomerId, c.CustomerName,
                   CAST(NULL AS nvarchar(4000)) AS Notes, c.CreatedAt,
                   COUNT(DISTINCT s.SiteId) AS SiteCount,
                   COUNT(DISTINCT co.CollectorId) AS CollectorCount,
                   COUNT(DISTINCT CASE WHEN co.LastHeartbeat >= DATEADD(MINUTE,-10,SYSUTCDATETIME())
                                       THEN co.CollectorId END) AS OnlineCollectors
            FROM dbo.Customers c
            LEFT JOIN dbo.Sites s ON s.CustomerId=c.CustomerId AND s.IsActive=1
            LEFT JOIN dbo.Collectors co ON co.SiteId=s.SiteId AND co.IsActive=1
            WHERE c.IsActive=1
            GROUP BY c.CustomerId,c.CustomerName,c.CreatedAt
            ORDER BY c.CustomerName;
            """);
    }

    public async Task<object?> GetCustomerAsync(int id)
    {
        await using var cn = new SqlConnection(connectionString);
        await cn.OpenAsync();
        var customer = (await QueryObjAsync(cn, """
            SELECT CustomerId,CustomerName,CustomerCode,
                   CAST(NULL AS nvarchar(4000)) AS Notes,CreatedAt
            FROM dbo.Customers WHERE CustomerId=@id AND IsActive=1
            """, new SqlParameter("@id",id))).FirstOrDefault();
        if (customer is null) return null;
        var sites = await QueryObjAsync(cn, """
            SELECT s.SiteId,s.SiteName,s.CreatedAt,co.CollectorId,co.CollectorName,
                   CASE WHEN co.CollectorId IS NULL THEN NULL
                        WHEN co.LastHeartbeat >= DATEADD(MINUTE,-10,SYSUTCDATETIME()) THEN 'Online'
                        ELSE 'Offline' END AS Status,
                   co.LastHeartbeat
            FROM dbo.Sites s
            LEFT JOIN dbo.Collectors co ON co.SiteId=s.SiteId AND co.IsActive=1
            WHERE s.CustomerId=@id AND s.IsActive=1
            ORDER BY s.SiteName,co.CollectorName
            """,new SqlParameter("@id",id));
        return new { customer,sites };
    }

    public async Task<object> CreateCustomerAsync(CustomerCreateRequest r)
    {
        await using var cn = new SqlConnection(connectionString);
        await cn.OpenAsync();
        await using var tx = (SqlTransaction)await cn.BeginTransactionAsync();
        try
        {
            // Kodlar API formunda bulunmadığından benzersiz olarak üretilir.
            // Adlar kullanıcı tarafından girildiği biçimde saklanır.
            var suffix = Guid.NewGuid().ToString("N")[..8].ToUpperInvariant();
            var customerCode = "C-" + suffix;
            var siteCode = "S-" + suffix;
            int cid;
            await using (var cmd = new SqlCommand("""
                INSERT dbo.Customers(CustomerName,CustomerCode)
                OUTPUT INSERTED.CustomerId VALUES(@name,@code)
                """,cn,tx))
            {
                cmd.Parameters.AddWithValue("@name",r.CustomerName.Trim());
                cmd.Parameters.AddWithValue("@code",customerCode);
                cid = Convert.ToInt32(await cmd.ExecuteScalarAsync());
            }
            int sid;
            await using (var cmd = new SqlCommand("""
                INSERT dbo.Sites(CustomerId,SiteName,SiteCode)
                OUTPUT INSERTED.SiteId VALUES(@cid,@name,@code)
                """,cn,tx))
            {
                cmd.Parameters.AddWithValue("@cid",cid);
                cmd.Parameters.AddWithValue("@name",r.SiteName.Trim());
                cmd.Parameters.AddWithValue("@code",siteCode);
                sid = Convert.ToInt32(await cmd.ExecuteScalarAsync());
            }
            var collectorId = Guid.NewGuid();
            await using (var cmd = new SqlCommand("""
                INSERT dbo.Collectors(CollectorId,SiteId,CollectorName)
                VALUES(@id,@sid,@name)
                """,cn,tx))
            {
                cmd.Parameters.AddWithValue("@id",collectorId);
                cmd.Parameters.AddWithValue("@sid",sid);
                cmd.Parameters.AddWithValue("@name",r.CollectorName.Trim());
                await cmd.ExecuteNonQueryAsync();
            }
            await tx.CommitAsync();
            return new { customerId=cid,siteId=sid,collectorId,
                customerName=r.CustomerName.Trim(),siteName=r.SiteName.Trim(),collectorName=r.CollectorName.Trim() };
        }
        catch { await tx.RollbackAsync(); throw; }
    }

    public async Task<List<Dictionary<string,object?>>> GetCollectorsAsync()
    {
        await using var cn = new SqlConnection(connectionString);
        await cn.OpenAsync();
        return await QueryObjAsync(cn, """
            SELECT co.CollectorId,co.CollectorName,
                   CASE WHEN co.LastHeartbeat >= DATEADD(MINUTE,-10,SYSUTCDATETIME())
                        THEN 'Online' ELSE 'Offline' END AS Status,
                   co.LastHeartbeat,co.CreatedAt,c.CustomerId,c.CustomerName,s.SiteId,s.SiteName
            FROM dbo.Collectors co
            JOIN dbo.Sites s ON s.SiteId=co.SiteId
            JOIN dbo.Customers c ON c.CustomerId=s.CustomerId
            WHERE co.IsActive=1 AND s.IsActive=1 AND c.IsActive=1
            ORDER BY c.CustomerName,s.SiteName,co.CollectorName
            """);
    }

    public async Task<(string FileName,string Content)?> BuildCollectorConfigAsync(Guid id)
    {
        await using var cn = new SqlConnection(connectionString);
        await cn.OpenAsync();
        var a = await QueryObjAsync(cn, """
            SELECT TOP (1) co.CollectorId,co.CollectorName,c.CustomerId,c.CustomerName,s.SiteId,s.SiteName
            FROM dbo.Collectors co
            JOIN dbo.Sites s ON s.SiteId=co.SiteId
            JOIN dbo.Customers c ON c.CustomerId=s.CustomerId
            WHERE co.CollectorId=@id AND co.IsActive=1 AND s.IsActive=1 AND c.IsActive=1
            """,new SqlParameter("@id",id));
        var x = a.FirstOrDefault();
        if (x is null) return null;
        string V(string k) => Convert.ToString(x[k]) ?? "";
        var content = $"ConfigVersion=1\r\nCustomerId={V("CustomerId")}\r\nCustomerName={V("CustomerName")}\r\nSiteId={V("SiteId")}\r\nSiteName={V("SiteName")}\r\nCollectorId={V("CollectorId")}\r\nCollectorName={V("CollectorName")}\r\n";
        var safe = string.Concat(V("CustomerName").Select(ch => char.IsLetterOrDigit(ch) ? ch : '_'));
        return ($"{safe}_{V("SiteId")}_Collector.txt",content);
    }

    static async Task<List<Dictionary<string,object?>>> QueryObjAsync(SqlConnection cn,string sql,params SqlParameter[] ps)
    {
        await using var cmd = new SqlCommand(sql,cn);
        if (ps.Length>0) cmd.Parameters.AddRange(ps);
        await using var rd = await cmd.ExecuteReaderAsync();
        var list = new List<Dictionary<string,object?>>();
        while (await rd.ReadAsync())
        {
            var d = new Dictionary<string,object?>(StringComparer.OrdinalIgnoreCase);
            for (int i=0;i<rd.FieldCount;i++) d[rd.GetName(i)] = rd.IsDBNull(i) ? null : rd.GetValue(i);
            list.Add(d);
        }
        return list;
    }
}

sealed class SqlStore(string connectionString)
{
    public async Task<object> BuildDashboardAsync(int customerId)
    {
        await using var cn = new SqlConnection(connectionString);
        await cn.OpenAsync();

        // Müşteri kapsamı sunucu tarafında doğrulanır; yetkisiz/olmayan ID 404 döner.
        await using (var check = new SqlCommand("SELECT COUNT(1) FROM dbo.Customers WHERE CustomerId=@cid AND IsActive=1", cn))
        {
            check.Parameters.AddWithValue("@cid", customerId);
            if (Convert.ToInt32(await check.ExecuteScalarAsync()) == 0)
                throw new KeyNotFoundException("Customer bulunamadı.");
        }
        // SQL kolonlarını eski CSV dashboard'unun beklediği alan adlarına alias ediyoruz.
        // Böylece wwwroot/index.html, app.js ve app.css değiştirilmeden kalır.
        var inventory = await QueryAsync(cn, """
            SELECT
                CONVERT(nvarchar(36), i.CollectorId) AS CollectorID,
                ISNULL(i.DeviceId,'') AS DeviceID,
                ISNULL(i.IPAddress,'') AS IPAddress,
                ISNULL(i.OtherIPAddresses,'') AS OtherIPAddresses,
                ISNULL(i.HostName,'') AS HostName,
                ISNULL(i.FQDN,'') AS FQDN,
                ISNULL(i.Category,'') AS Category,
                ISNULL(i.Vendor,'') AS Vendor,
                ISNULL(i.Product,'') AS Product,
                ISNULL(i.Model,'') AS Model,
                ISNULL(i.OS,'') AS OS,
                ISNULL(i.Version,'') AS Version,
                ISNULL(i.DiscoverySource,'') AS DiscoverySource,
                ISNULL(i.MonitoringStatus,'') AS MonitoringStatus,
                ISNULL(i.HealthStatus,'Unknown') AS HealthStatus,
                CONVERT(nvarchar(33), i.LastSeen, 126) AS LastSeen,
                CONVERT(nvarchar(33), i.LastDiscovered, 126) AS LastDiscovered
            FROM dbo.InventoryDevices i
            WHERE EXISTS (SELECT 1 FROM dbo.Collectors co JOIN dbo.Sites si ON si.SiteId=co.SiteId WHERE co.CollectorId=i.CollectorId AND si.CustomerId=@cid)
            ORDER BY i.Category, i.HostName, i.IPAddress;
            """, customerId);

        var wm = await QueryAsync(cn, """
            SELECT
                ISNULL(s.DeviceId,'') AS DeviceID,
                ISNULL(s.HostName,'') AS HostName,
                ISNULL(s.FQDN,'') AS FQDN,
                ISNULL(s.IPAddress,'') AS HostIP,
                ISNULL(s.OperatingSystem,'') AS OS,
                ISNULL(s.OSVersion,'') AS OSVersion,
                CONVERT(nvarchar(33), m.CollectedAt, 126) AS Timestamp,
                CONVERT(nvarchar(50), m.CpuPercent) AS CPUPercent,
                CONVERT(nvarchar(50), m.MemoryPercent) AS RAMUsedPercent,
                CONVERT(nvarchar(50), CAST(m.UptimeSeconds AS decimal(18,2)) / 3600.0) AS UptimeHours
            FROM dbo.WindowsServers s
            OUTER APPLY (
                SELECT TOP (1) x.*
                FROM dbo.WindowsMetrics x
                WHERE x.WindowsServerId=s.WindowsServerId
                ORDER BY x.CollectedAt DESC, x.WindowsMetricId DESC
            ) m
            WHERE s.IsActive=1 AND EXISTS (SELECT 1 FROM dbo.Collectors co JOIN dbo.Sites si ON si.SiteId=co.SiteId WHERE co.CollectorId=s.CollectorId AND si.CustomerId=@cid);
            """, customerId);

        var wd = await QueryAsync(cn, """
            SELECT
                ISNULL(s.DeviceId,'') AS DeviceID,
                CONVERT(nvarchar(33), d.CollectedAt, 126) AS Timestamp,
                ISNULL(d.Drive,'') AS Drive,
                CONVERT(nvarchar(50), d.DiskSizeGB) AS DiskSizeGB,
                CONVERT(nvarchar(50), d.DiskFreeGB) AS DiskFreeGB,
                CONVERT(nvarchar(50), d.DiskUsedPercent) AS DiskUsedPercent
            FROM dbo.WindowsServers s
            CROSS APPLY (
                SELECT x.*
                FROM dbo.WindowsDiskMetrics x
                WHERE x.WindowsServerId=s.WindowsServerId
                  AND x.CollectedAt=(
                      SELECT MAX(z.CollectedAt)
                      FROM dbo.WindowsDiskMetrics z
                      WHERE z.WindowsServerId=s.WindowsServerId
                  )
            ) d
            WHERE s.IsActive=1 AND EXISTS (SELECT 1 FROM dbo.Collectors co JOIN dbo.Sites si ON si.SiteId=co.SiteId WHERE co.CollectorId=s.CollectorId AND si.CustomerId=@cid);
            """, customerId);

        // Eski dashboard WindowsMetrics satırlarında diskleri de bekliyor.
        foreach (var disk in wd)
        {
            var baseRow = wm.FirstOrDefault(x =>
                Get(x, "DeviceID").Equals(Get(disk, "DeviceID"), StringComparison.OrdinalIgnoreCase));

            var merged = baseRow is null
                ? new Dictionary<string,string>(StringComparer.OrdinalIgnoreCase)
                : new Dictionary<string,string>(baseRow, StringComparer.OrdinalIgnoreCase);

            foreach (var kv in disk) merged[kv.Key] = kv.Value;
            wm.Add(merged);
        }

        // Group Windows events in SQL: transfer only one row per event signature.
        // Preserve the original case-insensitive grouping and latest-message semantics.
        var we = await QueryAsync(cn, """
            SELECT ISNULL(s.DeviceId,'') AS DeviceID, ISNULL(s.HostName,'') AS HostName,
                   ISNULL(s.IPAddress,'') AS IPAddress,
                   CONVERT(nvarchar(33), x.LastSeen, 126) + 'Z' AS Timestamp,
                   ISNULL(e.LogName,'') AS LogName, ISNULL(e.Level,'') AS Level,
                   CONVERT(nvarchar(30),e.EventId) AS EventID, ISNULL(e.Provider,'') AS Source,
                   ISNULL(e.Message,'') AS Message, x.RepeatCount, x.Count24h, x.Count7d,
                   CONVERT(nvarchar(33),x.FirstSeen,126) + 'Z' AS FirstSeen
            FROM dbo.WindowsEvents e
            JOIN dbo.WindowsServers s ON s.WindowsServerId=e.WindowsServerId
            CROSS APPLY (
                SELECT COUNT_BIG(*) RepeatCount, MIN(o.EventTime) FirstSeen, MAX(o.EventTime) LastSeen,
                       COUNT_BIG(CASE WHEN o.EventTime >= DATEADD(HOUR,-24,SYSUTCDATETIME()) THEN 1 END) Count24h,
                       COUNT_BIG(CASE WHEN o.EventTime >= DATEADD(DAY,-7,SYSUTCDATETIME()) THEN 1 END) Count7d
                FROM dbo.WindowsEventOccurrences o
                WHERE o.WindowsEventId=e.WindowsEventId AND o.EventTime >= DATEADD(DAY,-30,SYSUTCDATETIME())
            ) x
            WHERE x.RepeatCount>0 AND EXISTS (
                SELECT 1 FROM dbo.Collectors co JOIN dbo.Sites si ON si.SiteId=co.SiteId
                WHERE co.CollectorId=s.CollectorId AND si.CustomerId=@cid
            )
            ORDER BY x.LastSeen DESC;
            """, customerId);

        var hw = await QueryAsync(cn, """
            SELECT
                ISNULL(h.DeviceId,'') AS DeviceID,
                ISNULL(h.IPAddress,'') AS IPAddress,
                ISNULL(h.Vendor,'') AS Vendor,
                ISNULL(h.HostName,'') AS HostName,
                ISNULL(h.Model,'') AS Model,
                ISNULL(h.ServiceTag,'') AS ServiceTag,
                CONVERT(nvarchar(33), m.CollectedAt, 126) AS Timestamp,
                ISNULL(m.ComponentType,'') AS Category,
                ISNULL(m.ComponentName,'') AS Component,
                ISNULL(m.Health,'') AS Health,
                ISNULL(m.State,'') AS State,
                ISNULL(m.MetricName,'') AS Value, m.MetricKind AS MetricKind,
                '' AS PartNumber,
                ISNULL(m.SerialNumber,'') AS SerialNumber,
                CASE
                    WHEN m.MetricValue IS NULL THEN ISNULL(m.MetricName,'')
                    ELSE CONCAT(ISNULL(m.MetricName,''),' ',CONVERT(nvarchar(50),m.MetricValue),' ',ISNULL(m.MetricUnit,''))
                END AS Message
            FROM (
                SELECT m0.*,
                       ROW_NUMBER() OVER (
                           PARTITION BY m0.ServerHardwareId, ISNULL(m0.ComponentType,''), ISNULL(m0.ComponentName,''), m0.MetricKind
                           ORDER BY m0.CollectedAt DESC
                       ) AS rn
                FROM dbo.ServerHardwareMetrics m0
            ) m
            INNER JOIN dbo.ServerHardware h ON h.ServerHardwareId=m.ServerHardwareId
            WHERE m.rn=1 AND h.IsActive=1 AND EXISTS (SELECT 1 FROM dbo.Collectors co JOIN dbo.Sites si ON si.SiteId=co.SiteId WHERE co.CollectorId=h.CollectorId AND si.CustomerId=@cid);
            """, customerId);

        var hwe = await QueryAsync(cn, """
            SELECT
                ISNULL(h.DeviceId,'') AS DeviceID,
                ISNULL(h.HostName,'') AS HostName,
                ISNULL(h.IPAddress,'') AS IPAddress,
                ISNULL(h.Model,'') AS Model,
                CONVERT(nvarchar(33), x.LastSeen, 126) + 'Z' AS Timestamp,
                ISNULL(e.ComponentType,'Hardware Event') AS Category,
                ISNULL(e.ComponentName,'') AS Component,
                ISNULL(e.Severity,'Info') AS Health,
                ISNULL(e.Severity,'Info') AS State,
                ISNULL(e.EventId,'') AS Value,
                ISNULL(e.Message,'') AS Message,
                ISNULL(h.ManagementIP,'') AS Endpoint,
                x.RepeatCount, x.Count24h, x.Count7d, CONVERT(nvarchar(33),x.FirstSeen,126) + 'Z' AS FirstSeen
            FROM dbo.ServerHardwareEvents e
            INNER JOIN dbo.ServerHardware h ON h.ServerHardwareId=e.ServerHardwareId
            CROSS APPLY (
                SELECT COUNT_BIG(*) RepeatCount, MIN(o.EventTime) FirstSeen, MAX(o.EventTime) LastSeen,
                       COUNT_BIG(CASE WHEN o.EventTime >= DATEADD(HOUR,-24,SYSUTCDATETIME()) THEN 1 END) Count24h,
                       COUNT_BIG(CASE WHEN o.EventTime >= DATEADD(DAY,-7,SYSUTCDATETIME()) THEN 1 END) Count7d
                FROM dbo.EventOccurrenceLedger o
                WHERE o.SourceType='Hardware' AND o.DeviceRowId=e.ServerHardwareId AND o.GroupHash=e.EventHash
                  AND o.EventTime >= DATEADD(DAY,-30,SYSUTCDATETIME())
            ) x
            WHERE x.RepeatCount>0 AND EXISTS (SELECT 1 FROM dbo.Collectors co JOIN dbo.Sites si ON si.SiteId=co.SiteId WHERE co.CollectorId=h.CollectorId AND si.CustomerId=@cid)
            ORDER BY x.LastSeen DESC;
            """, customerId);

        var bk = await QueryAsync(cn, """
            SELECT
                CONVERT(nvarchar(33), b.CollectedAt, 126) AS Timestamp,
                ISNULL(b.DeviceId,'') AS DeviceID,
                ISNULL(b.ProtectedServer,'') AS ProtectedServer,
                ISNULL(b.ProtectedFQDN,'') AS ProtectedFQDN,
                CASE WHEN b.InventoryMatched=1 THEN 'True' WHEN b.InventoryMatched=0 THEN 'False' ELSE '' END AS InventoryMatched,
                ISNULL(b.BackupServer,'') AS BackupServer,
                ISNULL(b.Provider, ISNULL(b.Platform,'')) AS Provider,
                ISNULL(b.ProviderVersion,'') AS ProviderVersion,
                CONVERT(nvarchar(36), b.JobIdExternal) AS JobID,
                CONVERT(nvarchar(36), b.SessionId) AS SessionID,
                CONVERT(nvarchar(36), b.TaskSessionId) AS TaskSessionID,
                ISNULL(b.JobName,'') AS JobName,
                ISNULL(b.JobType,'') AS JobType,
                CASE WHEN b.Enabled=1 THEN 'True' WHEN b.Enabled=0 THEN 'False' ELSE '' END AS Enabled,
                CONVERT(nvarchar(33), b.LastRun, 126) AS LastStart,
                CONVERT(nvarchar(33), b.LastEnd, 126) AS LastEnd,
                CONVERT(nvarchar(50), CAST(ISNULL(b.DurationSeconds,0) AS decimal(18,3))/60.0) AS DurationMinutes,
                ISNULL(b.LastResult,'') AS Result,
                ISNULL(b.State,'') AS State,
                ISNULL(b.ErrorMessage,'') AS ErrorMessage,
                CONVERT(nvarchar(30),b.BackupJobId) AS BackupJobId,
                CONVERT(nvarchar(30),b.BackupSizeBytes) AS BackupSizeBytes,
                ISNULL(b.BackupMode,'') AS BackupMode,
                CASE WHEN b.IsFullMode=1 THEN 'True' WHEN b.IsFullMode=0 THEN 'False' ELSE '' END AS IsFullMode
            FROM dbo.BackupJobs b
            WHERE EXISTS (SELECT 1 FROM dbo.Collectors co JOIN dbo.Sites si ON si.SiteId=co.SiteId WHERE co.CollectorId=b.CollectorId AND si.CustomerId=@cid);
            """, customerId);

        // One latest task per protected object and job. A task is NOT a backup job.
        // Keep the job-level metrics separate to avoid counting one job size per VM.
        var bt = await QueryAsync(cn, """
            WITH LatestTasks AS (
                SELECT t.*, ROW_NUMBER() OVER (
                    PARTITION BY t.BackupJobId,
                        COALESCE(NULLIF(t.ObjectId,''),NULLIF(t.ProtectedServer,''),CONVERT(nvarchar(36),t.BackupTaskId))
                    ORDER BY COALESCE(t.EndTime,t.StartTime,t.CollectedAt) DESC,
                             t.CollectedAt DESC,t.BackupTaskId DESC
                ) AS rn
                FROM dbo.BackupTasks t
                INNER JOIN dbo.BackupJobs b ON b.BackupJobId=t.BackupJobId
                WHERE EXISTS (SELECT 1 FROM dbo.Collectors co JOIN dbo.Sites si ON si.SiteId=co.SiteId
                              WHERE co.CollectorId=b.CollectorId AND si.CustomerId=@cid)
            )
            SELECT
                CONVERT(nvarchar(30),t.BackupTaskId) AS BackupTaskId,
                CONVERT(nvarchar(30),t.BackupJobId) AS BackupJobId,
                ISNULL(t.ProtectedServer,'') AS ProtectedServer,
                ISNULL(t.ObjectId,'') AS ObjectId,
                ISNULL(t.Platform,'') AS TaskPlatform,
                CONVERT(nvarchar(36),t.SessionId) AS TaskSessionID,
                CONVERT(nvarchar(36),t.TaskSessionId) AS ObjectTaskSessionID,
                CONVERT(nvarchar(33),t.StartTime,126) AS LastStart,
                CONVERT(nvarchar(33),t.EndTime,126) AS LastEnd,
                CONVERT(nvarchar(33),t.CollectedAt,126) AS Timestamp,
                CONVERT(nvarchar(50),CAST(t.DurationSeconds AS decimal(18,3))/60.0) AS DurationMinutes,
                ISNULL(t.Result,'') AS Result,
                ISNULL(t.State,'') AS State,
                ISNULL(t.ErrorMessage,'') AS ErrorMessage,
                ISNULL(t.BackupMode,'') AS BackupMode,
                CASE WHEN t.IsFullMode=1 THEN 'True' WHEN t.IsFullMode=0 THEN 'False' ELSE '' END AS IsFullMode,
                CONVERT(nvarchar(30),t.ProcessedBytes) AS ProcessedBytes,
                CONVERT(nvarchar(30),t.ReadBytes) AS ReadBytes,
                CONVERT(nvarchar(30),t.TransferredBytes) AS TransferredBytes,
                CONVERT(nvarchar(30),t.TotalBytes) AS TotalBytes
            FROM LatestTasks t WHERE t.rn=1;
            """, customerId);

        // VMware ESXiHosts için CollectorId / SiteId kolonu varsa doğrudan kapsam uygula.
        // Hiçbiri yoksa veri karışmasını önlemek için bu modül boş döner.
        string vmScope;
        await using (var schemaCmd = new SqlCommand("SELECT CASE WHEN COL_LENGTH('dbo.ESXiHosts','CollectorId') IS NOT NULL THEN 1 ELSE 0 END, CASE WHEN COL_LENGTH('dbo.ESXiHosts','SiteId') IS NOT NULL THEN 1 ELSE 0 END", cn))
        await using (var schema = await schemaCmd.ExecuteReaderAsync())
        {
            await schema.ReadAsync();
            vmScope = schema.GetInt32(0) == 1
                ? "EXISTS (SELECT 1 FROM dbo.Collectors co JOIN dbo.Sites si ON si.SiteId=co.SiteId WHERE co.CollectorId=h.CollectorId AND si.CustomerId=@cid)"
                : schema.GetInt32(1) == 1
                    ? "EXISTS (SELECT 1 FROM dbo.Sites si WHERE si.SiteId=h.SiteId AND si.CustomerId=@cid)"
                    : "1=0";
        }
        var vmHosts = await QueryAsync(cn, $"""
            SELECT
                'HostSystem' AS RecordType,
                h.Endpoint AS Endpoint,
                ISNULL(h.HostName,'') AS ObjectName,
                ISNULL(h.ESXiVersion,'') AS ESXiVersion,
                ISNULL(h.ESXiBuild,'') AS ESXiBuild,
                CONVERT(nvarchar(50), m.CpuUsageMHz) AS CpuUsageMHz,
                CONVERT(nvarchar(50), m.MemoryUsageMB) AS MemoryUsageMB,
                CONVERT(nvarchar(50), m.UptimeSeconds) AS UptimeSeconds,
                CASE WHEN h.MaintenanceMode=1 THEN 'True' ELSE 'False' END AS MaintenanceMode,
                ISNULL(h.OverallStatus,'') AS OverallStatus,
                CONVERT(nvarchar(33), COALESCE(m.CollectedAt,h.LastSeenAt), 126) AS Timestamp
            FROM dbo.ESXiHosts h
            OUTER APPLY (
                SELECT TOP (1) x.*
                FROM dbo.ESXiMetrics x
                WHERE x.ESXiHostId=h.ESXiHostId
                ORDER BY x.CollectedAt DESC, x.ESXiMetricId DESC
            ) m
            WHERE h.IsActive=1 AND {vmScope};
            """, customerId);

        var vmVms = await QueryAsync(cn, $"""
            SELECT
                'VirtualMachine' AS RecordType,
                h.Endpoint AS Endpoint,
                v.VMName AS ObjectName,
                ISNULL(v.PowerState,'') AS PowerState,
                CONVERT(nvarchar(50), v.CpuCount) AS vCPU,
                CONVERT(nvarchar(50), v.MemoryMB) AS AssignedMemoryMB,
                ISNULL(v.VMwareToolsStatus,'') AS ToolsStatus,
                ISNULL(v.GuestOS,'') AS GuestOS,
                '' AS UptimeSeconds,
                CONVERT(nvarchar(33), v.LastSeenAt, 126) AS Timestamp
            FROM dbo.VirtualMachines v
            INNER JOIN dbo.ESXiHosts h ON h.ESXiHostId=v.ESXiHostId
            WHERE v.IsActive=1 AND h.IsActive=1 AND {vmScope};
            """, customerId);

        var vmDs = await QueryAsync(cn, $"""
            SELECT
                'Datastore' AS RecordType,
                h.Endpoint AS Endpoint,
                d.DatastoreName AS ObjectName,
                CONVERT(nvarchar(50), d.CapacityGB * 1073741824.0) AS CapacityBytes,
                CONVERT(nvarchar(50), d.FreeGB * 1073741824.0) AS FreeBytes,
                CASE WHEN d.IsAccessible=1 THEN 'True' WHEN d.IsAccessible=0 THEN 'False' ELSE '' END AS Accessible,
                CONVERT(nvarchar(33), d.CollectedAt, 126) AS Timestamp
            FROM dbo.ESXiDatastores d
            INNER JOIN dbo.ESXiHosts h ON h.ESXiHostId=d.ESXiHostId
            WHERE h.IsActive=1 AND {vmScope};
            """, customerId);

        var vm = vmHosts.Concat(vmVms).Concat(vmDs).ToList();

        var vme = await QueryAsync(cn, $"""
            SELECT
                h.Endpoint AS Endpoint,
                CONVERT(nvarchar(30), e.VMwareEventId) AS EventKey,
                CONVERT(nvarchar(33), x.LastSeen, 126) + 'Z' AS Timestamp,
                ISNULL(e.EventType,'') AS EventType,
                ISNULL(e.Severity,'') AS Severity,
                '' AS UserName,
                ISNULL(h.HostName,'') AS ObjectName,
                ISNULL(e.Message,'') AS Message,
                x.RepeatCount, x.Count24h, x.Count7d, CONVERT(nvarchar(33),x.FirstSeen,126) + 'Z' AS FirstSeen
            FROM dbo.VMwareEvents e
            INNER JOIN dbo.ESXiHosts h ON h.ESXiHostId=e.ESXiHostId
            CROSS APPLY (
                SELECT COUNT_BIG(*) RepeatCount, MIN(o.EventTime) FirstSeen, MAX(o.EventTime) LastSeen,
                       COUNT_BIG(CASE WHEN o.EventTime >= DATEADD(HOUR,-24,SYSUTCDATETIME()) THEN 1 END) Count24h,
                       COUNT_BIG(CASE WHEN o.EventTime >= DATEADD(DAY,-7,SYSUTCDATETIME()) THEN 1 END) Count7d
                FROM dbo.EventOccurrenceLedger o
                WHERE o.SourceType='VMware' AND o.DeviceRowId=e.ESXiHostId AND o.GroupHash=e.EventHash
                  AND o.EventTime >= DATEADD(DAY,-30,SYSUTCDATETIME())
            ) x
            WHERE x.RepeatCount>0 AND {vmScope}
            ORDER BY x.LastSeen DESC;
            """, customerId);

        var inventoryByDevice = inventory.Where(i => Has(i, "DeviceID"))
            .GroupBy(i => Get(i, "DeviceID"), StringComparer.OrdinalIgnoreCase)
            .ToDictionary(g => g.Key, g => g.First(), StringComparer.OrdinalIgnoreCase);

        var windows = wm.Where(x => Has(x, "DeviceID"))
            .GroupBy(x => Get(x, "DeviceID"), StringComparer.OrdinalIgnoreCase)
            .Select(g =>
            {
                var id = g.Key;
                var rows = g.ToList();
                var f = rows.OrderByDescending(x => DateKey(Get(x, "Timestamp"))).First();
                inventoryByDevice.TryGetValue(id, out var i);
                var disks = rows.Where(x => Has(x, "Drive"))
                    .GroupBy(x => Get(x,"Drive"), StringComparer.OrdinalIgnoreCase)
                    .Select(x => x.OrderByDescending(y => DateKey(Get(y,"Timestamp"))).First())
                    .Select(m => new {
                        drive=Get(m,"Drive"), used=Num(m,"DiskUsedPercent"),
                        size=Num(m,"DiskSizeGB"), free=Num(m,"DiskFreeGB")
                    }).ToList();

                return new {
                    deviceId=id,
                    hostName=First(Get(f,"HostName"),Get(i,"HostName")),
                    fqdn=First(Get(f,"FQDN"),Get(i,"FQDN")),
                    ip=First(Get(f,"HostIP"),Get(i,"IPAddress")),
                    os=First(Get(f,"OS"),Get(i,"OS")),
                    version=First(Get(f,"OSVersion"),Get(i,"Version")),
                    status="Active",
                    lastSeen=First(Get(f,"Timestamp"),Get(i,"LastSeen")),
                    cpu=Num(f,"CPUPercent"), ram=Num(f,"RAMUsedPercent"), uptime=Num(f,"UptimeHours"),
                    disks
                };
            }).OrderBy(x=>x.hostName).ToList();

        var hardware = hw.Where(x => Has(x,"DeviceID"))
            .GroupBy(x => Get(x,"DeviceID"), StringComparer.OrdinalIgnoreCase)
            .Select(g =>
            {
                var all=g.ToList();
                var rows=all.GroupBy(x=>Get(x,"Category")+"|"+Get(x,"Component")+"|"+Get(x,"MetricKind"),StringComparer.OrdinalIgnoreCase)
                    .Select(x=>x.OrderByDescending(y=>DateKey(Get(y,"Timestamp"))).First()).ToList();
                var f=all.OrderByDescending(x=>DateKey(Get(x,"Timestamp"))).First();
                var health=WorstHealth(rows.Select(x=>Get(x,"Health")));
                return new {
                    deviceId=g.Key, ip=Get(f,"IPAddress"), vendor=Get(f,"Vendor"), hostName=Get(f,"HostName"),
                    model=Get(f,"Model"), serviceTag=Get(f,"ServiceTag"), health,
                    collectionStatus="OK", timestamp=Get(f,"Timestamp"),
                    components=rows.Select(x=>new {
                        category=Get(x,"Category"), component=Get(x,"Component"), health=Get(x,"Health"),
                        state=Get(x,"State"), value=Get(x,"Value"), partNumber=Get(x,"PartNumber"),
                        serialNumber=Get(x,"SerialNumber"), message=Get(x,"Message")
                    }).ToList()
                };
            }).OrderBy(x=>x.ip).ToList();

        // The existing dashboard consumes backups. Publish one row per protected
        // object; keep jobs separately for accurate job-level summaries.
        var jobById = bk.Where(x=>Has(x,"BackupJobId"))
            .GroupBy(x=>Get(x,"BackupJobId"))
            .ToDictionary(g=>g.Key,g=>g.OrderByDescending(x=>DateKey(Get(x,"Timestamp"))).First());

        object BackupItem(Dictionary<string,string> j, Dictionary<string,string>? t) => new {
            timestamp=First(Get(t,"Timestamp"),Get(j,"Timestamp")),
            backupJobId=Get(j,"BackupJobId"), backupTaskId=Get(t,"BackupTaskId"),
            deviceId=Get(j,"DeviceID"),
            protectedServer=First(Get(t,"ProtectedServer"),Get(j,"ProtectedServer")),
            protectedFqdn=Get(j,"ProtectedFQDN"), inventoryMatched=Get(j,"InventoryMatched"),
            backupServer=Get(j,"BackupServer"), provider=Get(j,"Provider"), providerVersion=Get(j,"ProviderVersion"),
            jobName=Get(j,"JobName"), jobType=Get(j,"JobType"), enabled=Get(j,"Enabled"),
            lastStart=First(Get(t,"LastStart"),Get(j,"LastStart")),
            lastEnd=First(Get(t,"LastEnd"),Get(j,"LastEnd")),
            durationMinutes=Num(t,"DurationMinutes") ?? Num(j,"DurationMinutes"),
            result=First(Get(t,"Result"),Get(j,"Result")), state=First(Get(t,"State"),Get(j,"State")),
            errorMessage=First(Get(t,"ErrorMessage"),Get(j,"ErrorMessage")),
            backupMode=First(Get(t,"BackupMode"),Get(j,"BackupMode")),
            isFullMode=First(Get(t,"IsFullMode"),Get(j,"IsFullMode")),
            platform=First(Get(t,"TaskPlatform"),Get(j,"Provider")),
            objectId=Get(t,"ObjectId"),
            backupSizeBytes=LongNum(j,"BackupSizeBytes"),
            processedBytes=LongNum(t,"ProcessedBytes"), readBytes=LongNum(t,"ReadBytes"),
            transferredBytes=LongNum(t,"TransferredBytes"), totalBytes=LongNum(t,"TotalBytes"),
            // GB convenience fields use binary units (GiB), like Windows/VMware.
            backupSizeGB=ToGB(LongNum(j,"BackupSizeBytes")),
            processedGB=ToGB(LongNum(t,"ProcessedBytes")),
            readGB=ToGB(LongNum(t,"ReadBytes")),
            transferredGB=ToGB(LongNum(t,"TransferredBytes")),
            totalGB=ToGB(LongNum(t,"TotalBytes")),
            recordLevel=t is null ? "Job" : "Object"
        };

        var backups = bt.Where(t=>jobById.ContainsKey(Get(t,"BackupJobId")))
            .Select(t=>BackupItem(jobById[Get(t,"BackupJobId")],t))
            .Concat(bk.Where(j=>!bt.Any(t=>Get(t,"BackupJobId")==Get(j,"BackupJobId")))
                      .Select(j=>BackupItem(j,null)))
            .ToList();

        var backupJobs = bk.Select(j=>BackupItem(j,null)).ToList();
        var backupTasks = bt.Where(t=>jobById.ContainsKey(Get(t,"BackupJobId")))
            .Select(t=>BackupItem(jobById[Get(t,"BackupJobId")],t)).ToList();

        // SQL already groups Windows events by EventHash. Do not regroup by EventId.
        var events = we.Select(e => new {
                timestamp=Get(e,"Timestamp"), deviceId=Get(e,"DeviceID"), hostName=Get(e,"HostName"), ip=Get(e,"IPAddress"),
                category="O/S", logName=Get(e,"LogName"), level=Get(e,"Level"), eventId=Get(e,"EventID"),
                source=Get(e,"Source"), message=Get(e,"Message"), repeatCount=CountValue(e), count24h=LongNum(e,"Count24h") ?? 0L, count7d=LongNum(e,"Count7d") ?? 0L, firstSeen=Get(e,"FirstSeen")
            }).OrderByDescending(x=>DateKey(x.timestamp)).ToList();

        // One database row represents one hardware event signature.
        var hwEvents = hwe.Where(x=>Has(x,"DeviceID"))
            .OrderByDescending(x=>DateKey(Get(x,"Timestamp")))
            .Select(e=>new {
                timestamp=Get(e,"Timestamp"), deviceId=Get(e,"DeviceID"),
                hostName=First(Get(e,"HostName"),Get(e,"Model"),Get(e,"IPAddress")), ip=Get(e,"IPAddress"),
                category="Hardware", logName=First(Get(e,"Category"),"Hardware Event"),
                level=First(Get(e,"Health"),Get(e,"State"),"Info"), eventId=Get(e,"Value"),
                source=Get(e,"Component"), message=First(Get(e,"Message"),Get(e,"Value")),
                repeatCount=CountValue(e), count24h=LongNum(e,"Count24h") ?? 0L, count7d=LongNum(e,"Count7d") ?? 0L, firstSeen=Get(e,"FirstSeen")
            }).ToList();

        var vmwareHosts = vm.Where(x=>Get(x,"RecordType").Equals("HostSystem",StringComparison.OrdinalIgnoreCase))
            .Select(h => {
                var endpoint=Get(h,"Endpoint"); var hostName=Get(h,"ObjectName");
                return new {
                    endpoint, ip=endpoint, hostName, name=hostName, deviceId=endpoint,
                    version=Get(h,"ESXiVersion"), build=Get(h,"ESXiBuild"), cpuUsageMHz=Num(h,"CpuUsageMHz"),
                    memoryUsageMB=Num(h,"MemoryUsageMB"), uptimeSeconds=Num(h,"UptimeSeconds"),
                    maintenanceMode=Get(h,"MaintenanceMode"), overallStatus=Get(h,"OverallStatus"),
                    health=Get(h,"OverallStatus"), timestamp=Get(h,"Timestamp")
                };
            }).OrderBy(x=>x.hostName).ToList();

        var vmwareVms = vm.Where(x=>Get(x,"RecordType").Equals("VirtualMachine",StringComparison.OrdinalIgnoreCase))
            .Select(x=>new {
                endpoint=Get(x,"Endpoint"), name=Get(x,"ObjectName"), powerState=Get(x,"PowerState"),
                vcpu=Num(x,"vCPU"), assignedMemoryMB=Num(x,"AssignedMemoryMB"), toolsStatus=Get(x,"ToolsStatus"),
                guestOS=Get(x,"GuestOS"), uptimeSeconds=Num(x,"UptimeSeconds"), timestamp=Get(x,"Timestamp")
            }).ToList();

        var vmwareDatastores = vm.Where(x=>Get(x,"RecordType").Equals("Datastore",StringComparison.OrdinalIgnoreCase))
            .Select(x=>new {
                endpoint=Get(x,"Endpoint"), name=Get(x,"ObjectName"), capacityBytes=Num(x,"CapacityBytes"),
                freeBytes=Num(x,"FreeBytes"), accessible=Get(x,"Accessible"), timestamp=Get(x,"Timestamp")
            }).ToList();

        var vmwareEvents = vme.OrderByDescending(x=>DateKey(Get(x,"Timestamp")))
            .Select(e=>new {
                timestamp=Get(e,"Timestamp"), endpoint=Get(e,"Endpoint"), ip=Get(e,"Endpoint"), eventKey=Get(e,"EventKey"),
                eventType=Get(e,"EventType"), severity=Get(e,"Severity"), userName=Get(e,"UserName"),
                objectName=Get(e,"ObjectName"), message=Get(e,"Message"), repeatCount=CountValue(e), count24h=LongNum(e,"Count24h") ?? 0L, count7d=LongNum(e,"Count7d") ?? 0L, firstSeen=Get(e,"FirstSeen")
            }).ToList();

        var inventoryDetails = inventory.Select(i=>new {
            deviceId=Get(i,"DeviceID"),
            category=First(Get(i,"Category"),"Unknown"),
            hostName=Get(i,"HostName"),
            fqdn=Get(i,"FQDN"),
            ip=Get(i,"IPAddress"),
            otherIPAddresses=Get(i,"OtherIPAddresses"),
            manufacturer=Get(i,"Vendor"),
            model=Get(i,"Model"),
            os=Get(i,"OS"),
            version=Get(i,"Version"),
            source=Get(i,"DiscoverySource"),
            monitoringStatus=First(Get(i,"MonitoringStatus"),"Discovered"),
            healthStatus=First(Get(i,"HealthStatus"),"Unknown"),
            lastSeen=First(Get(i,"LastSeen"),Get(i,"LastDiscovered"))
        }).OrderBy(x=>x.category).ThenBy(x=>x.hostName).ThenBy(x=>x.ip).ToList();

        var categories=inventoryDetails.GroupBy(x=>x.category).ToDictionary(g=>g.Key,g=>g.Count());

        var customer = await GetCustomerAsync(cn, customerId);

        return new {
            generatedAt=DateTimeOffset.Now,
            dataPath="SQL Server / SiztekMonitoring",
            customer,
            summary=new {
                inventory=inventory.Count,
                windows=windows.Count,
                hardware=hardware.Count,
                hardwareProblems=hardware.Count(x=>IsProblemHealth(x.health)),
                backupObjects=backupTasks.Count,
                backupSuccess=bt.Count(x=>Get(x,"Result").Equals("Success",StringComparison.OrdinalIgnoreCase)),
                backupWarning=bt.Count(x=>Get(x,"Result").Contains("Warn",StringComparison.OrdinalIgnoreCase)),
                backupFailed=bt.Count(x=>Get(x,"Result").Contains("Fail",StringComparison.OrdinalIgnoreCase)),
                backupJobs=bk.Count,
                backupTotalBytes=SumBytes(bt,"TotalBytes"),
                backupProcessedBytes=SumBytes(bt,"ProcessedBytes"),
                backupReadBytes=SumBytes(bt,"ReadBytes"),
                backupTransferredBytes=SumBytes(bt,"TransferredBytes"),
                backupSizeBytes=SumBytes(bk,"BackupSizeBytes"),
                vmwareHosts=vmwareHosts.Count,
                vmwareVms=vmwareVms.Count,
                events=events.Count+hwEvents.Count+vmwareEvents.Count
            },
            inventoryCategories=categories,
            inventory=inventoryDetails,
            windows,
            hardware,
            hardwareEvents=hwEvents,
            backups,
            backupJobs,
            backupTasks,
            events=events.Concat(hwEvents).Concat(vmwareEvents.Select(e=>new {
                timestamp=e.timestamp, deviceId=e.endpoint, hostName=e.objectName, ip=e.ip, category="VMware",
                logName=e.eventType, level=e.severity, eventId=e.eventKey, source=e.eventType,
                message=e.message, repeatCount=e.repeatCount, count24h=e.count24h, count7d=e.count7d, firstSeen=e.firstSeen
            })).OrderByDescending(x=>DateKey(x.timestamp)).ToList(),
            vmware=new {
                hasData=vmwareHosts.Count>0,
                items=vmwareHosts,
                hosts=vmwareHosts,
                vms=vmwareVms,
                datastores=vmwareDatastores,
                events=vmwareEvents
            },
            storage=new { hasData=false }
        };
    }

    static async Task<object> GetCustomerAsync(SqlConnection cn,int customerId)
    {
        await using var cmd=new SqlCommand("""
            SELECT TOP (1) CustomerCode, CustomerName
            FROM dbo.Customers
            WHERE IsActive=1 AND CustomerId=@cid;
            """,cn);
        cmd.Parameters.AddWithValue("@cid",customerId);
        await using var r=await cmd.ExecuteReaderAsync();
        if(await r.ReadAsync())
            return new { id=Str(r,0).ToLowerInvariant(), name=Str(r,1) };
        return new { id="siztek", name="Siztek Bilişim" };
    }

    static async Task<List<Dictionary<string,string>>> QueryAsync(SqlConnection cn,string sql,int customerId)
    {
        var result=new List<Dictionary<string,string>>();
        await using var cmd=new SqlCommand(sql,cn) { CommandTimeout=90 };
        cmd.Parameters.AddWithValue("@cid",customerId);
        await using var r=await cmd.ExecuteReaderAsync();
        while(await r.ReadAsync())
        {
            var d=new Dictionary<string,string>(StringComparer.OrdinalIgnoreCase);
            for(int i=0;i<r.FieldCount;i++)
                d[r.GetName(i)]=r.IsDBNull(i) ? "" : Convert.ToString(r.GetValue(i),CultureInfo.InvariantCulture) ?? "";
            result.Add(d);
        }
        return result;
    }

    static long? LongNum(Dictionary<string,string>? d,string key) =>
        long.TryParse(Get(d,key),NumberStyles.Integer,CultureInfo.InvariantCulture,out var n) ? n : null;
    static double? ToGB(long? bytes) => bytes.HasValue ? Math.Round(bytes.Value/1073741824.0,2) : null;
    static long SumBytes(IEnumerable<Dictionary<string,string>> rows,string key) =>
        rows.Sum(x=>LongNum(x,key) ?? 0L);

    static long CountValue(Dictionary<string,string> e) =>
        long.TryParse(Get(e,"RepeatCount"),NumberStyles.Integer,CultureInfo.InvariantCulture,out var n)
            ? Math.Max(1L,n) : 1L;

    static string Str(SqlDataReader r,int i)=>r.IsDBNull(i)?"":Convert.ToString(r.GetValue(i),CultureInfo.InvariantCulture)??"";
    static string Get(Dictionary<string,string>? d,string k)=>d is not null&&d.TryGetValue(k,out var v)?v:"";
    static bool Has(Dictionary<string,string>d,string k)=>!string.IsNullOrWhiteSpace(Get(d,k));
    static double? Num(Dictionary<string,string>?d,string k)=>double.TryParse(Get(d,k),NumberStyles.Any,CultureInfo.InvariantCulture,out var v)?v:null;
    static DateTimeOffset DateKey(string s)=>DateTimeOffset.TryParse(s,CultureInfo.InvariantCulture,DateTimeStyles.None,out var d)?d:DateTimeOffset.MinValue;
    static string First(params string[] x)=>x.FirstOrDefault(v=>!string.IsNullOrWhiteSpace(v))??"";
    static bool IsProblemHealth(string s)=>s.Equals("Critical",StringComparison.OrdinalIgnoreCase)||s.Equals("Warning",StringComparison.OrdinalIgnoreCase);
    static string WorstHealth(IEnumerable<string> s)
    {
        var a=s.Where(IsProblemHealth).ToList();
        if(a.Any(x=>x.Equals("Critical",StringComparison.OrdinalIgnoreCase))) return "Critical";
        if(a.Any(x=>x.Equals("Warning",StringComparison.OrdinalIgnoreCase))) return "Warning";
        return "OK";
    }
}
