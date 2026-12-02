using System.Globalization;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Routing;

// Isolated Dashboard reporting feature. Does not write to SiztekMonitoring SQL or Central services.
static class EventReportFeature
{
    public sealed record Request(int CustomerId, string? Category, string? To);
    sealed record EventRow(DateTimeOffset Timestamp, string Category, string Subcategory,
        string Host, string Ip, string DeviceId, string Level, string Source, string EventId, long Count24h);
    sealed record Report(string Customer, string Category, DateTimeOffset FromUtc, DateTimeOffset ToUtc,
        List<EventRow> Rows);

    public static void Map(RouteGroupBuilder api, string sql, CustomerAccess access,
        IConfiguration configuration, ILogger logger)
    {
        api.MapGet("/reports/events/last24h", async (int customerId, string? category, HttpContext context) =>
        {
            if (customerId <= 0) return Results.BadRequest(new { message = "Select a customer." });
            if (!access.CanRead(context.User, customerId)) return Results.StatusCode(403);
            try
            {
                var report = await ReadReport(sql, customerId, category);
                var pdf = BuildPdf(report);
                var name = FileName(report);
                context.Response.Headers.CacheControl = "no-store";
                return Results.File(pdf, "application/pdf", name);
            }
            catch (Exception ex)
            {
                logger.LogError(ex, "24-hour Event PDF generation failed; customerId={CustomerId}", customerId);
                return Results.Problem(title: "Could not generate event PDF.");
            }
        });

        api.MapPost("/reports/events/last24h/send", async (Request request, HttpContext context) =>
        {
            if (request.CustomerId <= 0) return Results.BadRequest(new { message = "Select a customer." });
            if (!access.CanRead(context.User, request.CustomerId)) return Results.StatusCode(403);
            // Prevent cross-site form submits against Windows-authenticated intranet endpoints.
            if (context.Request.Headers.TryGetValue("Origin", out var origins) &&
                !string.Equals(origins.ToString(), $"{context.Request.Scheme}://{context.Request.Host}", StringComparison.OrdinalIgnoreCase))
                return Results.StatusCode(403);
            if (context.Request.Headers.TryGetValue("Sec-Fetch-Site", out var fetchSite) &&
                fetchSite.ToString().Equals("cross-site", StringComparison.OrdinalIgnoreCase))
                return Results.StatusCode(403);

            var settings = configuration.GetSection("Dashboard:EventReportEmail");
            if (!settings.GetValue<bool>("Enabled"))
                return Results.Json(new { message = "Email delivery is disabled until certificate access is configured." }, statusCode: 503);
            var to = request.To?.Trim() ?? "";
            if (to.Length > 254 || to.Contains('\r') || to.Contains('\n') ||
                !System.Net.Mail.MailAddress.TryCreate(to, out var parsed) ||
                !string.Equals(parsed.Address, to, StringComparison.OrdinalIgnoreCase))
                return Results.BadRequest(new { message = "Invalid recipient email address." });
            var domain = to.Split('@').Last();
            var allowed = settings.GetSection("AllowedRecipientDomains").Get<string[]>() ?? [];
            if (allowed.Length == 0 || !allowed.Contains(domain, StringComparer.OrdinalIgnoreCase))
                return Results.BadRequest(new { message = "Recipient domain is not allowed by Dashboard configuration." });

            try
            {
                var report = await ReadReport(sql, request.CustomerId, request.Category);
                var pdf = BuildPdf(report);
                var maxBytes = settings.GetValue<int?>("MaxAttachmentBytes") ?? 2_500_000;
                if (pdf.Length > maxBytes)
                    return Results.Json(new { message = "PDF exceeds attachment limit; download instead." }, statusCode: 413);
                using var http = new HttpClient { Timeout = TimeSpan.FromSeconds(40) };
                var token = await GraphToken(http, settings, context.RequestAborted);
                var sender = settings["Sender"] ?? throw new InvalidOperationException("Graph sender not configured.");
                var payload = new
                {
                    message = new
                    {
                        subject = $"Siztek Monitoring - Last 24 Hrs Event Report - {report.Customer}",
                        body = new { contentType = "HTML", content = $"<p>Last 24 hours event report for <strong>{System.Net.WebUtility.HtmlEncode(report.Customer)}</strong> is attached.</p><p>Category: {System.Net.WebUtility.HtmlEncode(report.Category)}. Groups: {GroupForPdf(report.Rows).Count:N0}.</p>" },
                        toRecipients = new[] { new { emailAddress = new { address = to } } },
                        attachments = new[] { new Dictionary<string, object> {
                            ["@odata.type"] = "#microsoft.graph.fileAttachment", ["name"] = FileName(report),
                            ["contentType"] = "application/pdf", ["contentBytes"] = Convert.ToBase64String(pdf) } }
                    },
                    saveToSentItems = true
                };
                using var message = new HttpRequestMessage(HttpMethod.Post,
                    "https://graph.microsoft.com/v1.0/users/" + Uri.EscapeDataString(sender) + "/sendMail");
                message.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
                message.Content = new StringContent(JsonSerializer.Serialize(payload), Encoding.UTF8, "application/json");
                using var response = await http.SendAsync(message, context.RequestAborted);
                if (!response.IsSuccessStatusCode)
                {
                    var error = await response.Content.ReadAsStringAsync(context.RequestAborted);
                    logger.LogWarning("Event PDF Graph sendMail rejected: HTTP {Status}. {Error}", (int)response.StatusCode, error[..Math.Min(error.Length, 500)]);
                    return Results.Json(new { message = "Email API returned HTTP " + (int)response.StatusCode }, statusCode: 502);
                }
                logger.LogInformation("Event PDF accepted by Graph: requester={Identity} customerId={CustomerId} recipient={Recipient} groups={Groups}",
                    context.User.Identity?.Name, request.CustomerId, to, GroupForPdf(report.Rows).Count);
                return Results.Ok(new { status = "AcceptedByGraph_NotDeliveryConfirmed" });
            }
            catch (Exception ex)
            {
                logger.LogError(ex, "Event PDF send failed; customerId={CustomerId}", request.CustomerId);
                return Results.Problem(title: "Event PDF email could not be sent.");
            }
        });
    }

    static string NormCategory(string? category)
    {
        var value = category?.Trim() ?? "All";
        return new[] { "All", "O/S", "Hardware", "VMware", "Storage" }.Contains(value, StringComparer.OrdinalIgnoreCase) ? value : "All";
    }

    static async Task<Report> ReadReport(string sql, int customerId, string? category)
    {
        var rightNow = DateTimeOffset.UtcNow;
        var from = rightNow.AddHours(-24);
        var payload = await new SqlStore(sql).BuildDashboardAsync(customerId);
        using var json = JsonDocument.Parse(JsonSerializer.Serialize(payload));
        var root = json.RootElement;
        var customer = root.TryGetProperty("customer", out var c) ? ReadText(c, "CustomerName", "customerName", "Name", "name") : "";
        if (string.IsNullOrWhiteSpace(customer)) customer = "Customer_" + customerId.ToString(CultureInfo.InvariantCulture);
        var selectedCategory = NormCategory(category);
        var rows = new List<EventRow>();
        if (root.TryGetProperty("events", out var events) && events.ValueKind == JsonValueKind.Array)
        {
            foreach (var e in events.EnumerateArray())
            {
                var t = ReadText(e, "timestamp");
                if (!DateTimeOffset.TryParse(t, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var when)) continue;
                if (when < from || when > rightNow.AddMinutes(2)) continue;
                var count = ReadLong(e, "count24h");
                if (count <= 0) continue;
                var cat = ReadText(e, "category");
                if (!selectedCategory.Equals("All", StringComparison.OrdinalIgnoreCase) &&
                    !selectedCategory.Equals(cat, StringComparison.OrdinalIgnoreCase)) continue;
                var logName = ReadText(e, "logName");
                var source = ReadText(e, "source");
                rows.Add(new EventRow(when, cat, Subcategory(cat, logName, source), ReadText(e, "hostName"),
                    ReadText(e, "ip"), ReadText(e, "deviceId"), ReadText(e, "level"), source, ReadText(e, "eventId"), count));
            }
        }
        rows.Sort((x,y) => y.Timestamp.CompareTo(x.Timestamp));
        return new Report(customer, selectedCategory, from, rightNow, rows);
    }
    static string ReadText(JsonElement node, params string[] keys)
    {
        foreach (var key in keys)
            if (node.ValueKind == JsonValueKind.Object && node.TryGetProperty(key, out var p) && p.ValueKind != JsonValueKind.Null)
                return p.ToString();
        return "";
    }
    static long ReadLong(JsonElement node, string key)
    {
        if (node.TryGetProperty(key, out var p) && long.TryParse(p.ToString(), out var n)) return n;
        return 0;
    }
    static string Subcategory(string cat, string log, string source)
    {
        var all = (log + " " + source).ToLowerInvariant();
        if (cat.Equals("O/S", StringComparison.OrdinalIgnoreCase))
        {
            if (all.Contains("exchange")) return "Exchange";
            if (all.Contains("schannel") || all.Contains("security") || all.Contains("audit")) return "Security";
            if (all.Contains("sql") || all.Contains("database")) return "Database";
            if (all.Contains("service")) return "Windows Services";
            if (all.Contains("application")) return "Application";
            return "Other OS";
        }
        return string.IsNullOrWhiteSpace(log) ? cat : log;
    }
    static string FileName(Report r) => $"SiztekEvents_Last24H_{r.ToUtc:yyyyMMdd_HHmmss}_{SafeName(r.Customer)}.pdf";
    static string SafeName(string name) => new string(name.Where(c => char.IsAsciiLetterOrDigit(c) || c == '_' || c == '-').Take(45).ToArray());

    static async Task<string> GraphToken(HttpClient http, IConfiguration config, CancellationToken token)
    {
        var tenant = config["TenantId"] ?? throw new InvalidOperationException("TenantId is missing.");
        var client = config["ClientId"] ?? throw new InvalidOperationException("ClientId is missing.");
        var thumbprint = (config["CertificateThumbprint"] ?? "").Replace(" ", "");
        using var store = new X509Store(StoreName.My, StoreLocation.LocalMachine);
        store.Open(OpenFlags.ReadOnly);
        var cert = store.Certificates.Find(X509FindType.FindByThumbprint, thumbprint, validOnly: false)
            .OfType<X509Certificate2>().FirstOrDefault() ?? throw new InvalidOperationException("Graph certificate not found in LocalMachine/My.");
        if (DateTime.UtcNow < cert.NotBefore.ToUniversalTime() || DateTime.UtcNow >= cert.NotAfter.ToUniversalTime())
            throw new InvalidOperationException("Graph certificate is outside its validity window.");
        using var rsa = cert.GetRSAPrivateKey() ?? throw new InvalidOperationException("Graph certificate private key is inaccessible to the Dashboard identity.");
        var url = $"https://login.microsoftonline.com/{Uri.EscapeDataString(tenant)}/oauth2/v2.0/token";
        var header = Base64Url(JsonSerializer.SerializeToUtf8Bytes(new { alg="RS256", typ="JWT", x5t=Base64Url(cert.GetCertHash()) }));
        var now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        var claims = Base64Url(JsonSerializer.SerializeToUtf8Bytes(new { aud=url, iss=client, sub=client, jti=Guid.NewGuid().ToString("N"), nbf=now-30, exp=now+300 }));
        var toSign = header + "." + claims;
        var sig = Base64Url(rsa.SignData(Encoding.ASCII.GetBytes(toSign), HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1));
        using var form = new FormUrlEncodedContent(new Dictionary<string,string> {
            ["client_id"] = client, ["scope"] = "https://graph.microsoft.com/.default", ["grant_type"] = "client_credentials",
            ["client_assertion_type"] = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer", ["client_assertion"] = toSign + "." + sig
        });
        using var result = await http.PostAsync(url, form, token);
        var body = await result.Content.ReadAsStringAsync(token);
        if (!result.IsSuccessStatusCode) throw new InvalidOperationException("Microsoft Entra authentication failed: HTTP " + (int)result.StatusCode);
        using var json = JsonDocument.Parse(body);
        return json.RootElement.GetProperty("access_token").GetString() ?? throw new InvalidOperationException("Access token missing.");
    }
    static string Base64Url(byte[] bytes) => Convert.ToBase64String(bytes).TrimEnd('=').Replace('+','-').Replace('/','_');

    // PDF-only aggregation. Dashboard and database retain provider-level events for diagnostics.
    // Count24h is already derived from occurrence timestamps in the dashboard query.
    static List<EventRow> GroupForPdf(IEnumerable<EventRow> source)
    {
        return source.GroupBy(e => {
            var device = FirstNonBlank(e.DeviceId, e.Ip, e.Host);
            var eventId = e.EventId.Trim();
            // Never collapse unrelated records whose event identity is absent.
            var identity = eventId.Length > 0
                ? "ID:" + eventId
                : "NOID:" + e.Subcategory + "|" + e.Source + "|" + e.Level;
            return string.Join("|", e.Category.Trim().ToUpperInvariant(), device.Trim().ToUpperInvariant(), identity.ToUpperInvariant());
        }, StringComparer.Ordinal).Select(g => {
            var newest = g.OrderByDescending(x => x.Timestamp).First();
            var severity = g.OrderByDescending(x => SeverityRank(x.Level)).First().Level;
            var service = g.GroupBy(x => x.Subcategory, StringComparer.OrdinalIgnoreCase)
                .OrderByDescending(x => x.Sum(y => y.Count24h)).First().Key;
            return newest with { Level = severity, Subcategory = service, Count24h = g.Sum(x => x.Count24h) };
        }).OrderByDescending(x => x.Timestamp).ToList();
    }
    static string FirstNonBlank(params string[] values) => values.FirstOrDefault(x => !string.IsNullOrWhiteSpace(x)) ?? "Unknown";
    static int SeverityRank(string s) => s.ToLowerInvariant() switch {
        var x when x.Contains("critical") || x.Contains("fatal") => 5,
        var x when x.Contains("error") || x.Contains("fail") => 4,
        var x when x.Contains("warning") || x.Contains("warn") => 3,
        _ => 1
    };
    static string[] OrderedCategories = ["O/S", "Hardware", "VMware", "Storage"];

    // Dependency-free, paginated vector PDF renderer. No data modifications or external PDF service.
    static byte[] BuildPdf(Report r)
    {
        var grouped = GroupForPdf(r.Rows);
        var pdf = new SimplePdf();
        var pageNumber = 1;
        var page = pdf.AddPage();
        var y = DrawHeader(page, r, pageNumber);
        var occurrences = grouped.Sum(x => x.Count24h);
        page.Text(39, y, 14, $"{grouped.Count:N0} logical event groups   |   {occurrences:N0} occurrences   |   24 hours", "#17283E", true);
        y -= 33;
        page.Text(39, y, 13, "EVENTS BY CATEGORY", "#17283E", true);
        y -= 13;
        var categories = OrderedCategories.Select(cat => (Name:cat, Count:grouped.Count(x => x.Category.Equals(cat,StringComparison.OrdinalIgnoreCase)))).ToList();
        foreach (var extra in grouped.Select(x=>x.Category).Distinct(StringComparer.OrdinalIgnoreCase)
            .Where(x => !OrderedCategories.Contains(x, StringComparer.OrdinalIgnoreCase)))
            categories.Add((extra, grouped.Count(x=>x.Category.Equals(extra,StringComparison.OrdinalIgnoreCase))));
        y = DrawChart(page, y, categories, "#3B82F6", 24, 4);
        y -= 18;
        page.Text(39, y, 13, "EVENTS BY COMPONENT / SERVICE", "#17283E", true);
        y -= 12;
        var services = grouped.GroupBy(x => x.Subcategory, StringComparer.OrdinalIgnoreCase)
            .Select(g => (Name:g.Key, Count:g.Count()))
            .OrderByDescending(x => x.Count).ThenBy(x=>x.Name).ToList();
        const int maxServices = 7;
        if (services.Count > maxServices)
        {
            var remaining = services.Skip(maxServices-1).Sum(x=>x.Count);
            services = services.Take(maxServices-1).Append((Name:"Other services", Count:remaining)).ToList();
        }
        y = DrawChart(page, y, services, "#0F9E91", 22, maxServices);
        page.Text(40, Math.Max(53,y-14), 8, "Charts show logical event groups, not raw provider records. Repeat totals count every occurrence.", "#6B8097");
        DrawFooter(page, pageNumber);

        // Details are deliberately on separate pages to keep chart layout stable and readable.
        page = pdf.AddPage(); pageNumber++;
        y = DrawHeader(page, r, pageNumber);
        page.Text(39,y,13,"EVENT DETAILS  |  GROUPED BY CATEGORY", "#17283E",true);
        y -= 29;
        var categoryOrder = OrderedCategories.Concat(grouped.Select(x=>x.Category)
            .Where(x=>!OrderedCategories.Contains(x,StringComparer.OrdinalIgnoreCase)))
            .Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
        var rowIndex = 0;
        foreach(var category in categoryOrder)
        {
            var entries = grouped.Where(x=>x.Category.Equals(category,StringComparison.OrdinalIgnoreCase))
                .OrderByDescending(x=>SeverityRank(x.Level)).ThenByDescending(x=>x.Timestamp).ToList();
            if(entries.Count == 0) continue;
            if(y < 112) { DrawFooter(page,pageNumber); page=pdf.AddPage();pageNumber++;y=DrawHeader(page,r,pageNumber); }
            page.Rect(35,y-19,772,25,"#E5EFF8");
            page.Text(41,y-11,11,category.ToUpperInvariant()+" EVENTS", "#17283E",true);
            page.Text(658,y-11,9,$"{entries.Count:N0} groups", "#445D77");
            y-=32;
            DrawColumns(page,y);y-=25;
            foreach(var row in entries)
            {
                const double height=37;
                if(y-height < 52)
                {
                    DrawFooter(page,pageNumber);
                    page=pdf.AddPage();pageNumber++;
                    y=DrawHeader(page,r,pageNumber);
                    page.Text(39,y,11,category.ToUpperInvariant()+" EVENTS (CONTINUED)","#17283E",true);
                    y-=24;DrawColumns(page,y);y-=25;
                }
                if(rowIndex++%2==0) page.Rect(35,y-height+4,772,height,"#F3F7FB");
                page.Text(42,y-9,9,row.Timestamp.ToLocalTime().ToString("dd.MM.yyyy HH:mm"));
                page.Text(179,y-7,9,Clip(row.Host,25),"#17283E",true);
                page.Text(179,y-22,8,Clip(row.Ip,29),"#64748B");
                page.Text(354,y-9,9,Clip(row.Subcategory,24));
                page.Text(508,y-9,9,Clip(row.EventId.Length==0?"-":row.EventId,23));
                page.Text(645,y-9,9,Clip(row.Level,13),SeverityRank(row.Level)>=4?"#B42332":"#A16B00",true);
                page.Text(763,y-9,9,row.Count24h.ToString("N0",CultureInfo.InvariantCulture),"#17283E",true);
                y-=height;
            }
            y-=14;
        }
        if(grouped.Count==0)page.Text(40,y-12,11,"No events in the last 24 hours for the selected filter.");
        DrawFooter(page,pageNumber);
        return pdf.Save();
    }
    static double DrawChart(SimplePdf.Page p,double y,List<(string Name,int Count)> data,string color,double rowHeight,int maxRows)
    {
        if(data.Count==0){p.Text(43,y-18,10,"No events in this period.");return y-34;}
        var max=Math.Max(1,data.Max(x=>x.Count));
        foreach(var item in data.Take(maxRows))
        {
            y-=rowHeight;
            p.Text(43,y+4,10,Clip(item.Name,25),"#34506B");
            p.Rect(225,y+2,495,12,"#EAF0F6");
            if(item.Count>0)p.Rect(225,y+2,495.0*item.Count/max,12,color);
            p.Text(747,y+4,10,item.Count.ToString("N0",CultureInfo.InvariantCulture),"#17283E",true);
        }
        return y;
    }
    static string Clip(string s,int max) => s.Length>max?s[..(max-2)]+"..":s;
    static double DrawHeader(SimplePdf.Page p, Report r, int page)
    {
        p.Rect(0,519,842,76,"#17283E");
        p.Text(38,570,11,"SIZTEK MONITORING", "#82CAE9",true);
        p.Text(38,542,21,"LAST 24 HRS EVENT REPORT", "#FFFFFF",true);
        p.Text(538,569,10,"Customer: "+Clip(r.Customer,30),"#FFFFFF",true);
        p.Text(538,546,9,"Category: "+r.Category,"#CFDEEC");
        p.Text(38,500,9,$"UTC: {r.FromUtc:yyyy-MM-dd HH:mm}  -  {r.ToUtc:yyyy-MM-dd HH:mm}     |     Page {page}","#637A91");
        return 467;
    }
    static void DrawColumns(SimplePdf.Page p,double y)
    {
        p.Rect(35,y-18,772,23,"#E8EEF5");
        foreach(var (x,label) in new[]{(42,"LAST OCCURRENCE"),(179,"HOST / DEVICE"),(354,"COMPONENT / SERVICE"),(508,"EVENT ID"),(645,"LEVEL"),(763,"REPEAT")})
            p.Text(x,y-10,8,label,"#274464",true);
    }
    static void DrawFooter(SimplePdf.Page p,int page)
    {
        p.Line(35,38,807,38,"#DCE5EE");
        p.Text(38,24,8,"Siztek Monitoring  |  Last 24h Event Report  |  PDF-level logical grouping", "#73859A");
        p.Text(767,24,8,"Page "+page,"#73859A");
    }

    sealed class SimplePdf
    {
        readonly List<Page> pages=[];
        public Page AddPage(){var p=new Page();pages.Add(p);return p;}
        public sealed class Page
        {
            readonly StringBuilder commands=new();
            internal string Stream=>commands.ToString();
            static string Rgb(string hex){hex=hex.TrimStart('#'); if(hex.Length!=6)return "0 0 0";
                return string.Join(' ',new[]{0,2,4}.Select(i=>(int.Parse(hex.Substring(i,2),NumberStyles.HexNumber)/255.0).ToString("0.###",CultureInfo.InvariantCulture)));}
            static string EscPdf(string text)
            {
                text=text.Replace('ı','i').Replace('İ','I').Replace('ğ','g').Replace('Ğ','G').Replace('ş','s').Replace('Ş','S');
                var sb=new StringBuilder();
                foreach(var ch in text.Normalize(NormalizationForm.FormD))
                {
                    if (char.GetUnicodeCategory(ch)==UnicodeCategory.NonSpacingMark)continue;
                    var k=ch<=255 ? ch : '?';
                    if(k=='('||k==')'||k=='\\')sb.Append('\\');
                    if(k < 32) k=' ';
                    sb.Append(k);
                }
                return sb.ToString();
            }
            public void Text(double x,double y,int size,string value,string color="#26384B",bool bold=false)
            {
                commands.Append(CultureInfo.InvariantCulture,$"BT /{(bold?"F2":"F1")} {size} Tf {Rgb(color)} rg 1 0 0 1 {x:0.##} {y:0.##} Tm ({EscPdf(value)}) Tj ET\n");
            }
            public void Rect(double x,double y,double w,double h,string color) =>
                commands.Append(CultureInfo.InvariantCulture,$"{Rgb(color)} rg {x:0.##} {y:0.##} {w:0.##} {h:0.##} re f\n");
            public void Line(double x1,double y1,double x2,double y2,string color) =>
                commands.Append(CultureInfo.InvariantCulture,$"{Rgb(color)} RG 0.6 w {x1:0.##} {y1:0.##} m {x2:0.##} {y2:0.##} l S\n");
        }
        public byte[] Save()
        {
            var objects=new List<byte[]>();
            int Add(string content){objects.Add(Encoding.Latin1.GetBytes(content));return objects.Count;}
            var catalog=Add("");var pagesRef=Add("");
            var font1=Add("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>");
            var font2=Add("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>");
            var refs=new List<int>();
            foreach(var p in pages)
            {
                var stream=Encoding.Latin1.GetBytes(p.Stream);
                var content=Add($"<< /Length {stream.Length} >>\nstream\n{p.Stream}\nendstream");
                var page=Add($"<< /Type /Page /Parent {pagesRef} 0 R /MediaBox [0 0 842 595] /Resources << /Font << /F1 {font1} 0 R /F2 {font2} 0 R >> >> /Contents {content} 0 R >>");
                refs.Add(page);
            }
            objects[catalog-1]=Encoding.Latin1.GetBytes($"<< /Type /Catalog /Pages {pagesRef} 0 R >>");
            objects[pagesRef-1]=Encoding.Latin1.GetBytes($"<< /Type /Pages /Kids [{string.Join(' ',refs.Select(x=>$"{x} 0 R"))}] /Count {refs.Count} >>");
            using var streamOut=new MemoryStream();
            void Write(string s){var b=Encoding.Latin1.GetBytes(s);streamOut.Write(b);}
            Write("%PDF-1.4\n");
            var offsets=new List<long>{0};
            for(var i=0;i<objects.Count;i++)
            {
                offsets.Add(streamOut.Position);
                Write($"{i+1} 0 obj\n");streamOut.Write(objects[i]);Write("\nendobj\n");
            }
            var start=streamOut.Position;Write($"xref\n0 {objects.Count+1}\n0000000000 65535 f \n");
            foreach(var n in offsets.Skip(1))Write($"{n:0000000000} 00000 n \n");
            Write($"trailer\n<< /Size {objects.Count+1} /Root {catalog} 0 R >>\nstartxref\n{start}\n%%EOF");
            return streamOut.ToArray();
        }
    }
}
