using Siztek.Infrastructure.AlertV1;

// Local, safe HTML rendering check for developers; no SQL or network access.
if(args.Any(x=>x.Equals("--html-preview",StringComparison.OrdinalIgnoreCase)))
{
    var report=new AlertBundle
    {
        Items = [
            new("WIN:41:DISK:E:","CRITICAL","DISK","Demo_Datacenter","demo-server-01","192.0.2.10","Drive E: 99.9% used",DateTime.UtcNow),
            new("BACKUP:1:demo","WARNING","BACKUP","Demo_Datacenter","backup.example.test / DemoBackup","","Backup job warning; demo item for HTML preview only",DateTime.UtcNow),
            new("WIN:99:DISK:D:","WARNING","DISK","Demo_Office","demo-server-02","192.0.2.20","Drive D: 93.0% used",DateTime.UtcNow)
        ],
        Reviews = [new ReviewHost {HostKey="HW:demo",Customer="Demo_Office",IP="192.0.2.30",LastReadingUtc=DateTime.UtcNow,
            Findings=[new("CRITICAL","Chassis / Computer System Chassis","Demo last-known finding"),new("WARNING","Memory / DIMM B4","Demo last-known finding")]}]
    };
    var output=Path.Combine(Environment.CurrentDirectory,"SiztekAlert_HTML_PREVIEW.html");
    File.WriteAllText(output,HtmlReport.Render(report));
    Console.WriteLine("Preview created: "+output+" (no SQL read, no email sent)");
    return;
}

var builder=Host.CreateApplicationBuilder(new HostApplicationBuilderSettings {Args=args,ContentRootPath=AppContext.BaseDirectory});
builder.Services.AddWindowsService(o => o.ServiceName = "SiztekAlertService");
builder.Services.Configure<AlertOptions>(builder.Configuration.GetSection("SiztekAlert"));
builder.Services.AddHttpClient();
builder.Logging.AddProvider(new LocalFileLoggerProvider(builder.Configuration.GetValue<string>("SiztekAlert:Root") ?? @"C:\SiztekAlert"));
builder.Services.AddSingleton<AlertRepository>();
builder.Services.AddSingleton<AlertCycle>();
builder.Services.AddSingleton<GraphDelivery>();
builder.Services.AddHostedService<Worker>();
// Explicit foreground test mode; NEVER runs the hosted alarm service or touches alert_state/queue.
// Example: dotnet Siztek.Infrastructure.AlertV1.dll --test-email=someone@example.com
using var host=builder.Build();
var testEmailArg=args.FirstOrDefault(x=>x.StartsWith("--test-email=",StringComparison.OrdinalIgnoreCase));
if(testEmailArg is not null)
{
    if(args.Length != 1) throw new ArgumentException("--test-email must be the only argument.");
    var recipient=testEmailArg.Substring("--test-email=".Length);
    var cfg=host.Services.GetRequiredService<Microsoft.Extensions.Options.IOptionsMonitor<AlertOptions>>().CurrentValue;
    Console.WriteLine("Sending one Graph TEST message to the explicitly specified recipient; no SQL or alert queue operations.");
    await host.Services.GetRequiredService<GraphDelivery>().SendTestAsync(cfg,recipient,CancellationToken.None);
    Console.WriteLine("Graph HTTP 202 accepted the TEST message. Check the recipient mailbox; delivery is not guaranteed by HTTP 202.");
    return;
}
await host.RunAsync();
