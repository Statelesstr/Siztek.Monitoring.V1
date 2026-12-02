using Siztek.Infrastructure.Collector;
using Siztek.Infrastructure.Collector.Discovery;
using Siztek.Infrastructure.Collector.Monitoring;
using Siztek.Infrastructure.Collector.Monitoring.Providers;
using Siztek.Infrastructure.Collector.Security;
using Siztek.Infrastructure.Collector.Storage;
using Siztek.Infrastructure.Collector.Configuration;
using Siztek.Infrastructure.Collector.Transfer;

// FIRST setup step: run --configure-central before infrastructure credentials and discovery.
// Central SFTP provisioning. Existing collector.id is reused, so CSV CollectorID and remote folder identity stay identical.
if (args.Length >= 1 && args[0].Equals("--configure-central", StringComparison.OrdinalIgnoreCase))
{
    static string Ask(string label, string defaultValue = "")
    {
        Console.Write(defaultValue.Length > 0 ? $"{label} [{defaultValue}]: " : $"{label}: ");
        string? v = Console.ReadLine(); return string.IsNullOrWhiteSpace(v) ? defaultValue : v.Trim();
    }
    static string ReadSecret()
    {
        var value = new System.Text.StringBuilder(); ConsoleKeyInfo key;
        while ((key = Console.ReadKey(true)).Key != ConsoleKey.Enter)
        {
            if (key.Key == ConsoleKey.Backspace && value.Length > 0) value.Length--;
            else if (!char.IsControl(key.KeyChar)) value.Append(key.KeyChar);
        }
        Console.WriteLine(); return value.ToString();
    }

    CollectorConfig? old = CollectorConfigStore.Load();
    string collectorId = CollectorConfigStore.GetOrCreateCollectorId();
    Console.WriteLine("Siztek Central SFTP configuration");
    Console.WriteLine($"Collector ID : {collectorId}");
    string customer = Ask("Customer Code", old?.CustomerCode ?? "");
    string site = Ask("Site Code", old?.SiteCode ?? "");
    string centralHost = Ask("Central Host", old?.Central.Host ?? "");
    string portText = Ask("Port", (old?.Central.Port ?? 22).ToString());
    string root = Ask("Remote Root", old?.Central.RemoteRoot ?? "/Incoming");
    string user = Ask("SFTP Username", "");
    Console.Write("SFTP Password: "); string password = ReadSecret();
    if (!int.TryParse(portText, out int port) || port < 1 || port > 65535 || string.IsNullOrWhiteSpace(customer) || string.IsNullOrWhiteSpace(site) || string.IsNullOrWhiteSpace(centralHost) || string.IsNullOrWhiteSpace(user) || string.IsNullOrEmpty(password))
    {
        Console.Error.WriteLine("Configuration gecersiz. Hicbir degisiklik kaydedilmedi."); return;
    }
    var cfg = new CollectorConfig { CollectorId = collectorId, CustomerCode = customer, SiteCode = site,
        CustomerId = old?.CustomerId, CustomerName = old?.CustomerName ?? customer,
        SiteId = old?.SiteId, SiteName = old?.SiteName ?? site,
        CollectorName = old?.CollectorName ?? string.Empty, ConfigVersion = old?.ConfigVersion,
        Central = new CentralConfig { Host = centralHost, Port = port, RemoteRoot = root,
            UploadIntervalSeconds = old?.Central.UploadIntervalSeconds ?? 30 } };
    try
    {
        SftpUploader.TestConnection(cfg, user, password);
        new CredentialStore().SaveCentralSftp(user, password);
        CollectorConfigStore.Save(cfg);
        Console.WriteLine("Test Connection OK.");
        Console.WriteLine($"Config : {CollectorConfigStore.ConfigPath}");
        Console.WriteLine("SFTP username/password Secure/credentials.dat icine DPAPI LocalMachine ile kaydedildi.");
        Console.WriteLine($"Remote target: {cfg.Central.RemoteRoot.TrimEnd('/')}/{cfg.SiteCode}/{cfg.CollectorId}/");
    }
    catch (Exception ex) { Console.Error.WriteLine("Test Connection FAILED. Configuration kaydedilmedi: " + ex.Message); }
    return;
}

// Interactive post-discovery selection. The Windows Service never auto-approves devices.
if (args.Length > 0 && args[0].Equals("--select-monitoring", StringComparison.OrdinalIgnoreCase))
{
    var storage = new CsvStorage(
    Microsoft.Extensions.Logging.Abstractions.NullLogger<CsvStorage>.Instance
);
    var items = storage.LoadDiscoveryInventory();
    var windows = storage.LoadInventory();
    var choices = new List<(string Key, string Label)>();
    foreach (var server in windows)
        choices.Add((MonitoringSelectionStore.Key(server), $"Windows | {server.Fqdn} | {server.HostIp}"));
    foreach (var item in items)
        choices.Add((MonitoringSelectionStore.Key(item), $"{item.Category} | {item.HostName} | {item.IPAddress}"));
    choices = choices.DistinctBy(x => x.Key, StringComparer.OrdinalIgnoreCase).ToList();
    if (choices.Count == 0) { Console.WriteLine("No discovered inventory. Start service and wait for discovery."); return; }
    Console.WriteLine("Discovered devices (nothing is monitored until approved):");
    for (int i = 0; i < choices.Count; i++) Console.WriteLine($"{i+1,3}. {choices[i].Label}");
    Console.Write("Enter device numbers separated by commas (empty = none): ");
    var raw = Console.ReadLine() ?? "";
    var numbers = raw.Split(',', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries);
    var selected = new List<string>();
    foreach (string number in numbers)
    {
        if (!int.TryParse(number, out int index) || index < 1 || index > choices.Count)
        { Console.Error.WriteLine($"Invalid selection: {number}. No changes saved."); return; }
        selected.Add(choices[index-1].Key);
    }
    Console.Write($"Approve monitoring for {selected.Distinct(StringComparer.OrdinalIgnoreCase).Count()} device(s)? Type YES: ");
    if (Console.ReadLine() != "YES") { Console.WriteLine("Cancelled."); return; }
    MonitoringSelectionStore.Save(selected);
    Console.WriteLine("Selection saved. Collection remains disabled until authenticated access tests and final wizard approval.");
    return;
}

// Setup/configuration hook: credential is entered once, encrypted locally with Windows DPAPI,
// and is never requested during collection.
if (args.Length >= 2 && args[0].Equals("--configure-server-hardware", StringComparison.OrdinalIgnoreCase))
{
    string ip = args[1];
    Console.WriteLine($"Server Hardware credential setup: {ip}");
    Console.Write("Username: ");
    string user = Console.ReadLine() ?? string.Empty;
    Console.Write("Password: ");
    var password = new System.Text.StringBuilder();
    ConsoleKeyInfo key;
    while ((key = Console.ReadKey(true)).Key != ConsoleKey.Enter)
    {
        if (key.Key == ConsoleKey.Backspace && password.Length > 0) password.Length--;
        else if (!char.IsControl(key.KeyChar)) password.Append(key.KeyChar);
    }
    Console.WriteLine();
    if (string.IsNullOrWhiteSpace(user) || password.Length == 0) { Console.Error.WriteLine("Username/password bos olamaz."); return; }
    try
    {
        using var handler = new HttpClientHandler { ServerCertificateCustomValidationCallback = HttpClientHandler.DangerousAcceptAnyServerCertificateValidator };
        using var client = new HttpClient(handler) { BaseAddress = new Uri($"https://{ip}"), Timeout = TimeSpan.FromSeconds(20) };
        client.DefaultRequestHeaders.Authorization = new System.Net.Http.Headers.AuthenticationHeaderValue("Basic", Convert.ToBase64String(System.Text.Encoding.ASCII.GetBytes($"{user}:{password}")));
        using HttpResponseMessage response = await client.GetAsync("/redfish/v1/Systems");
        if (!response.IsSuccessStatusCode) { Console.Error.WriteLine($"Test Connection FAILED: HTTP {(int)response.StatusCode} {response.StatusCode}. Credential kaydedilmedi."); return; }
        new CredentialStore().SaveServerHardware(ip, user, password.ToString());
        Console.WriteLine($"Test Connection OK. Credential encrypted and saved for {ip}. Collection artik tekrar sormayacak.");
    }
    catch (Exception ex) { Console.Error.WriteLine("Test Connection FAILED: " + ex.Message); }
    return;
}

// VMware credential setup: validate against vSphere SOAP API, then encrypt locally with DPAPI.
if (args.Length >= 2 && args[0].Equals("--configure-vmware", StringComparison.OrdinalIgnoreCase))
{
    string endpoint = args[1].Trim();
    Console.WriteLine($"VMware credential setup: {endpoint}");
    Console.Write("Username: ");
    string user = Console.ReadLine() ?? string.Empty;
    Console.Write("Password: ");
    var password = new System.Text.StringBuilder();
    ConsoleKeyInfo key;
    while ((key = Console.ReadKey(true)).Key != ConsoleKey.Enter)
    {
        if (key.Key == ConsoleKey.Backspace && password.Length > 0) password.Length--;
        else if (!char.IsControl(key.KeyChar)) password.Append(key.KeyChar);
    }
    Console.WriteLine();
    if (string.IsNullOrWhiteSpace(user) || password.Length == 0)
    {
        Console.Error.WriteLine("Username/password bos olamaz.");
        return;
    }

    try
    {
        using var handler = new HttpClientHandler
        {
            UseCookies = true,
            CookieContainer = new System.Net.CookieContainer(),
            ServerCertificateCustomValidationCallback = HttpClientHandler.DangerousAcceptAnyServerCertificateValidator
        };
        using var client = new HttpClient(handler)
        {
            BaseAddress = new Uri($"https://{endpoint}"),
            Timeout = TimeSpan.FromSeconds(20)
        };

        const string serviceContent = @"<?xml version=""1.0"" encoding=""UTF-8""?>
<soapenv:Envelope xmlns:soapenv=""http://schemas.xmlsoap.org/soap/envelope/"" xmlns:vim25=""urn:vim25"">
  <soapenv:Body>
    <vim25:RetrieveServiceContent>
      <vim25:_this type=""ServiceInstance"">ServiceInstance</vim25:_this>
    </vim25:RetrieveServiceContent>
  </soapenv:Body>
</soapenv:Envelope>";

        using var req1 = new HttpRequestMessage(HttpMethod.Post, "/sdk");
        req1.Content = new StringContent(serviceContent, System.Text.Encoding.UTF8, "text/xml");
        req1.Headers.TryAddWithoutValidation("SOAPAction", "urn:vim25/6.5");
        using HttpResponseMessage resp1 = await client.SendAsync(req1);
        string xml1 = await resp1.Content.ReadAsStringAsync();
        if (!resp1.IsSuccessStatusCode)
        {
            Console.Error.WriteLine($"Test Connection FAILED: VMware API HTTP {(int)resp1.StatusCode} {resp1.StatusCode}. Credential kaydedilmedi.");
            return;
        }

        var doc = System.Xml.Linq.XDocument.Parse(xml1);
        string? sessionManager = doc.Descendants()
            .FirstOrDefault(x => x.Name.LocalName == "sessionManager")?.Value?.Trim();
        if (string.IsNullOrWhiteSpace(sessionManager))
        {
            Console.Error.WriteLine("Test Connection FAILED: VMware SessionManager bulunamadi. Credential kaydedilmedi.");
            return;
        }

        string escapedUser = System.Security.SecurityElement.Escape(user) ?? string.Empty;
        string escapedPassword = System.Security.SecurityElement.Escape(password.ToString()) ?? string.Empty;
        string login = $@"<?xml version=""1.0"" encoding=""UTF-8""?>
<soapenv:Envelope xmlns:soapenv=""http://schemas.xmlsoap.org/soap/envelope/"" xmlns:vim25=""urn:vim25"">
  <soapenv:Body>
    <vim25:Login>
      <vim25:_this type=""SessionManager"">{sessionManager}</vim25:_this>
      <vim25:userName>{escapedUser}</vim25:userName>
      <vim25:password>{escapedPassword}</vim25:password>
    </vim25:Login>
  </soapenv:Body>
</soapenv:Envelope>";

        using var req2 = new HttpRequestMessage(HttpMethod.Post, "/sdk");
        req2.Content = new StringContent(login, System.Text.Encoding.UTF8, "text/xml");
        req2.Headers.TryAddWithoutValidation("SOAPAction", "urn:vim25/6.5");
        using HttpResponseMessage resp2 = await client.SendAsync(req2);
        string xml2 = await resp2.Content.ReadAsStringAsync();

        if (!resp2.IsSuccessStatusCode ||
            xml2.Contains("<soapenv:Fault", StringComparison.OrdinalIgnoreCase) ||
            xml2.Contains(":Fault", StringComparison.OrdinalIgnoreCase))
        {
            Console.Error.WriteLine($"Test Connection FAILED: VMware login rejected (HTTP {(int)resp2.StatusCode}). Credential kaydedilmedi.");
            return;
        }

        new CredentialStore().SaveVMware(endpoint, user, password.ToString());
        Console.WriteLine($"Test Connection OK. VMware credential encrypted and saved for {endpoint}.");
    }
    catch (Exception ex)
    {
        Console.Error.WriteLine("Test Connection FAILED: " + ex.Message);
    }
    return;
}

// Explicit user-approved inventory commit; never performs discovery or monitoring.
if (args.Length > 0 && args[0].Equals("--commit-approved-preview", StringComparison.OrdinalIgnoreCase))
{
    try
    {
        var commitBuilder = Host.CreateApplicationBuilder(Array.Empty<string>());
        commitBuilder.Services.AddSingleton<CsvStorage>();
        using var provider = commitBuilder.Services.BuildServiceProvider();
        var preview = DiscoveryPreviewStore.Load();
        // First installation has no approved selection/active service yet.
        // In that case the Configurator provides an explicit proposed selection file.
        // An argument-free invocation remains restricted to an already active collector.
        if (args.Length <= 1 &&
            (!MonitoringSelectionStore.Load().Approved || !CollectionActivationStore.IsEnabled()))
            throw new InvalidOperationException("Collector approval is not active.");
        if (args.Length > 1 && !CentralSetupService.IsConfigured())
            throw new InvalidOperationException("Central TXT/SFTP setup must be completed first.");
        // Rediscovery passes the proposed selection without modifying the live selection.
        // On failure, the existing approved monitoring selection stays untouched.
        IReadOnlyCollection<string>? proposedKeys = null;
        if (args.Length > 1)
        {
            var json = File.ReadAllText(args[1]);
            proposedKeys = System.Text.Json.JsonSerializer.Deserialize<List<string>>(json)
                ?? throw new InvalidOperationException("Proposed monitoring selection is invalid.");
            // An explicitly submitted empty list is the user's approved full removal.
            // Absence of a proposal still means the existing scope.
        }
        provider.GetRequiredService<CsvStorage>().WriteDiscoveryInventory(preview.Items, preview.WindowsServers, proposedKeys);
        Console.WriteLine("Approved Inventory Reference committed.");
    }
    catch (Exception ex) { Console.Error.WriteLine(ex); Environment.ExitCode = 1; }
    return;
}

// Graphical Configurator invokes this one-shot discovery; no Windows Service starts and no Inventory.csv is written.
if (args.Length > 0 && args[0].Equals("--discovery-preview", StringComparison.OrdinalIgnoreCase))
{
    try
    {
        var previewBuilder = Host.CreateApplicationBuilder(Array.Empty<string>());
        previewBuilder.Services.AddSingleton<WindowsConnection>();
        previewBuilder.Services.AddSingleton<WindowsWinRm>();
        previewBuilder.Services.AddSingleton<WindowsMonitor>();
        previewBuilder.Services.AddSingleton<CredentialStore>();
        previewBuilder.Services.AddSingleton<WindowsDiscovery>();
        previewBuilder.Services.AddSingleton<ServerHardwareDiscovery>();
        previewBuilder.Services.AddSingleton<VMwareDiscovery>();
        previewBuilder.Services.AddSingleton<StorageHardwareDiscovery>();
        previewBuilder.Services.AddSingleton<BackupDiscovery>();
        previewBuilder.Services.AddSingleton<Discover>();
        using var provider = previewBuilder.Services.BuildServiceProvider();
        string? subnetArg = args.FirstOrDefault(a => a.StartsWith("--subnets=", StringComparison.OrdinalIgnoreCase))?.Split('=', 2)[1];
        var subnets = (subnetArg ?? "").Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        if (subnets.Length == 0 || subnets.Any(subnet => { var octets = subnet.Split('.'); return octets.Length != 3 || octets.Any(o => !byte.TryParse(o, out _)); }))
            throw new ArgumentException("Discovery için en az bir geçerli /24 subnet zorunludur.");
        var result = await provider.GetRequiredService<Discover>().DiscoverInfrastructureAsync(default, subnets.Distinct().ToArray());
        DiscoverySubnetScope.SavePreview(subnets);
        string output = DiscoveryPreviewStore.Save(result);
        Console.WriteLine("Discovery preview saved: " + output);
    }
    catch (Exception ex) { Console.Error.WriteLine(ex); Environment.ExitCode = 1; }
    return;
}

var builder = Host.CreateApplicationBuilder(args);
// Registers the worker with the Windows Service Control Manager when hosted as a service.
builder.Services.AddWindowsService(options => options.ServiceName = "SiztekInfrastructureCollector");
builder.Services.AddSingleton<WindowsConnection>();
builder.Services.AddSingleton<WindowsWinRm>();
builder.Services.AddSingleton<WindowsMonitor>();
builder.Services.AddSingleton<ServerHardwareMonitor>();
builder.Services.AddSingleton<VMwareMonitor>();
builder.Services.AddSingleton<CredentialStore>();

builder.Services.AddSingleton<WindowsDiscovery>();
builder.Services.AddSingleton<ServerHardwareDiscovery>();
builder.Services.AddSingleton<VMwareDiscovery>();
builder.Services.AddSingleton<StorageHardwareDiscovery>();
builder.Services.AddSingleton<BackupDiscovery>();
builder.Services.AddSingleton<Discover>();

builder.Services.AddSingleton<VeeamBackupProvider>();
builder.Services.AddSingleton<BackupMonitor>();
builder.Services.AddSingleton<CsvStorage>();
builder.Services.AddSingleton<SourceHealthTracker>();
builder.Services.AddSingleton<SftpUploader>();
builder.Services.AddHostedService<Worker>();

var host = builder.Build();
host.Run();
