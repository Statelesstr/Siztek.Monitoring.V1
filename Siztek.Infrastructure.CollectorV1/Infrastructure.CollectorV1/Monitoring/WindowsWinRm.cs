using Siztek.Infrastructure.Collector.Storage;
using System.Diagnostics;
using System.Net.Sockets;
using System.Net;
using System.Text;
using System.Text.Json;
using Siztek.Infrastructure.Collector.Models;
using Siztek.Infrastructure.Collector.Security;

namespace Siztek.Infrastructure.Collector.Monitoring;

// WinRM uses the same machine-scoped DPAPI credential store in both setup and worker.
public sealed class WindowsWinRm
{
    private const string RemoteScript = """
        param([bool]$includeEvents, [string]$eventStart, [string]$eventEnd)
        $ErrorActionPreference='Stop'
        $os=Get-CimInstance Win32_OperatingSystem
        $cs=Get-CimInstance Win32_ComputerSystem
        $cpu=@(Get-CimInstance Win32_Processor)
        $net=@(Get-CimInstance Win32_NetworkAdapterConfiguration -Filter 'IPEnabled=TRUE')
        $disks=@(Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3' | ForEach-Object {
          [pscustomobject]@{Drive=[string]$_.DeviceID;Size=[double]$_.Size;Free=[double]$_.FreeSpace}
        })
        $services=@(Get-CimInstance Win32_Service -Filter "Name='Winmgmt' OR Name='EventLog' OR Name='LanmanServer'" | ForEach-Object {
          [pscustomobject]@{Name=[string]$_.Name;State=[string]$_.State;StartMode=[string]$_.StartMode}
        })
        $events=@()
        if($includeEvents) {
          $since=[DateTimeOffset]::Parse($eventStart).LocalDateTime
          $until=[DateTimeOffset]::Parse($eventEnd).LocalDateTime
          foreach($log in @('System','Application')) {
            $dmtf=[System.Management.ManagementDateTimeConverter]::ToDmtfDateTime($since)
            $last=[System.Management.ManagementDateTimeConverter]::ToDmtfDateTime($until)
            $events+=@(Get-CimInstance Win32_NTLogEvent -Filter "Logfile='$log' AND (EventType=1 OR EventType=5) AND TimeGenerated >= '$dmtf' AND TimeGenerated <= '$last'" -ErrorAction Stop |
              ForEach-Object {
                [pscustomobject]@{Time=$_.TimeGenerated.ToString('o');LogName=$log;RecordNumber=[string]$_.RecordNumber;Source=[string]$_.SourceName;EventId=[string]$_.EventCode;Type=$(if($_.EventType -eq 5){'FailureAudit'}else{'Error'});Message=[string]$_.Message}
              })
          }
        }
        $ips=@($net | ForEach-Object { $_.IPAddress } | Where-Object { $_ -match '^\d{1,3}(\.\d{1,3}){3}$' -and $_ -notmatch '^127\.' })
        [pscustomobject]@{
          HostName=[string]$cs.Name;Domain=[string]$cs.Domain;Ip=[string]($ips | Select-Object -First 1)
          Os=[string]$os.Caption;Version=[string]$os.Version;LastBoot=$os.LastBootUpTime.ToString('o')
          TotalKb=[double]$os.TotalVisibleMemorySize;FreeKb=[double]$os.FreePhysicalMemory
          Cpu=@($cpu | ForEach-Object { [pscustomobject]@{Name=[string]$_.Name;Cores=[int]$_.NumberOfCores;Logical=[int]$_.NumberOfLogicalProcessors;Load=$(if($null -ne $_.LoadPercentage){[double]$_.LoadPercentage}else{$null})} })
          Disks=$disks;Services=$services;Events=$events
        }
        """;

    public ServerSnapshot Collect(DiscoveredServer server, bool includeEvents, EventWindow? window = null)
    {
        using var data = Query(server, includeEvents, window);
        return Map(data, server);
    }

    public (string HostName, string Fqdn, string Ip, string Os, string Version) Probe(DiscoveredServer server)
    {
        using var data = Query(server, false);
        var root = data.RootElement;
        string host = Str(root, "HostName", server.HostName);
        string domain = Str(root, "Domain");
        string fqdn = !string.IsNullOrWhiteSpace(domain) && !domain.Equals("WORKGROUP", StringComparison.OrdinalIgnoreCase)
            ? $"{host}.{domain}" : server.Fqdn;
        return (host, fqdn, server.HostIp, Str(root, "Os"), Str(root, "Version"));
    }

    // Step 7: validate the Veeam application itself, not just its Windows host.
    // Uses the existing WindowsWinRM credentials.dat record for this IP.
    private const string VeeamProbeScript = """
        param([bool]$includeEvents, [string]$eventStart, [string]$eventEnd)
        $ErrorActionPreference='Stop'
        $module=Get-Module -ListAvailable -Name Veeam.Backup.PowerShell | Sort-Object Version -Descending | Select-Object -First 1
        if($null -eq $module){ throw 'Veeam.Backup.PowerShell module not found on backup server' }
        Import-Module Veeam.Backup.PowerShell -ErrorAction Stop -WarningAction SilentlyContinue
        $jobs=@(Get-VBRJob -ErrorAction Stop)
        $sessions=@(Get-VBRBackupSession -ErrorAction Stop)
        [pscustomobject]@{
          HostName=[string]$env:COMPUTERNAME
          Os='Veeam Backup & Replication'
          ProviderVersion=[string]$module.Version
          JobCount=[int]$jobs.Count
          SessionCount=[int]$sessions.Count
          SampleJob=if($jobs.Count -gt 0){[string]$jobs[0].Name}else{''}
        }
        """;

    public static (string Version, int JobCount, int SessionCount, string SampleJob) ProbeVeeam(DiscoveredServer server)
    {
        using var document = QueryInternal(server, false, VeeamProbeScript);
        var root = document.RootElement;
        if (!root.TryGetProperty("JobCount", out var jobs) || jobs.ValueKind != JsonValueKind.Number ||
            !root.TryGetProperty("SessionCount", out var sessions) || sessions.ValueKind != JsonValueKind.Number)
            throw new InvalidOperationException("Veeam job/session inventory could not be read");
        return (Str(root, "ProviderVersion"), jobs.GetInt32(), sessions.GetInt32(), Str(root, "SampleJob"));
    }

    // IP discovery only: use CIM/WSMan (tested with IP targets), not Invoke-Command
    // with Kerberos, which rejects raw IP destinations. Monitoring is unchanged.
    public static string ReadAdditionalIps(DiscoveredServer server, bool previewScope = false)
    {
        if (string.IsNullOrWhiteSpace(server.HostIp))
            throw new InvalidOperationException("Windows IP discovery target is empty.");
        var store = new CredentialStore();
        if (!store.TryGetWindowsWinRm(server.HostIp, out string username, out string password)
            || string.IsNullOrWhiteSpace(username))
            throw new InvalidOperationException("Windows WinRM credential not found for " + server.HostIp);

        string setup = "$user=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('" +
            Convert.ToBase64String(Encoding.UTF8.GetBytes(username)) + "')); " +
            "$plain=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('" +
            Convert.ToBase64String(Encoding.UTF8.GetBytes(password)) + "')); " +
            "$sec=ConvertTo-SecureString $plain -AsPlainText -Force; " +
            "$cred=[System.Management.Automation.PSCredential]::new($user,$sec); " +
            "Remove-Variable plain -ErrorAction SilentlyContinue; ";
        string target = server.HostIp;
        if (!System.Text.RegularExpressions.Regex.IsMatch(target, @"^[0-9.]+$"))
            throw new InvalidOperationException("Invalid Windows IP discovery target.");
        string script = "$ErrorActionPreference='Stop'; $ProgressPreference='SilentlyContinue'; " + setup +
            "$session=$null; try { " +
            "$options=New-CimSessionOption -Protocol Wsman; " +
            "$session=New-CimSession -ComputerName '" + target + "' -Credential $cred -SessionOption $options -ErrorAction Stop; " +
            "$ips=@(Get-CimInstance -CimSession $session -ClassName Win32_NetworkAdapterConfiguration " +
            "-Filter 'IPEnabled=True' -ErrorAction Stop | ForEach-Object { $_.IPAddress } | " +
            "Where-Object { $_ -match '^\\d{1,3}(\\.\\d{1,3}){3}$' }); " +
            "[pscustomobject]@{IPAddresses=@($ips)} | ConvertTo-Json -Depth 4 -Compress " +
            "} finally { if($null -ne $session){ Remove-CimSession $session -ErrorAction SilentlyContinue } }";
        using var process = new Process { StartInfo = new ProcessStartInfo
        {
            FileName = "powershell.exe", Arguments = "-NoProfile -NonInteractive -Command -",
            UseShellExecute = false, RedirectStandardInput = true, RedirectStandardOutput = true,
            RedirectStandardError = true, CreateNoWindow = true,
            StandardOutputEncoding = Encoding.UTF8, StandardErrorEncoding = Encoding.UTF8
        }};
        process.Start();
        string encoded = Convert.ToBase64String(Encoding.Unicode.GetBytes(script));
        process.StandardInput.WriteLine(
            "try { & ([scriptblock]::Create([Text.Encoding]::Unicode.GetString([Convert]::FromBase64String('" +
            encoded + "')))) } catch { [Console]::Error.WriteLine($_.Exception.ToString()); exit 1 }");
        process.StandardInput.Close();
        var output = process.StandardOutput.ReadToEndAsync();
        var error = process.StandardError.ReadToEndAsync();
        if (!process.WaitForExit(60000))
        {
            process.Kill(entireProcessTree: true);
            throw new TimeoutException("CIM/WinRM IP query timed out: " + target);
        }
        string stdout = output.GetAwaiter().GetResult().Trim().TrimStart('\uFEFF');
        string stderr = error.GetAwaiter().GetResult();
        if (process.ExitCode != 0)
            throw new InvalidOperationException("CIM/WinRM IP query failed: " + stderr.Trim());
        using var json = JsonDocument.Parse(stdout);
        if (!json.RootElement.TryGetProperty("IPAddresses", out var values))
            throw new InvalidOperationException("CIM/WinRM IP query returned no IPAddresses field.");
        var ips = values.ValueKind == JsonValueKind.Array
            ? values.EnumerateArray().Where(v => v.ValueKind == JsonValueKind.String).Select(v => v.GetString() ?? "")
            : values.ValueKind == JsonValueKind.String ? new[] { values.GetString() ?? "" } : Array.Empty<string>();
        // A successful query may legitimately have zero secondary IPv4 addresses.
        // Only the remote query failing should trigger a discovery error.
        return WindowsIpInventory.FilterAdditionalIps(ips, server.HostIp, previewScope);
    }

    public static JsonDocument Query(DiscoveredServer server, bool includeEvents, EventWindow? window = null) =>
        QueryInternal(server, includeEvents, RemoteScript, window);

    // Setup/rediscovery can test credentials before persisting them to credentials.dat.
    public static JsonDocument QueryWithCredentials(DiscoveredServer server, string userName, string password) =>
        QueryInternal(server, false, RemoteScript, null, userName, password);

    public static (string Version, int JobCount, int SessionCount, string SampleJob)
        ProbeVeeamWithCredentials(DiscoveredServer server, string userName, string password)
    {
        using var document = QueryInternal(server, false, VeeamProbeScript, null, userName, password);
        var root = document.RootElement;
        if (!root.TryGetProperty("JobCount", out var jobs) || jobs.ValueKind != JsonValueKind.Number ||
            !root.TryGetProperty("SessionCount", out var sessions) || sessions.ValueKind != JsonValueKind.Number)
            throw new InvalidOperationException("Veeam job/session inventory could not be read");
        return (Str(root, "ProviderVersion"), jobs.GetInt32(), sessions.GetInt32(), Str(root, "SampleJob"));
    }

    private static JsonDocument QueryInternal(DiscoveredServer server, bool includeEvents, string remoteScript,
        EventWindow? window = null, string? overrideUser = null, string? overridePassword = null)
    {
        string source = !string.IsNullOrWhiteSpace(server.Fqdn) ? server.Fqdn :
            (!string.IsNullOrWhiteSpace(server.HostIp) ? server.HostIp : server.HostName);
        string target = ResolveWinRmTarget(source, server.HostIp);
        string username, password;
        bool explicitCredentials;
        if (overrideUser is not null)
        {
            username = overrideUser;
            password = overridePassword ?? "";
            explicitCredentials = !string.IsNullOrWhiteSpace(username);
        }
        else
        {
            var credentialStore = new CredentialStore();
            explicitCredentials = credentialStore.TryGetWindowsWinRm(server.HostIp, out username, out password);
        }
        if (string.IsNullOrWhiteSpace(target)) throw new InvalidOperationException("WinRM hedef adı bulunamadı");
        // Only a validated DNS hostname may be interpolated into PowerShell source.
        if (!System.Text.RegularExpressions.Regex.IsMatch(target, @"^[a-zA-Z0-9][a-zA-Z0-9.\-]{0,252}$"))
            throw new InvalidOperationException("Invalid WinRM hostname.");
        // DNS-only stale records must not incur a full PowerShell/WinRM timeout.
        using (var tcp = new TcpClient())
        {
            try
            {
                var connect = tcp.ConnectAsync(target, 5985);
                if (!connect.Wait(TimeSpan.FromSeconds(60)) || !tcp.Connected)
                    throw new InvalidOperationException("TCP 5985 unavailable");
            }
            catch (Exception ex) { throw new InvalidOperationException($"WinRM TCP 5985 unavailable: {target}", ex); }
        }
        // Credential material stays in redirected stdin, not process arguments.
        // Decode each value into a PowerShell variable before constructing PSCredential;
        // this avoids the mismatched parentheses in the previous inline expression.
        string credentialSetup = explicitCredentials
            ? "$user=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('" +
              Convert.ToBase64String(Encoding.UTF8.GetBytes(username)) + "')); " +
              "$plain=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('" +
              Convert.ToBase64String(Encoding.UTF8.GetBytes(password)) + "')); " +
              "$sec=ConvertTo-SecureString -String $plain -AsPlainText -Force; " +
              "$cred=[System.Management.Automation.PSCredential]::new($user,$sec); " +
              "Remove-Variable plain -ErrorAction SilentlyContinue; "
            : "";
        DateTimeOffset eventEnd = window?.End ?? DateTimeOffset.UtcNow;
        DateTimeOffset eventStart = window?.Start ?? eventEnd.AddDays(-1);
        string script = "$ErrorActionPreference='Stop'; $ProgressPreference='SilentlyContinue'; " +
            "$includeEvents=$" + includeEvents.ToString().ToLowerInvariant() + "; " +
            credentialSetup +
            "$result=Invoke-Command -ComputerName '" + target + "' " +
            (explicitCredentials ? "-Credential $cred -Authentication Kerberos" : "-Authentication Kerberos") +
            " -ErrorAction Stop -ScriptBlock { " + remoteScript + " } -ArgumentList $includeEvents,'" + eventStart.ToString("O") + "','" + eventEnd.ToString("O") + "'; " +
            "if($null -eq $result){ throw 'Uzak envanter sorgusu sonuç üretmedi' }; " +
            "$result | ConvertTo-Json -Depth 8 -Compress";
        using var process = new Process { StartInfo = new ProcessStartInfo
        {
            FileName = "powershell.exe", Arguments = "-NoProfile -NonInteractive -Command -",
            UseShellExecute = false, RedirectStandardInput = true, RedirectStandardOutput = true, RedirectStandardError = true,
            CreateNoWindow = true, StandardOutputEncoding = Encoding.UTF8, StandardErrorEncoding = Encoding.UTF8
        }};
        process.Start();
        // Explicitly surface PowerShell parse/runtime errors as a nonzero exit code.
        // Keep the script (including credentials) out of process command-line arguments.
        string encodedScript = Convert.ToBase64String(Encoding.Unicode.GetBytes(script));
        process.StandardInput.WriteLine(
            "try { & ([scriptblock]::Create([Text.Encoding]::Unicode.GetString([Convert]::FromBase64String('" +
            encodedScript + "')))) } catch { [Console]::Error.WriteLine($_.Exception.ToString()); exit 1 }");
        process.StandardInput.Close();
        Task<string> output = process.StandardOutput.ReadToEndAsync();
        Task<string> error = process.StandardError.ReadToEndAsync();
        if (!process.WaitForExit(60000))
        {
            process.Kill(entireProcessTree: true);
            throw new TimeoutException($"WinRM timed out: {target}");
        }
        string stdout = output.GetAwaiter().GetResult();
        string stderr = error.GetAwaiter().GetResult();
        // PowerShell 5.1 can emit CLIXML progress records on stderr even when
        // Invoke-Command succeeds. Treat a nonzero exit code as failure, not stderr alone.
        if (process.ExitCode != 0)
            throw new InvalidOperationException($"WinRM {target}: {stderr.Trim()} (exit {process.ExitCode})");
        string payload = stdout.Trim().TrimStart('\uFEFF');
        if (string.IsNullOrWhiteSpace(payload))
            throw new InvalidOperationException($"WinRM {target}: PowerShell boş yanıt döndürdü. {stderr.Trim()}");
        try
        {
            var document = JsonDocument.Parse(payload);
            if (document.RootElement.ValueKind != JsonValueKind.Object ||
                !document.RootElement.TryGetProperty("HostName", out _) ||
                !document.RootElement.TryGetProperty("Os", out _))
            {
                document.Dispose();
                throw new InvalidOperationException($"WinRM {target}: envanter yanıtında HostName/Os alanları bulunamadı.");
            }
            return document;
        }
        catch (JsonException ex)
        {
            throw new InvalidOperationException($"WinRM {target}: envanter JSON yanıtı geçersiz ({ex.Message}). PowerShell/WinRM hata ve çıktı biçimini kontrol edin.");
        }
    }

    // Kerberos requires a DNS name, not a raw IP. Preserve the inventory IP and
    // verify PTR + forward DNS before using the name as the authentication target.
    private static string ResolveWinRmTarget(string source, string inventoryIp)
    {
        if (!IPAddress.TryParse(source, out var parsed)) return source;
        try
        {
            var host = Dns.GetHostEntry(parsed).HostName.TrimEnd('.');
            if (IPAddress.TryParse(host, out _)) return source;
            var addresses = Dns.GetHostAddresses(host);
            if (addresses.Any(x => x.Equals(parsed))) return host;
        }
        catch (Exception) { /* no validated reverse DNS; caller will report auth failure */ }
        return source;
    }

    private static ServerSnapshot Map(JsonDocument data, DiscoveredServer server)
    {
        using (data)
        {
            var r = data.RootElement;
            string host = Str(r, "HostName", server.HostName);
            string domain = Str(r, "Domain");
            string fqdn = !string.IsNullOrWhiteSpace(domain) && !domain.Equals("WORKGROUP", StringComparison.OrdinalIgnoreCase)
                ? $"{host}.{domain}" : server.Fqdn;
            DateTime.TryParse(Str(r, "LastBoot"), System.Globalization.CultureInfo.InvariantCulture,
                System.Globalization.DateTimeStyles.RoundtripKind, out DateTime boot);
            double total = Num(r, "TotalKb") / 1048576d, free = Num(r, "FreeKb") / 1048576d;
            var os = new OsSnapshot { Os = Str(r, "Os"), Version = Str(r, "Version"), LastBoot = boot,
                UptimeHours = boot == default ? 0 : Math.Round((DateTime.Now - boot.ToLocalTime()).TotalHours, 1),
                TotalGb = Math.Round(total, 2), FreeGb = Math.Round(free, 2), UsedGb = Math.Round(total - free, 2),
                UsedPercent = total > 0 ? Math.Round((total - free) / total * 100, 1) : 0 };
            var cpus = Arr(r, "Cpu");
            var cpu = new CpuSnapshot { Name = cpus.Count > 0 ? Str(cpus[0], "Name", "Unknown") : "Unknown",
                Cores = cpus.Sum(x => (int)Num(x, "Cores")), LogicalProcessors = cpus.Sum(x => (int)Num(x, "Logical")),
                UsagePercent = cpus.Count > 0 ? Math.Round(cpus.Average(x => Num(x, "Load")), 1) : 0 };
            var disks = Arr(r, "Disks").Select(x => { double size = Num(x, "Size"), available = Num(x, "Free");
                return new DiskSnapshot { Drive = Str(x, "Drive"), SizeGb = Math.Round(size / 1073741824d, 2),
                    FreeGb = Math.Round(available / 1073741824d, 2), UsedGb = Math.Round((size - available) / 1073741824d, 2),
                    UsedPercent = size > 0 ? Math.Round((size - available) / size * 100, 1) : 0 }; }).ToList();
            var services = new[] { "Winmgmt", "EventLog", "LanmanServer" }.ToDictionary(x => x, _ => "NotFound", StringComparer.OrdinalIgnoreCase);
            foreach (var s in Arr(r, "Services")) services[Str(s, "Name")] = $"{Str(s, "State")}/{Str(s, "StartMode")}";
            var events = Arr(r, "Events").Select(x => {
                DateTime.TryParse(Str(x, "Time"), System.Globalization.CultureInfo.InvariantCulture,
                    System.Globalization.DateTimeStyles.RoundtripKind, out DateTime when);
                string msg = Str(x, "Message").Replace("\r", " ").Replace("\n", " ").Trim();
                if (msg.Length > 500) msg = msg[..500] + "...";
                return new CollectedEvent { Time = when, LogName = Str(x, "LogName"), RecordNumber = Str(x, "RecordNumber"),
                    Source = Str(x, "Source", "Unknown"), EventId = Str(x, "EventId"), Type = Str(x, "Type"), Message = msg };
            }).GroupBy(x => x.LogName, StringComparer.OrdinalIgnoreCase)
              .SelectMany(x => x.OrderByDescending(e => e.Time).Take(10)).ToList();
            return new ServerSnapshot { Identity = new HostIdentity { DeviceId = server.DeviceId, HostName = host,
                Fqdn = fqdn, HostIp = server.HostIp }, Os = os, Cpu = cpu, Disks = disks, Services = services, Events = events };
        }
    }
    private static string Str(JsonElement r, string key, string fallback = "") =>
        r.TryGetProperty(key, out var v) && v.ValueKind is not (JsonValueKind.Null or JsonValueKind.Undefined) ? v.ToString() : fallback;
    private static double Num(JsonElement r, string key) =>
        r.TryGetProperty(key, out var v) && v.ValueKind == JsonValueKind.Number && v.TryGetDouble(out double d) ? d : 0;
    private static List<JsonElement> Arr(JsonElement r, string key) =>
        r.TryGetProperty(key, out var v) && v.ValueKind == JsonValueKind.Array ? v.EnumerateArray().ToList() : new();
}
