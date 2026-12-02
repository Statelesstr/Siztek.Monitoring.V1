using System.Diagnostics;
using System.Management;
using System.Text;
using System.Text.Json;
using Siztek.Infrastructure.Collector.Models;
using Siztek.Infrastructure.Collector.Security;

namespace Siztek.Infrastructure.Collector.Monitoring.Providers;

public sealed class VeeamBackupProvider
{
    private readonly ILogger<VeeamBackupProvider> _logger;

    public VeeamBackupProvider(ILogger<VeeamBackupProvider> logger)
    {
        _logger = logger;
    }

    public bool IsCandidate(DiscoveredServer server)
    {
        var store = new CredentialStore();
        if (string.IsNullOrWhiteSpace(server.HostIp) ||
            !store.TryGetWindowsWinRm(server.HostIp, out string username, out string password) ||
            string.IsNullOrWhiteSpace(username))
        {
            _logger.LogWarning("Veeam aday kontrolu: kayitli Windows credential bulunamadi: {Server} ({Ip})", server.Fqdn, server.HostIp);
            return false;
        }

        // WMI is a fast first check, but a failed WMI connection does not mean
        // the host lacks Veeam. The configurator verifies Veeam over WinRM.
        try
        {
            var options = new ConnectionOptions
            {
                Username = username,
                Password = password,
                Impersonation = ImpersonationLevel.Impersonate,
                Authentication = AuthenticationLevel.PacketPrivacy,
                Timeout = TimeSpan.FromSeconds(15)
            };
            var scope = new ManagementScope($@"\\{server.HostIp}\root\cimv2", options);
            scope.Connect();
            using var searcher = new ManagementObjectSearcher(scope,
                new ObjectQuery("SELECT Name FROM Win32_Service WHERE Name='VeeamBackupSvc'"));
            if (searcher.Get().Count > 0)
                return true;
        }
        catch (Exception ex)
        {
            _logger.LogInformation("Veeam WMI aday kontrolu sonuc vermedi: {Server} | {Error}; WinRM denenecek.",
                server.Fqdn, ex.GetBaseException().Message);
        }

        // Fallback: query the installed Veeam PowerShell module remotely using
        // the same WinRM credential mechanism as CollectAsync.
        // Passwords are sent via redirected stdin, never as process arguments.
        const string probeScript = """
            $ErrorActionPreference = 'Stop'
            try {
                $inputData = [Console]::In.ReadLine() | ConvertFrom-Json -ErrorAction Stop
                $secure = ConvertTo-SecureString ([string]$inputData.Password) -AsPlainText -Force
                $credential = [pscredential]::new([string]$inputData.UserName, $secure)
                $target = [string]$inputData.Target
                $inputData = $null
                $found = Invoke-Command -ComputerName $target -Credential $credential -Authentication Default -ErrorAction Stop -ScriptBlock {
                    [bool](Get-Module -ListAvailable Veeam.Backup.PowerShell | Select-Object -First 1)
                }
                if ($found -eq $true) { 'VEEAM_PRESENT' } else { 'VEEAM_ABSENT' }
            } catch {
                'VEEAM_PROBE_ERROR: ' + $_.Exception.Message
            }
            """;

        try
        {
            string encoded = Convert.ToBase64String(Encoding.Unicode.GetBytes(probeScript));
            using var process = new Process
            {
                StartInfo = new ProcessStartInfo
                {
                    FileName = "powershell.exe",
                    Arguments = $"-NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand {encoded}",
                    UseShellExecute = false,
                    CreateNoWindow = true,
                    RedirectStandardInput = true,
                    RedirectStandardOutput = true,
                    RedirectStandardError = true,
                    StandardOutputEncoding = Encoding.UTF8
                }
            };
            process.Start();
            try
            {
                string credentials = JsonSerializer.Serialize(new { Target = server.HostIp, UserName = username, Password = password });
                process.StandardInput.WriteLine(credentials);
                process.StandardInput.Close();

                // Do not let an unreachable host stall the entire backup cycle.
                if (!process.WaitForExit(30000))
                {
                    _logger.LogWarning("Veeam WinRM aday kontrolu zaman asimi: {Server}", server.Fqdn);
                    return false;
                }
                string output = process.StandardOutput.ReadToEnd().Trim();
                if (output.Split('\n').Any(line => line.Trim() == "VEEAM_PRESENT"))
                    return true;
                _logger.LogInformation("Veeam WinRM aday kontrolu: {Server} | {Result}", server.Fqdn, output);
                return false;
            }
            finally
            {
                if (!process.HasExited)
                    process.Kill(entireProcessTree: true);
            }
        }
        catch (Exception ex)
        {
            _logger.LogWarning("Veeam WinRM aday kontrolu basarisiz: {Server} | {Error}",
                server.Fqdn, ex.GetBaseException().Message);
            return false;
        }
    }

    public async Task<BackupCollectionResult> CollectAsync(DiscoveredServer server, IReadOnlyCollection<DiscoveredServer> protectedServers, CancellationToken cancellationToken)
    {
        var result = new BackupCollectionResult { Provider = "Veeam" };

        string target = string.IsNullOrWhiteSpace(server.Fqdn) ? server.HostName : server.Fqdn;
        string escapedTarget = target.Replace("'", "''");
        var store = new CredentialStore();
        if (string.IsNullOrWhiteSpace(server.HostIp) ||
            !store.TryGetWindowsWinRm(server.HostIp, out string username, out string password))
        {
            result.Status = "CredentialUnavailable";
            result.Error = "Saved Windows credential not found for backup server IP.";
            return result;
        }

        string script = $$"""
        $ErrorActionPreference = 'Stop'
        $target = '{{escapedTarget}}'
        try {
            # Credentials arrive via redirected standard input, never command-line arguments.
            $credentialInput = [Console]::In.ReadLine() | ConvertFrom-Json -ErrorAction Stop
            $securePassword = ConvertTo-SecureString ([string]$credentialInput.Password) -AsPlainText -Force
            $remoteCredential = [pscredential]::new([string]$credentialInput.UserName, $securePassword)
            $credentialInput = $null
            # Invoke-Command performs authentication itself; a separate Test-WSMan
            # with credentials and implicit Authentication=None can fail prematurely.
            $data = Invoke-Command -ComputerName $target -Credential $remoteCredential -Authentication Default -ErrorAction Stop -ScriptBlock {
                $module = Get-Module -ListAvailable Veeam.Backup.PowerShell |
                    Sort-Object Version -Descending |
                    Select-Object -First 1

                if (-not $module) {
                    return [pscustomobject]@{ Status='ModuleUnavailable'; ProviderVersion=''; Error='Veeam.Backup.PowerShell module not found'; Sessions=@() }
                }

                Import-Module Veeam.Backup.PowerShell -ErrorAction Stop -WarningAction SilentlyContinue

                $jobs = @(Get-VBRJob -ErrorAction Stop)
                $sessions = @(Get-VBRBackupSession -ErrorAction Stop)
                $rows = @()

                foreach ($job in $jobs) {
                    $session = $sessions |
                        Where-Object { $_.JobId -eq $job.Id -or ((-not $_.JobId -or $_.JobId -eq [Guid]::Empty) -and $_.JobName -eq $job.Name) } |
                        Sort-Object CreationTime -Descending |
                        Select-Object -First 1

                    # Even jobs without a completed session must remain visible.
                    $jobStart = $null; $jobEnd = $null; $jobResult = ''; $jobState = ''
                    $jobSessionId = ''; $jobFull = $null; $jobSize = $null
                    if ($null -ne $session) {
                        $jobSessionId = [string]$session.Id
                        $jobStart = $session.CreationTime
                        $jobEnd = $session.EndTime
                        $jobResult = [string]$session.Result
                        $jobState = [string]$session.State
                        if ($null -ne $session.IsFullMode) { $jobFull = [bool]$session.IsFullMode }
                        if ($null -ne $session.BackupStats -and $null -ne $session.BackupStats.BackupSize) {
                            $jobSize = [long]$session.BackupStats.BackupSize
                        }
                    }
                    $jobSeconds = $null
                    if ($null -ne $jobStart -and $null -ne $jobEnd -and $jobEnd -ge $jobStart) {
                        $jobSeconds = [int][math]::Round(($jobEnd - $jobStart).TotalSeconds)
                    }
                    $jobError = ''
                    try {
                        if ($null -ne $session -and $null -ne $session.Info -and $null -ne $session.Info.Reason) {
                            $jobError = [string]$session.Info.Reason
                        }
                    } catch { }
                    $base = @{
                        JobId = [string]$job.Id
                        SessionId = $jobSessionId
                        JobName = [string]$job.Name
                        JobType = [string]$job.JobType
                        Platform = 'Veeam'
                        Enabled = [bool]$job.IsScheduleEnabled
                        LastStart = if ($null -ne $jobStart) { $jobStart.ToString('o') } else { '' }
                        LastEnd = if ($null -ne $jobEnd) { $jobEnd.ToString('o') } else { '' }
                        DurationSeconds = $jobSeconds
                        Result = $jobResult
                        State = $jobState
                        ErrorMessage = $jobError
                        IsFullMode = $jobFull
                        BackupMode = if ($null -eq $jobFull) { '' } elseif ($jobFull) { 'Full' } else { 'Incremental' }
                        BackupSizeBytes = $jobSize
                    }
                    $tasks = @()
                    if ($null -ne $session) {
                        try { $tasks = @(Get-VBRTaskSession -Session $session -ErrorAction Stop) }
                        catch { throw ('Task session query failed: ' + $_.Exception.Message) }
                    }
                    if ($tasks.Count -eq 0) {
                        $rows += [pscustomobject]($base + @{
                            TaskSessionId=''; ProtectedObjectName=''; ObjectId=''; TaskPlatform=''; TaskIsFullMode=$null
                            TaskBackupMode=''; TaskStart=''; TaskEnd=''; TaskDurationSeconds=$null
                            TaskResult=''; TaskState=''; TaskErrorMessage=''; ProcessedBytes=$null
                            ReadBytes=$null; TransferredBytes=$null; TotalBytes=$null
                        })
                        continue
                    }
                    foreach ($task in $tasks) {
                        $progress = $task.Progress
                        $taskStart = $null; $taskEnd = $null
                        if ($null -ne $progress) {
                            $taskStart = $progress.StartTimeLocal
                            $taskEnd = $progress.StopTimeLocal
                        }
                        if ($null -eq $taskStart) { $taskStart = $task.CreationTime }
                        if ($null -eq $taskEnd) { $taskEnd = $task.EndTime }
                        $taskSeconds = $null
                        if ($null -ne $taskStart -and $null -ne $taskEnd -and $taskEnd -ge $taskStart) {
                            $taskSeconds = [int][math]::Round(($taskEnd - $taskStart).TotalSeconds)
                        }
                        $taskFull = $null
                        if ($null -ne $task.IsFullMode) { $taskFull = [bool]$task.IsFullMode }
                        $taskError = ''
                        try {
                            if ($null -ne $task.Logger) {
                                $log = $task.Logger.GetLog()
                                if ($null -ne $log) {
                                    $failed = @($log.UpdatedRecords | Where-Object { [string]$_.Status -match 'EFailed|Failed|Error' } | Select-Object -Last 1)
                                    if ($failed.Count -gt 0) { $taskError = [string]$failed[0].Title }
                                }
                            }
                        } catch { }
                        $rows += [pscustomobject]($base + @{
                            TaskSessionId = [string]$task.Id
                            ProtectedObjectName = [string]$task.Name
                            ObjectId = [string]$task.VmObjectId
                            TaskPlatform = [string]$task.ObjectPlatform
                            TaskIsFullMode = $taskFull
                            TaskBackupMode = if ($null -eq $taskFull) { '' } elseif ($taskFull) { 'Full' } else { 'Incremental' }
                            TaskStart = if ($null -ne $taskStart) { $taskStart.ToString('o') } else { '' }
                            TaskEnd = if ($null -ne $taskEnd) { $taskEnd.ToString('o') } else { '' }
                            TaskDurationSeconds = $taskSeconds
                            TaskResult = [string]$task.Status
                            TaskState = [string]$task.State
                            TaskErrorMessage = $taskError
                            ProcessedBytes = if ($null -ne $progress -and $null -ne $progress.ProcessedSize) { [long]$progress.ProcessedSize } else { $null }
                            ReadBytes = if ($null -ne $progress -and $null -ne $progress.ReadSize) { [long]$progress.ReadSize } else { $null }
                            TransferredBytes = if ($null -ne $progress -and $null -ne $progress.TransferedSize) { [long]$progress.TransferedSize } else { $null }
                            TotalBytes = if ($null -ne $progress -and $null -ne $progress.TotalSize) { [long]$progress.TotalSize } else { $null }
                        })
                    }
                }

                [pscustomobject]@{
                    Status = 'Active'
                    ProviderVersion = [string]$module.Version
                    Error = ''
                    Sessions = @($rows)
                }
            }

            $data | ConvertTo-Json -Depth 6 -Compress
        }
        catch {
            [pscustomobject]@{
                Status = 'RemotePowerShellUnavailable'
                ProviderVersion = ''
                Error = $_.Exception.Message
                Sessions = @()
            } | ConvertTo-Json -Depth 6 -Compress
        }
        """;

        try
        {
            string encoded = Convert.ToBase64String(Encoding.Unicode.GetBytes(script));
            var startInfo = new ProcessStartInfo
            {
                FileName = "powershell.exe",
                Arguments = $"-NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand {encoded}",
                UseShellExecute = false,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                RedirectStandardInput = true,
                CreateNoWindow = true,
                StandardOutputEncoding = Encoding.UTF8,
                StandardErrorEncoding = Encoding.UTF8
            };

            using var process = new Process { StartInfo = startInfo };
            try
            {
            process.Start();
            string credentialJson = JsonSerializer.Serialize(new { UserName = username, Password = password });
            await process.StandardInput.WriteLineAsync(credentialJson);
            process.StandardInput.Close();

            Task<string> stdoutTask = process.StandardOutput.ReadToEndAsync(cancellationToken);
            Task<string> stderrTask = process.StandardError.ReadToEndAsync(cancellationToken);

            using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            timeoutCts.CancelAfter(TimeSpan.FromMinutes(3));
            await process.WaitForExitAsync(timeoutCts.Token);

            string stdout = (await stdoutTask).Trim();
            string stderr = (await stderrTask).Trim();

            if (string.IsNullOrWhiteSpace(stdout))
            {
                result.Status = "Error";
                result.Error = string.IsNullOrWhiteSpace(stderr) ? "PowerShell returned no data." : stderr;
                return result;
            }

            ReadBackupResult(stdout, target, server, protectedServers, result);
            }
            finally
            {
                // Timeout/service stop: terminate the PowerShell process and any child processes.
                // Prevent orphaned WinRM sessions from overlapping the next backup cycle.
                try
                {
                    if (!process.HasExited)
                    {
                        process.Kill(entireProcessTree: true);
                        using var reapCts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
                        await process.WaitForExitAsync(reapCts.Token);
                    }
                }
                catch (Exception cleanupEx)
                {
                    _logger.LogWarning(cleanupEx, "Backup PowerShell process cleanup failed: {Server}", target);
                }
            }
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            result.Status = "Timeout";
            result.Error = "Backup remote PowerShell query timed out.";
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            result.Status = "Cancelled";
            result.Error = "Backup collection cancelled during service shutdown.";
        }
        catch (Exception ex)
        {
            result.Status = "Error";
            result.Error = ex.Message;
            _logger.LogWarning(ex, "Backup provider sorgusu basarisiz: {Server}", target);
        }

        return result;
    }


    private static void ReadBackupResult(string stdout, string target, DiscoveredServer server,
        IReadOnlyCollection<DiscoveredServer> protectedServers, BackupCollectionResult result)
    {
        using JsonDocument document = JsonDocument.Parse(stdout);
        JsonElement root = document.RootElement;
        result.Status = GetString(root, "Status");
        result.ProviderVersion = GetString(root, "ProviderVersion");
        result.Error = GetString(root, "Error");

        if (root.TryGetProperty("Sessions", out JsonElement sessions))
        {
            IEnumerable<JsonElement> items = sessions.ValueKind switch
            {
                JsonValueKind.Array => sessions.EnumerateArray(),
                JsonValueKind.Object => new[] { sessions },
                _ => Array.Empty<JsonElement>()
            };

            foreach (JsonElement item in items)
            {
                var snapshot = new BackupSessionSnapshot
                {
                    CollectedAt = DateTimeOffset.Now,
                    DeviceId = string.Empty,
                    ProtectedServer = GetString(item, "ProtectedObjectName"),
                    ProtectedFqdn = string.Empty,
                    InventoryMatched = false,
                    BackupServer = target,
                    BackupServerDeviceId = server.DeviceId,
                    Provider = "Veeam",
                    ProviderVersion = result.ProviderVersion,
                    JobId = GetString(item, "JobId"),
                    SessionId = GetString(item, "SessionId"),
                    TaskSessionId = GetString(item, "TaskSessionId"),
                    JobName = GetString(item, "JobName"),
                    JobType = GetString(item, "JobType"),
                    Enabled = GetBool(item, "Enabled"),
                    DurationSeconds = GetInt(item, "DurationSeconds"),
                    Result = GetString(item, "Result"),
                    State = GetString(item, "State"),
                    ErrorMessage = GetString(item, "ErrorMessage"),
                    Platform = GetString(item, "Platform"),
                    BackupMode = GetString(item, "BackupMode"),
                    IsFullMode = GetNullableBool(item, "IsFullMode"),
                    BackupSizeBytes = GetLong(item, "BackupSizeBytes"),
                    ObjectId = GetString(item, "ObjectId"),
                    TaskPlatform = GetString(item, "TaskPlatform"),
                    TaskBackupMode = GetString(item, "TaskBackupMode"),
                    TaskIsFullMode = GetNullableBool(item, "TaskIsFullMode"),
                    TaskDurationSeconds = GetInt(item, "TaskDurationSeconds"),
                    TaskResult = GetString(item, "TaskResult"),
                    TaskState = GetString(item, "TaskState"),
                    TaskErrorMessage = GetString(item, "TaskErrorMessage"),
                    ProcessedBytes = GetLong(item, "ProcessedBytes"),
                    ReadBytes = GetLong(item, "ReadBytes"),
                    TransferredBytes = GetLong(item, "TransferredBytes"),
                    TotalBytes = GetLong(item, "TotalBytes")
                };

                if (DateTimeOffset.TryParse(GetString(item, "LastStart"), out DateTimeOffset start))
                    snapshot.LastStart = start;
                if (DateTimeOffset.TryParse(GetString(item, "LastEnd"), out DateTimeOffset end))
                    snapshot.LastEnd = end;
                if (DateTimeOffset.TryParse(GetString(item, "TaskStart"), out DateTimeOffset taskStart))
                    snapshot.TaskStart = taskStart;
                if (DateTimeOffset.TryParse(GetString(item, "TaskEnd"), out DateTimeOffset taskEnd))
                    snapshot.TaskEnd = taskEnd;

                DiscoveredServer? protectedServer = MatchProtectedServer(snapshot.ProtectedServer, protectedServers);
                if (protectedServer is not null)
                {
                    snapshot.DeviceId = protectedServer.DeviceId;
                    snapshot.ProtectedFqdn = protectedServer.Fqdn;
                    snapshot.InventoryMatched = true;
                }

                result.Sessions.Add(snapshot);
            }
        }
    }

    private static DiscoveredServer? MatchProtectedServer(
        string protectedObjectName,
        IReadOnlyCollection<DiscoveredServer> servers)
    {
        if (string.IsNullOrWhiteSpace(protectedObjectName))
            return null;

        string candidate = NormalizeServerName(protectedObjectName);
        if (System.Net.IPAddress.TryParse(candidate, out var ip))
            return UniqueMatch(servers.Where(server => System.Net.IPAddress.TryParse(server.HostIp, out var address) && address.Equals(ip)));

        bool qualified = candidate.Contains('.');
        return UniqueMatch(servers.Where(server =>
            string.Equals(candidate, NormalizeServerName(server.Fqdn), StringComparison.OrdinalIgnoreCase) ||
            (!qualified && string.Equals(candidate, NormalizeServerName(server.HostName).Split('.')[0], StringComparison.OrdinalIgnoreCase))));
    }

    private static DiscoveredServer? UniqueMatch(IEnumerable<DiscoveredServer> candidates)
    {
        var matches = candidates.Take(2).ToArray();
        return matches.Length == 1 ? matches[0] : null;
    }

    private static string NormalizeServerName(string value)
    {
        string normalized = (value ?? string.Empty).Trim().TrimEnd('.');
        int slash = Math.Max(normalized.LastIndexOf('\\'), normalized.LastIndexOf('/'));
        return slash >= 0 ? normalized[(slash + 1)..] : normalized;
    }

    private static string GetString(JsonElement element, string property) =>
        element.TryGetProperty(property, out JsonElement value) && value.ValueKind != JsonValueKind.Null
            ? value.ToString()
            : string.Empty;

    private static bool GetBool(JsonElement element, string property) =>
        element.TryGetProperty(property, out JsonElement value) &&
        (value.ValueKind == JsonValueKind.True || (value.ValueKind == JsonValueKind.String && bool.TryParse(value.GetString(), out bool parsed) && parsed));

    private static bool? GetNullableBool(JsonElement element, string property)
    {
        if (!element.TryGetProperty(property, out var v) || v.ValueKind is JsonValueKind.Null or JsonValueKind.Undefined) return null;
        if (v.ValueKind == JsonValueKind.True) return true;
        if (v.ValueKind == JsonValueKind.False) return false;
        return bool.TryParse(v.ToString(), out bool b) ? b : null;
    }

    private static long? GetLong(JsonElement element, string property) =>
        element.TryGetProperty(property, out var v) && long.TryParse(v.ToString(),
            System.Globalization.NumberStyles.Integer, System.Globalization.CultureInfo.InvariantCulture, out long n) ? n : null;

    private static int? GetInt(JsonElement element, string property) =>
        element.TryGetProperty(property, out var v) && int.TryParse(v.ToString(),
            System.Globalization.NumberStyles.Integer, System.Globalization.CultureInfo.InvariantCulture, out int n) ? n : null;

    private static double GetDouble(JsonElement element, string property)
    {
        if (!element.TryGetProperty(property, out JsonElement value)) return 0;
        if (value.ValueKind == JsonValueKind.Number && value.TryGetDouble(out double number)) return number;
        return double.TryParse(value.ToString(), System.Globalization.NumberStyles.Any, System.Globalization.CultureInfo.InvariantCulture, out number) ? number : 0;
    }
}
