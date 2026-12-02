using Siztek.Infrastructure.Collector.Discovery;
using Siztek.Infrastructure.Collector.Models;
using Siztek.Infrastructure.Collector.Monitoring;
using Siztek.Infrastructure.Collector.Storage;
using Siztek.Infrastructure.Collector.Security;
using Siztek.Infrastructure.Collector.Transfer;
using Siztek.Infrastructure.Collector.Configuration;

namespace Siztek.Infrastructure.Collector;

public sealed class Worker : BackgroundService
{
    private static readonly TimeSpan MetricsInterval = TimeSpan.FromMinutes(5);
    private static readonly TimeSpan EventsInterval = TimeSpan.FromMinutes(60);
    private static readonly TimeSpan BackupInterval = TimeSpan.FromHours(1);
    private static readonly TimeSpan ServerHardwareInterval = TimeSpan.FromMinutes(5);
    private static readonly TimeSpan ServerHardwareDeepInterval = TimeSpan.FromHours(1);
    private static readonly TimeSpan MinimumDiscoveryAge = TimeSpan.FromHours(24);

    private static readonly object ErrorCsvGate = new();
    private readonly ILogger<Worker> _logger;
    private readonly Discover _discover;
    private readonly WindowsMonitor _monitor;
    private readonly BackupMonitor _backupMonitor;
    private readonly ServerHardwareMonitor _serverHardwareMonitor;
    private readonly VMwareMonitor _vmwareMonitor;
    private readonly CredentialStore _credentialStore;
    private readonly CsvStorage _storage;
    private readonly EventCheckpointStore _eventCheckpoints;
    private readonly WindowsEventBookmarks _windowsBookmarks;
    private readonly IConfiguration _configuration;
    private readonly SftpUploader _sftpUploader;
    private readonly SourceHealthTracker _sourceHealth;
    private readonly SemaphoreSlim _discoveryGate = new(1, 1);

    private List<DiscoveredServer> _inventory = new();
    private List<DiscoveryItem> _discoveryItems = new();

    public Worker(ILogger<Worker> logger, Discover discover, WindowsMonitor monitor, BackupMonitor backupMonitor,
        ServerHardwareMonitor serverHardwareMonitor, VMwareMonitor vmwareMonitor, CredentialStore credentialStore, CsvStorage storage,
        IConfiguration configuration, SftpUploader sftpUploader, SourceHealthTracker sourceHealth)
    {
        _logger = logger; _discover = discover; _monitor = monitor; _backupMonitor = backupMonitor;
        _serverHardwareMonitor = serverHardwareMonitor; _vmwareMonitor = vmwareMonitor; _credentialStore = credentialStore;
        _storage = storage; _windowsBookmarks = new(Path.Combine(storage.DataDirectory, "EventCheckpoints"), credentialStore); _eventCheckpoints = new(Path.Combine(storage.DataDirectory, "EventCheckpoints")); _configuration = configuration; _sftpUploader = sftpUploader; _sourceHealth = sourceHealth;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        _logger.LogInformation("Siztek Infrastructure Collector baslatildi.");
        _logger.LogInformation("Collector ID: {CollectorId}", _storage.CollectorId);
        _logger.LogInformation("CSV klasoru: {DataDirectory}", _storage.DataDirectory);
        _logger.LogInformation("Scheduler: Windows, Server Hardware ve Backup bagimsiz/paralel dongulerde calisir.");
        if (!MonitoringSelectionStore.Load().Approved || !CollectionActivationStore.IsEnabled())
        {
            _logger.LogWarning("Cihaz secimi ve Collection onayi yok. Windows Service veri toplamayacak veya CSV uretmeyecek.");
            return;
        }
        // Never delete pending Outbox data based on a reset marker.
        // Fresh-start queue isolation is an explicit, supervised deployment step.

        // V1 behavior: begin monitoring and SFTP independently of network discovery.
        // Read the last approved reference immediately; missing/offline managed endpoints
        // must NEVER block other selected devices or the transport loop.
        _inventory = _storage.LoadInventory();
        _discoveryItems = _storage.LoadDiscoveryInventory();
        _logger.LogInformation(
            "Approved inventory loaded: Windows={Windows}, Unified={Unified}. Discovery runs independently.",
            _inventory.Count, _discoveryItems.Count);

        if (!_storage.HasQueuedApprovedScope())
        {
            // Attempt to queue the COMPLETE approval snapshot, but retry on the
            // independent discovery cycle instead of blocking metric/event/SFTP loops.
            _storage.QueueCurrentApprovedScope();
            if (!_storage.HasQueuedApprovedScope())
                _logger.LogWarning(
                    "Approved Inventory snapshot incomplete. Collection and SFTP continue; " +
                    "discovery retries missing scope without modifying the approved selection.");
        }

        // Monitoring and SFTP tasks start even when no Inventory exists yet.
        // Discovery will populate managed endpoints asynchronously.
        Task discoveryTask = Task.Run(() => RunDiscoveryLoopAsync(stoppingToken), stoppingToken);
        Task windowsTask = Task.Run(() => RunWindowsLoopAsync(stoppingToken), stoppingToken);
        Task hardwareTask = Task.Run(() => RunServerHardwareLoopAsync(stoppingToken), stoppingToken);
        Task vmwareTask = Task.Run(() => RunVMwareLoopAsync(stoppingToken), stoppingToken);
        Task backupTask = Task.Run(() => RunBackupLoopAsync(stoppingToken), stoppingToken);
        Task sftpTask = Task.Run(async () =>
        {
            try { await _sftpUploader.RunAsync(stoppingToken); }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested) { }
            catch (Exception ex) { WriteErrorCsv("SFTP", "Collector", "TransferLoop", ex.Message, ex); _logger.LogError(ex, "SFTP aktarimi durdu."); }
        }, stoppingToken);

        await Task.WhenAll(discoveryTask, windowsTask, hardwareTask, vmwareTask, backupTask, sftpTask);
    }

    private async Task RunWindowsLoopAsync(CancellationToken token)
    {
        DateTimeOffset nextEvents = DateTimeOffset.MinValue;
        while (!token.IsCancellationRequested)
        {
            DateTimeOffset started = DateTimeOffset.Now;
            try
            {
                _storage.CleanupOldDailyCsvFiles();
                bool collectEvents = started >= nextEvents;
                if (collectEvents) nextEvents = started.Add(EventsInterval);

                List<DiscoveredServer> activeServers = GetActiveServersSnapshot();
                _logger.LogInformation("WINDOWS turu basliyor. Inventory: {InventoryCount}, Aktif: {ActiveCount}, Events: {CollectEvents}", _inventory.Count, activeServers.Count, collectEvents);

                foreach (DiscoveredServer server in activeServers)
                {
                    if (token.IsCancellationRequested) break;
                    string windowsStage = "CollectMetricsAndEvents";
                    try
                    {
                        _logger.LogInformation("Sunucu sorgulaniyor: {Server}", server.Fqdn);
                        string checkpointTarget = _storage.CollectorId + ":" + server.DeviceId;
                        EventWindow? window = collectEvents ? _eventCheckpoints.ReadWindow("Windows", checkpointTarget, DateTimeOffset.UtcNow) : null;
                        ServerSnapshot snapshot = _monitor.Collect(server, false);
                        SourceHealthTransition windowsHealth = _sourceHealth.Success("WindowsWMI", server.DeviceId);
                        _storage.WriteWindowsCollectionHealthEvent(server, windowsHealth);
                        windowsStage = "WriteMetrics";
                        _storage.WriteMetrics(snapshot);
                        if (collectEvents)
                        {
                            windowsStage = "WriteEvents";
                                                        try
                            {
                                _windowsBookmarks.Collect(server, checkpointTarget, page =>
                                {
                                    snapshot.Events.Clear();
                                    snapshot.Events.AddRange(page);
                                    _storage.WriteEvents(snapshot);
                                }, token);
                            }
                            catch (Exception sourceError) when (!token.IsCancellationRequested &&
                                sourceError is System.Diagnostics.Eventing.Reader.EventLogException or UnauthorizedAccessException)
                            {
                                try
                                {
                                    var fallback = _monitor.Collect(server, true, window);
                                    _eventCheckpoints.Commit("Windows", checkpointTarget, window!.Value, () => _storage.WriteEvents(fallback));
                                }
                                catch (Exception fallbackError)
                                {
                                    _logger.LogWarning(fallbackError, "Windows Event Log fallback başarısız: {Server}", server.HostName);
                                }
                            }
                            catch (Exception eventEx)
                            {
                                WriteErrorCsv("WindowsEvent", server.HostIp, "WriteEvents", eventEx.Message, eventEx);
                                _logger.LogWarning(eventEx, "Windows Event CSV yazilamadi: {Server}", server.HostName);
                            }
                        }

                        server.HostName = snapshot.Identity.HostName; server.Fqdn = snapshot.Identity.Fqdn;
                        server.Os = snapshot.Os.Os; server.OsVersion = snapshot.Os.Version;
                        server.DnsResolved = true; server.WmiAccess = server.ConnectionMethod != "WinRM"; server.MonitoringStatus = "Active"; server.LastSeen = DateTimeOffset.Now;
                        _logger.LogInformation("SERVER {Server} | OS {OS} | Uptime {Uptime}h | RAM %{Ram} | CPU %{Cpu}",
                            snapshot.Identity.HostName, snapshot.Os.Os, snapshot.Os.UptimeHours, snapshot.Os.UsedPercent, snapshot.Cpu.UsagePercent);
                    }
                    catch (Exception ex)
                    {
                        WriteErrorCsv(windowsStage == "WriteEvents" ? "WindowsEvent" : "WindowsMetric", server.HostIp, windowsStage, ex.Message, ex);
                        SourceHealthTransition windowsHealth = _sourceHealth.Failure("WindowsWMI", server.DeviceId, ex.Message);
                        _storage.WriteWindowsCollectionHealthEvent(server, windowsHealth, ex.Message);
                        server.WmiAccess = false; server.MonitoringStatus = "WmiUnavailable";
                        _logger.LogWarning(ex, "{Server} sorgulanamadi. Diger sunuculara devam ediliyor.", server.HostName);
                    }
                }
            }
            catch (Exception ex) { WriteErrorCsv("WindowsMetric", "Collector", "Loop", ex.Message, ex); _logger.LogError(ex, "Windows monitoring dongusunde hata olustu."); }
            await DelayToIntervalAsync(started, MetricsInterval, token);
        }
    }

    private async Task RunServerHardwareLoopAsync(CancellationToken token)
    {
        DateTimeOffset nextDeep = DateTimeOffset.MinValue;
        while (!token.IsCancellationRequested)
        {
            DateTimeOffset started = DateTimeOffset.Now;
            try
            {
                if (_configuration.GetValue("Modules:ServerHardware", true))
                {
                    bool deep = started >= nextDeep;
                    if (deep) nextDeep = started.Add(ServerHardwareDeepInterval);
                    List<DiscoveryItem> devices = _discoveryItems
                        .Where(x => x.Category.Equals("Server Hardware", StringComparison.OrdinalIgnoreCase) && x.Protocol.Equals("Redfish", StringComparison.OrdinalIgnoreCase) && MonitoringSelectionStore.IsSelected(x))
                        .ToList();
                    _logger.LogInformation("SERVER HARDWARE turu basliyor. Redfish cihaz: {Count} | Deep: {Deep}", devices.Count, deep);
                    if (devices.Count == 0) _logger.LogWarning("Server Hardware collection icin Redfish cihaz bulunamadi.");

                    foreach (DiscoveryItem device in devices)
                    {
                        if (_sourceHealth.PendingFailure("Redfish", device.DeviceId) is { } pending && !TryPublishHardwareFailure(device, pending))
                            continue;
                        if (!_credentialStore.TryGetServerHardware(device.IPAddress, out ServerHardwareCredential credential))
                        {
                            const string credentialError = "Server Hardware credential not available.";
                            WriteErrorCsv("ServerHardware", device.IPAddress, "Credentials", credentialError);
                            SourceHealthTransition hardwareHealth = _sourceHealth.Failure("Redfish", device.DeviceId, credentialError, requireDelivery: true);
                            TryPublishHardwareFailure(device, hardwareHealth);
                            _logger.LogWarning("Server Hardware credential yok: {IP} {Vendor} {Product}. Collection atlandi.", device.IPAddress, device.Vendor, device.Product);
                            continue;
                        }
                        try
                        {
                            ServerHardwareCollectionResult hw = await _serverHardwareMonitor.CollectAsync(device, credential, deep, token);
                            SourceHealthTransition hardwareHealth = hw.Rows.Count > 0 && !hw.Status.Equals("Failed", StringComparison.OrdinalIgnoreCase)
                                ? _sourceHealth.Success("Redfish", device.DeviceId)
                                : _sourceHealth.Failure("Redfish", device.DeviceId, string.IsNullOrWhiteSpace(hw.Error) ? "Redfish collection returned no data." : hw.Error, requireDelivery: true);
                            _storage.WriteServerHardware(hw.Rows, completeDeepScan: deep && hw.Status == "Complete");
                            TryPublishHardwareFailure(device, hardwareHealth);
                            _logger.LogInformation(
                                "SERVER HW {IP} {Model} | {Status} | Deep {Deep} | Rows {Rows} | Error: {Error}",
                                device.IPAddress,
                                device.Model,
                                hw.Status,
                                deep,
                                hw.Rows.Count,
                                string.IsNullOrWhiteSpace(hw.Error) ? "-" : hw.Error);
                        }
                        catch (OperationCanceledException) when (token.IsCancellationRequested)
                        {
                            // Graceful Windows Service stop is not a Redfish outage.
                            break;
                        }
                        catch (Exception ex)
                        {
                            WriteErrorCsv("ServerHardware", device.IPAddress, "Collect", ex.Message, ex);
                            SourceHealthTransition hardwareHealth = _sourceHealth.Failure("Redfish", device.DeviceId, ex.Message, requireDelivery: true);
                            TryPublishHardwareFailure(device, hardwareHealth);
                            _logger.LogWarning(ex, "Server Hardware collection basarisiz: {IP}", device.IPAddress);
                        }
                    }
                }
            }
            catch (Exception ex) { WriteErrorCsv("ServerHardware", "Collector", "Loop", ex.Message, ex); _logger.LogError(ex, "Server Hardware dongusunde hata olustu."); }
            await DelayToIntervalAsync(started, ServerHardwareInterval, token);
        }
    }

    private bool TryPublishHardwareFailure(DiscoveryItem device, SourceHealthTransition transition)
    {
        if (transition.Type != SourceHealthTransitionType.Failure) return true;
        try
        {
            _storage.WriteServerHardwareCollectionHealthEvent(device, transition, transition.Error);
            _sourceHealth.AcknowledgeFailure("Redfish", device.DeviceId, transition.IncidentId);
            return true;
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException)
        {
            _logger.LogWarning(error, "Hardware alarmı Outbox'a kaydedilemedi; olay yeniden denenecek: {Device}", device.DeviceId);
            return false;
        }
    }

    private async Task RunVMwareLoopAsync(CancellationToken token)
    {
        DateTimeOffset nextEvents = DateTimeOffset.MinValue;
        while (!token.IsCancellationRequested)
        {
            DateTimeOffset started = DateTimeOffset.Now;
            try
            {
                if (_configuration.GetValue("Modules:VMware", true))
                {
                    bool collectEvents = started >= nextEvents;
                    if (collectEvents) nextEvents = started.Add(EventsInterval);
                    List<DiscoveryItem> endpoints = _discoveryItems
                        .Where(x => x.Category.Equals("VMware ESXi", StringComparison.OrdinalIgnoreCase))
                        .Where(x => !string.IsNullOrWhiteSpace(x.IPAddress) && MonitoringSelectionStore.IsSelected(x))
                        .GroupBy(x => x.IPAddress, StringComparer.OrdinalIgnoreCase).Select(g => g.First()).ToList();
                    _logger.LogInformation("VMWARE turu basliyor. ESXi: {Count} | Events: {Events}", endpoints.Count, collectEvents);

                    // All discovered ESXi endpoints are collected in parallel; no hard-coded IP exists here.
                    await Task.WhenAll(endpoints.Select(async device =>
                    {
                        if (!_credentialStore.TryGetVMware(device.IPAddress, out VMwareCredential credential))
                        {
                            const string credentialError = "VMware credential not available.";
                            WriteErrorCsv("VMwareMetric", device.IPAddress, "Credentials", credentialError);
                            SourceHealthTransition vmwareHealth = _sourceHealth.Failure("VMware", device.IPAddress, credentialError);
                            _storage.WriteVMwareCollectionHealthEvent(device.IPAddress, vmwareHealth, credentialError);
                            _logger.LogWarning("VMware credential yok: {IP}. Collection atlandi.", device.IPAddress);
                            return;
                        }
                        try
                        {
                            string checkpointTarget = _storage.CollectorId + ":" + device.DeviceId;
                            EventWindow? window = collectEvents ? _eventCheckpoints.ReadWindow("VMware", checkpointTarget, DateTimeOffset.UtcNow) : null;
                            VMwareCollectionResult vm = await _vmwareMonitor.CollectAsync(device.IPAddress, credential, collectEvents, token, window);
                            SourceHealthTransition vmwareHealth = vm.Metrics.Count > 0
                                ? _sourceHealth.Success("VMware", device.IPAddress)
                                : _sourceHealth.Failure("VMware", device.IPAddress, "VMware collection returned no metrics.");
                            _storage.WriteVMwareCollectionHealthEvent(device.IPAddress, vmwareHealth, vm.Metrics.Count > 0 ? string.Empty : "VMware collection returned no metrics.");
                            bool authoritative = vm.CompleteInventorySnapshot && (vm.DirectHost ||
                                _configuration.GetSection("VMware:AuthoritativeVCenterEndpoints").GetChildren()
                                    .Any(entry => string.Equals(entry.Value, device.IPAddress, StringComparison.OrdinalIgnoreCase)));
                            _storage.WriteVMwareMetrics(vm.Metrics, authoritative);
                            if (collectEvents && !vm.EventsCollectedSuccessfully)
                            {
                                WriteErrorCsv("VMwareEvent", device.IPAddress, "CollectEvents",
                                    vm.EventCollectionError ?? "VMware event query failed.");
                            }
                            else if (collectEvents)
                            {
                                try { _eventCheckpoints.Commit("VMware", checkpointTarget, window!.Value, () => _storage.WriteVMwareEvents(vm.Events)); }
                                catch (Exception eventEx)
                                {
                                    WriteErrorCsv("VMwareEvent", device.IPAddress, "WriteEvents", eventEx.Message, eventEx);
                                    _logger.LogWarning(eventEx, "VMware Event CSV yazilamadi: {IP}", device.IPAddress);
                                }
                            }
                        }
                        catch (Exception ex)
                        {
                            WriteErrorCsv("VMwareMetric", device.IPAddress, "CollectOrWriteMetrics", ex.Message, ex);
                            SourceHealthTransition vmwareHealth = _sourceHealth.Failure("VMware", device.IPAddress, ex.Message);
                            _storage.WriteVMwareCollectionHealthEvent(device.IPAddress, vmwareHealth, ex.Message);
                            _logger.LogWarning(ex, "VMware collection basarisiz: {IP}", device.IPAddress);
                        }
                    }));
                }
            }
            catch (Exception ex) { WriteErrorCsv("VMwareMetric", "Collector", "Loop", ex.Message, ex); _logger.LogError(ex, "VMware monitoring dongusunde hata olustu."); }
            await DelayToIntervalAsync(started, MetricsInterval, token);
        }
    }

    // One CSV per error category and calendar day. Never log credentials.
    private void WriteErrorCsv(string category, string target, string stage, string message, Exception? exception = null)
    {
        try
        {
            string directory = Path.Combine(_storage.DataDirectory, "Errors");
            Directory.CreateDirectory(directory);
            string safeCategory = new string(category.Where(c => char.IsLetterOrDigit(c) || c == '_').ToArray());
            string path = Path.Combine(directory, $"{safeCategory}_Error_{DateTimeOffset.Now:yyyy-MM-dd}.csv");
            static string Csv(string? value) => "\"" + (value ?? "").Replace("\"", "\"\"").Replace("\r", " ").Replace("\n", " ") + "\"";
            lock (ErrorCsvGate)
            {
                if (!File.Exists(path))
                    File.AppendAllText(path, "Timestamp,Module,Target,Stage,Message,ExceptionType,Details" + Environment.NewLine);
                File.AppendAllText(path, string.Join(",", new[] {
                    Csv(DateTimeOffset.Now.ToString("O")), Csv(category), Csv(target), Csv(stage),
                    Csv(message), Csv(exception?.GetType().FullName), Csv(exception?.ToString())
                }) + Environment.NewLine);
            }
        }
        catch (Exception logEx)
        {
            _logger.LogError(logEx, "Errors CSV yazilamadi: {Category}", category);
        }
    }

    // Temporary Backup diagnostics: no credentials or passwords are written to this file.
    private void WriteBackupDebug(string stage, string details)
    {
        try
        {
            string directory = Path.Combine(_storage.DataDirectory, "Sent", "BackupMetrics");
            Directory.CreateDirectory(directory);
            string path = Path.Combine(directory, "backuplog.csv");
            if (!File.Exists(path))
                File.AppendAllText(path, "Timestamp,Stage,Details" + Environment.NewLine);
            static string Csv(string value) => "\"" + value.Replace("\"", "\"\"").Replace("\r", " ").Replace("\n", " ") + "\"";
            File.AppendAllText(path,
                Csv(DateTimeOffset.Now.ToString("O")) + "," + Csv(stage) + "," + Csv(details) + Environment.NewLine);
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Backup debug CSV yazilamadi.");
        }
    }

    private async Task RunBackupLoopAsync(CancellationToken token)
    {
        while (!token.IsCancellationRequested)
        {
            DateTimeOffset started = DateTimeOffset.Now;
            try
            {
                if (_configuration.GetValue("Modules:Backup", true))
                {
                    WriteBackupDebug("START", "Backup dongusu basladi");
                    List<DiscoveredServer> targets = GetBackupInventorySnapshot();
                    WriteBackupDebug("TARGETS", $"Secili Windows sunucu sayisi: {targets.Count}; Sunucular: {string.Join("; ", targets.Select(s => $"{s.Fqdn} ({s.HostIp})"))}");
                    _logger.LogInformation("BACKUP turu basliyor (HW'den bagimsiz)...");
                    List<BackupSessionSnapshot> sessions = await _backupMonitor.CollectAsync(targets, token);
                    WriteBackupDebug("COLLECTED", $"BackupMonitor kayit sayisi: {sessions.Count}; Job: {sessions.Select(s => s.JobId).Distinct(StringComparer.OrdinalIgnoreCase).Count()}");
                    _storage.WriteBackupSessions(sessions);
                    WriteBackupDebug("STORAGE", $"WriteBackupSessions tamamlandi; kayit: {sessions.Count}; Reference: {Path.Combine(_storage.DataDirectory, "Reference", "BackupMetrics.csv")}");
                }
                else
                {
                    WriteBackupDebug("DISABLED", "Modules:Backup = false");
                }
            }
            catch (Exception ex)
            {
                WriteBackupDebug("ERROR", ex.ToString());
                WriteErrorCsv("Backup", "Collector", "CollectOrWrite", ex.Message, ex);
                _logger.LogWarning(ex, "Backup sorgusu basarisiz. Diger monitoring donguleri devam ediyor.");
            }
            await DelayToIntervalAsync(started, BackupInterval, token);
        }
    }

    private async Task RunDiscoveryLoopAsync(CancellationToken token)
    {
        DateTimeOffset? lastMissingScopeRetry = null;
        DateTimeOffset? lastDiscoveryAttempt = null;
        // Discovery sabit 03:00'a bagli degil; son basarili Inventory zamanindan tam 24 saat sonra hak kazanir.
        while (!token.IsCancellationRequested)
        {
            try
            {
                DateTimeOffset now = DateTimeOffset.Now;
                DateTimeOffset? last = _storage.GetLastDiscoveryTimeFromInventory();

                bool snapshotIncomplete = !_storage.HasQueuedApprovedScope();
                bool retryMissingSnapshot = snapshotIncomplete &&
                    (!lastMissingScopeRetry.HasValue || now - lastMissingScopeRetry.Value >= TimeSpan.FromMinutes(15));
                bool discoveryDue = !last.HasValue || now - last.Value >= MinimumDiscoveryAge;
                bool retryAllowed = !lastDiscoveryAttempt.HasValue ||
                    now - lastDiscoveryAttempt.Value >= TimeSpan.FromMinutes(15);
                if ((discoveryDue || retryMissingSnapshot) && retryAllowed)
                {
                    lastDiscoveryAttempt = now;
                    if (retryMissingSnapshot) lastMissingScopeRetry = now;
                    await RefreshInventoryAsync(token);
                    if (snapshotIncomplete) _storage.QueueCurrentApprovedScope();
                }
            }
            catch (Exception ex)
            {
                WriteErrorCsv("Discovery", "Collector", "Refresh", ex.Message, ex);
                _logger.LogError(ex, "Discovery dongusunde hata olustu.");
            }

            await Task.Delay(TimeSpan.FromMinutes(1), token);
        }
    }

    private List<DiscoveredServer> GetBackupInventorySnapshot() =>
        _inventory.Where(MonitoringSelectionStore.IsSelected)
            .Concat(_discoveryItems.Where(item => item.Category.Equals("Backup", StringComparison.OrdinalIgnoreCase)
                && item.Vendor.Equals("Veeam", StringComparison.OrdinalIgnoreCase)
                && item.Confidence.Equals("Confirmed", StringComparison.OrdinalIgnoreCase)
                && MonitoringSelectionStore.IsSelected(item))
                .Select(item => new DiscoveredServer
                {
                    DeviceId = item.DeviceId, HostIp = item.IPAddress, HostName = item.HostName, Fqdn = item.Fqdn
                }))
            .Where(server => !string.IsNullOrWhiteSpace(server.HostIp))
            .DistinctBy(server => server.HostIp, StringComparer.OrdinalIgnoreCase).ToList();

    private List<DiscoveredServer> GetActiveServersSnapshot() =>
        WindowsInventoryIdentity.UniqueActive(
            (_configuration.GetValue("Modules:WindowsServer", true) ? _inventory : Enumerable.Empty<DiscoveredServer>())
            .Where(s => (s.MonitoringStatus is "Active" or "WmiUnavailable") && MonitoringSelectionStore.IsSelected(s)));

    private static async Task DelayToIntervalAsync(DateTimeOffset started, TimeSpan interval, CancellationToken token)
    {
        TimeSpan remaining = interval - (DateTimeOffset.Now - started);
        if (remaining > TimeSpan.Zero) await Task.Delay(remaining, token);
    }

    private async Task RefreshInventoryAsync(CancellationToken token)
    {
        await _discoveryGate.WaitAsync(token);
        try
        {
            _logger.LogInformation("Unified Infrastructure Discovery basliyor...");
            DiscoveryResult discovery = await _discover.DiscoverInfrastructureAsync(token);
            if (discovery.Items.Count == 0)
                throw new InvalidOperationException("Discovery returned no devices; Inventory reference preserved.");
            // Credential-based inventory completion happens only after AD/network discovery.
            // Monitoring and CSV export must not run against an unverified Windows host.
            foreach (var server in discovery.WindowsServers.Where(s =>
                s.MonitoringStatus != "VirtualEndpoint" && MonitoringSelectionStore.IsSelected(s)))
            {
                token.ThrowIfCancellationRequested();
                // Unattended: same Windows IP discovery as initial setup / rediscovery.
                // No UI, prompts or approval. Retain old secondary IPs on failure.
                var oldServer = _inventory.FirstOrDefault(x => x.DeviceId.Equals(server.DeviceId, StringComparison.OrdinalIgnoreCase));
                if (oldServer != null && string.IsNullOrWhiteSpace(server.OtherIPAddresses))
                    server.OtherIPAddresses = oldServer.OtherIPAddresses;
                _monitor.EnrichInventory(server);
                var ipResult = WindowsIpInventory.Discover(server);
                if (ipResult.Success)
                {
                    server.OtherIPAddresses = ipResult.Others;
                    _logger.LogInformation("{Host}: secondary IP discovery succeeded via {Method}", server.HostName, ipResult.Method);
                }
                else
                {
                    _logger.LogWarning("{Host}: secondary IP discovery failed, previous IPs retained: {Error}", server.HostName, ipResult.Error);
                }
                var item = discovery.Items.FirstOrDefault(x => x.DeviceId.Equals(server.DeviceId, StringComparison.OrdinalIgnoreCase)
                    && x.Category.Equals("Windows Server", StringComparison.OrdinalIgnoreCase));
                if (item != null)
                {
                    item.IPAddress = server.HostIp;
                    item.OtherIPAddresses = server.OtherIPAddresses;
                    item.HostName = server.HostName;
                    item.Fqdn = server.Fqdn;
                    item.OS = server.Os;
                    item.Version = server.OsVersion;
                    item.Protocol = server.ConnectionMethod;
                    item.Confidence = server.MonitoringStatus == "Active" ? "Confirmed" : "Candidate";
                }
            }
            var unverified = discovery.WindowsServers
                .Where(MonitoringSelectionStore.IsSelected)
                .Where(x => !x.MonitoringStatus.Equals("Active", StringComparison.OrdinalIgnoreCase) ||
                            !(x.WmiAccess || x.ConnectionMethod.Equals("WinRM", StringComparison.OrdinalIgnoreCase)))
                .Select(x => x.HostName).ToArray();
            if (unverified.Length > 0)
                _logger.LogWarning("Selected Windows unreachable: {Servers}. Other approved devices will continue; " +
                    "unverified Windows are excluded from the current inventory snapshot.",
                    string.Join(", ", unverified));
            var selectedKeys = MonitoringSelectionStore.Load();
            if (!selectedKeys.Approved) return;
            var virtualIds = discovery.WindowsServers
                .Where(s => s.MonitoringStatus == "VirtualEndpoint")
                .Select(s => s.DeviceId).ToHashSet(StringComparer.OrdinalIgnoreCase);
            _inventory = WindowsInventoryIdentity.PreserveApproved(
                discovery.WindowsServers.Where(s => s.MonitoringStatus != "VirtualEndpoint"),
                _inventory.Where(s => !virtualIds.Contains(s.DeviceId)), selectedKeys.DeviceKeys);
            _discoveryItems = DiscoveryRetention.PreserveMissingApproved(discovery.Items,
                _discoveryItems.Where(i => !i.Category.Equals("Windows Server", StringComparison.OrdinalIgnoreCase) ||
                                           !virtualIds.Contains(i.DeviceId)),
                selectedKeys.DeviceKeys, MonitoringSelectionStore.Key);

            _storage.WriteDiscoveryInventory(_discoveryItems, _inventory, selectedKeys.DeviceKeys, publishApprovedSnapshot: true);

            int active = _inventory.Count(s => s.MonitoringStatus == "Active");
            int dnsUnavailable = _inventory.Count(s => s.MonitoringStatus == "DnsUnavailable");
            int wmiUnavailable = _inventory.Count(s => s.MonitoringStatus == "WmiUnavailable");
            _logger.LogInformation("Discovery tamamlandi. Windows {Windows} | Unified {Unified} | Active {Active} | DNS yok {DnsUnavailable} | WMI yok {WmiUnavailable} | CSV {Csv}.",
                discovery.WindowsServers.Count, discovery.Items.Count, active, dnsUnavailable, wmiUnavailable, Path.Combine(_storage.DataDirectory, "Inventory.csv"));
        }
        finally { _discoveryGate.Release(); }
    }
}
