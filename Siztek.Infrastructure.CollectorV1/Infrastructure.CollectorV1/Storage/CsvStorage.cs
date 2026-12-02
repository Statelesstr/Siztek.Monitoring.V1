using System.Globalization;
using System.Text;
using Siztek.Infrastructure.Collector.Models;
using Siztek.Infrastructure.Collector.Configuration;

namespace Siztek.Infrastructure.Collector.Storage;

public sealed class CsvStorage
{
    // Serializes the complete Reference read/delta/write transaction across all CsvStorage instances.
    private static readonly object DeltaPacketGate = new();
    private readonly ILogger<CsvStorage> _logger;
    private readonly string _dataDirectory;
    private readonly string _collectorIdFile;
    private readonly string _referenceDirectory;
    private readonly string _outboxDirectory;
    private readonly string _sentDirectory;

    // Kimlik her CSV uretiminde guncel collector.json dosyasindan okunur.
    public string CollectorId => CollectorConfigStore.GetOrCreateCollectorId();
    public string CollectorIdShort => CollectorId[..8];
    public string DataDirectory => _dataDirectory;
    public string OutboxDirectory => _outboxDirectory;

    public CsvStorage(ILogger<CsvStorage> logger)
    {
        _logger = logger;

        string collectorRoot = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
            "Siztek",
            "InfrastructureCollector");

        _dataDirectory = Path.Combine(collectorRoot, "Data");
        _collectorIdFile = Path.Combine(collectorRoot, "collector.id");
        _referenceDirectory = Path.Combine(_dataDirectory, "Reference");
        _outboxDirectory = Path.Combine(_dataDirectory, "Outbox");
        _sentDirectory = Path.Combine(_dataDirectory, "Sent");

        Directory.CreateDirectory(collectorRoot);
        Directory.CreateDirectory(_dataDirectory);
        Directory.CreateDirectory(_referenceDirectory);
        Directory.CreateDirectory(_outboxDirectory);
        Directory.CreateDirectory(_sentDirectory);
        foreach (string type in DataTypes) Directory.CreateDirectory(Path.Combine(_sentDirectory, type));
    }


    private static readonly string[] DataTypes = { "Inventory", "WindowsMetrics", "WindowsEvents", "ServerHardwareMetrics", "ServerHardwareEvents", "VMwareMetrics", "VMwareEvents", "BackupMetrics" };

    private const string InventoryHeader = "CollectorID,DeviceID,IPAddress,HostName,FQDN,Category,Vendor,Product,Model,OS,Version,Protocol,Endpoint,Confidence,Evidence,ServiceTag,SerialNumber,ManagerMac,OpenPorts,CredentialRequired,DiscoverySource,DnsResolved,WmiAccess,MonitoringStatus,LastSeen,LastDiscovered,OtherIPAddresses";

    private string InventoryPath => Path.Combine(_referenceDirectory, "Inventory.csv");

    public DateTimeOffset? GetLastDiscoveryTimeFromInventory()
    {
        // Discovery may run without any Windows device (VMware/Redfish-only sites).
        // Read the unified inventory, rather than filtering LastDiscovered to Windows rows.
        if (!File.Exists(InventoryPath)) return null;
        try
        {
            var times = ReadCsvRecords(InventoryPath).Skip(1)
                .Where(row => row.Length > 25)
                .Select(row => DateTimeOffset.TryParse(row[25], CultureInfo.InvariantCulture,
                    DateTimeStyles.RoundtripKind, out var dt) ? dt : DateTimeOffset.MinValue)
                .Where(dt => dt != DateTimeOffset.MinValue).ToList();
            return times.Count == 0 ? null : times.Max();
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Discovery history could not be read; a new scan will be scheduled.");
            return null;
        }
    }

    public List<DiscoveredServer> LoadInventory()
    {
        var result = new List<DiscoveredServer>();
        if (!File.Exists(InventoryPath)) return result;

        try
        {
            foreach (string[] line in ReadCsvRecords(InventoryPath).Skip(1))
            {
                if (line.Length == 0 || line.All(string.IsNullOrWhiteSpace)) continue;
                string[] f = line;
                if (f.Length < 26 || !f[5].Equals("Windows Server", StringComparison.OrdinalIgnoreCase)) continue;

                result.Add(new DiscoveredServer
                {
                    DeviceId = f[1], HostIp = f[2], OtherIPAddresses = f.Length > 26 ? Siztek.Infrastructure.Collector.Monitoring.WindowsIpInventory.FilterAdditionalIps(f[26].Split(',', StringSplitOptions.RemoveEmptyEntries), f[2]) : string.Empty, HostName = f[3], Fqdn = f[4], DeviceType = "WindowsServer",
                    Os = f[9], OsVersion = f[10], DiscoverySource = f[20],
                    DnsResolved = bool.TryParse(f[21], out bool dns) && dns,
                    WmiAccess = bool.TryParse(f[22], out bool wmi) && wmi,
                    ConnectionMethod = f[11].Equals("WinRM", StringComparison.OrdinalIgnoreCase) ? "WinRM" : (bool.TryParse(f[22], out bool oldWmi) && oldWmi ? "WMI" : ""),
                    MonitoringStatus = f[23],
                    LastSeen = DateTimeOffset.TryParse(f[24], CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out DateTimeOffset seen) ? seen : default,
                    LastDiscovered = DateTimeOffset.TryParse(f[25], CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out DateTimeOffset discovered) ? discovered : default
                });
            }
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Inventory.csv okunamadi. Discovery yeniden yapilacak.");
            return new List<DiscoveredServer>();
        }
        return result;
    }

    public void WriteInventory(IEnumerable<DiscoveredServer> servers)
    {
        List<DiscoveryItem> current = LoadDiscoveryInventory();
        var byId = current.ToDictionary(x => x.DeviceId, StringComparer.OrdinalIgnoreCase);
        var serverList = servers.ToList();

        foreach (DiscoveredServer server in serverList)
        {
            if (!byId.TryGetValue(server.DeviceId, out DiscoveryItem? item))
            {
                item = new DiscoveryItem { DeviceId = server.DeviceId, Category = "Windows Server", Vendor = "Microsoft", Confidence = "Confirmed" };
                current.Add(item); byId[server.DeviceId] = item;
            }
            item.IPAddress = server.HostIp; item.OtherIPAddresses = server.OtherIPAddresses; item.HostName = server.HostName; item.Fqdn = server.Fqdn;
            item.Product = server.Os; item.OS = server.Os; item.Version = server.OsVersion;
            item.Protocol = server.ConnectionMethod == "WinRM" ? "WinRM" : server.WmiAccess ? "WMI" : "Active Directory";
            item.DiscoverySource = server.DiscoverySource;
            if (item.DiscoveredAt == default) item.DiscoveredAt = server.LastDiscovered == default ? DateTimeOffset.Now : server.LastDiscovered;
        }

        WriteUnifiedInventory(current, serverList);
    }

    public void QueueCurrentApprovedScope()
    {
        var approval = MonitoringSelectionStore.Load();
        if (!CollectionActivationStore.IsEnabled() || !approval.Approved || approval.ApprovedAt == default)
            return;

        lock (DeltaPacketGate)
        {
            string stamp = approval.ApprovedAt.ToUniversalTime().ToString("O", CultureInfo.InvariantCulture);
            string marker = Path.Combine(_referenceDirectory, "InventoryApprovedScope.csv");
            if (File.Exists(marker) && ReadCsvRecords(marker).Skip(1).FirstOrDefault()?.FirstOrDefault() == stamp)
                return;

            var selected = approval.DeviceKeys.ToHashSet(StringComparer.OrdinalIgnoreCase);
            List<string[]> rows;
            if (selected.Count == 0)
            {
                if (!approval.EmptyScopeConfirmed) return;
                var row = Enumerable.Repeat(string.Empty, InventoryHeader.Split(',').Length).ToArray();
                row[0] = CollectorId;
                row[23] = "EmptyScopeConfirmed";
                rows = [row];
            }
            else
            {
                rows = ReadRows(InventoryPath, row => row.Length >= 26 ? row[1] : "").Values
                    .Where(row => row[0].Equals(CollectorId, StringComparison.OrdinalIgnoreCase) &&
                        selected.Contains(InventorySelectionKey(row)))
                    .Select(row => row.Length == 26 ? row.Append("").ToArray() : row).ToList();
                var represented = rows.Select(InventorySelectionKey).ToHashSet(StringComparer.OrdinalIgnoreCase);
                if (!CanPublishApprovedSnapshot(rows.Count, represented, selected, MonitoringSelectionStore.Load()))
                    return;
            }

            var current = MonitoringSelectionStore.Load();
            if (!current.Approved || current.ApprovedAt != approval.ApprovedAt) return;
            WriteApprovedInventoryPacket(rows, selected.Count, approval.ApprovedAt);
            WriteCsvAtomic(marker, "ApprovedUtc", new[] { new[] { stamp } });
        }
    }

    public bool HasQueuedApprovedScope()
    {
        var approval = MonitoringSelectionStore.Load();
        string marker = Path.Combine(_referenceDirectory, "InventoryApprovedScope.csv");
        return approval.Approved && File.Exists(marker) &&
            ReadCsvRecords(marker).Skip(1).FirstOrDefault()?.FirstOrDefault() ==
                approval.ApprovedAt.ToUniversalTime().ToString("O", CultureInfo.InvariantCulture);
    }

    private static string InventorySelectionKey(string[] row) =>
        MonitoringSelectionStore.Key(new DiscoveryItem { DeviceId = row[1], IPAddress = row[2], Category = row[5] });

    private void WriteApprovedInventoryPacket(IReadOnlyList<string[]> rows, int count, DateTimeOffset approvedAt)
    {
        DateTimeOffset captured = DateTimeOffset.UtcNow;
        string utc = captured.ToString("O", CultureInfo.InvariantCulture);
        string approvalUtc = approvedAt.ToUniversalTime().ToString("O", CultureInfo.InvariantCulture);
        string file = Path.Combine(_outboxDirectory, $"InventorySnapshot_{captured:yyyyMMdd_HHmmss_fff}_{Guid.NewGuid():N}.csv");
        WriteOutboxCsv(file, InventoryHeader + ",SnapshotUtc,SnapshotCount,ScopeApprovedUtc",
            rows.Select(row => row.Concat(new[] { utc, count.ToString(CultureInfo.InvariantCulture), approvalUtc }).ToArray()));
    }

    public void WriteDiscoveryInventory(IEnumerable<DiscoveryItem> items, IEnumerable<DiscoveredServer> windows, IReadOnlyCollection<string>? approvedKeys = null, bool publishApprovedSnapshot = false)
    {
        // Inventory.csv sadece Discovery tarafindan yazilir. Monitoring donguleri bu dosyaya dokunmaz.
        var state = MonitoringSelectionStore.Load();
        // A proposed selection is explicitly approved by the Configurator for the
        // *first* installation. CollectionActivationStore is intentionally disabled
        // until that preview has been committed successfully. A background discovery
        // without proposed keys must still fail closed before approval/activation.
        if (approvedKeys is null && (!CollectionActivationStore.IsEnabled() || !state.Approved)) return;
        var approved = new HashSet<string>(approvedKeys ?? state.DeviceKeys, StringComparer.OrdinalIgnoreCase);
        var verifiedWindows = windows.Where(x => approved.Contains(MonitoringSelectionStore.Key(x)) &&
            x.MonitoringStatus.Equals("Active", StringComparison.OrdinalIgnoreCase) &&
            (x.WmiAccess || x.ConnectionMethod.Equals("WinRM", StringComparison.OrdinalIgnoreCase))).ToList();
        var windowsIds = new HashSet<string>(verifiedWindows.Select(x => x.DeviceId), StringComparer.OrdinalIgnoreCase);
        var approvedItems = items.Where(x => approved.Contains(MonitoringSelectionStore.Key(x)) &&
            (!x.Category.Equals("Windows Server", StringComparison.OrdinalIgnoreCase) || windowsIds.Contains(x.DeviceId)) &&
            (x.Category.Equals("Windows Server", StringComparison.OrdinalIgnoreCase) ||
             x.Confidence.Equals("Confirmed", StringComparison.OrdinalIgnoreCase))).ToList();
        WriteUnifiedInventory(approvedItems, verifiedWindows, approved, publishApprovedSnapshot);
    }

    public void WriteDiscoveryInventory(IEnumerable<DiscoveryItem> items)
    {
        // Geriye uyumluluk icin overload. Yeni Worker, Windows discovery sonucunu acikca gecer.
        WriteDiscoveryInventory(items, LoadInventory());
    }

    public List<DiscoveryItem> LoadDiscoveryInventory()
    {
        var items = new List<DiscoveryItem>();
        if (!File.Exists(InventoryPath)) return items;
        try
        {
            foreach (string[] line in ReadCsvRecords(InventoryPath).Skip(1))
            {
                string[] c = line;
                if (c.Length < 26) continue;
                items.Add(new DiscoveryItem
                {
                    DeviceId=c[1], IPAddress=c[2], OtherIPAddresses=c.Length>26?Siztek.Infrastructure.Collector.Monitoring.WindowsIpInventory.FilterAdditionalIps(c[26].Split(',', StringSplitOptions.RemoveEmptyEntries),c[2]):string.Empty, HostName=c[3], Fqdn=c[4], Category=c[5], Vendor=c[6], Product=c[7], Model=c[8], OS=c[9], Version=c[10], Protocol=c[11], Endpoint=c[12], Confidence=c[13], Evidence=c[14], ServiceTag=c[15], SerialNumber=c[16], ManagerMac=c[17], OpenPorts=c[18], CredentialRequired=bool.TryParse(c[19],out bool cr)&&cr, DiscoverySource=c[20], DiscoveredAt=DateTimeOffset.TryParse(c[25], out DateTimeOffset dt)?dt:DateTimeOffset.MinValue
                });
            }
        }
        catch (Exception ex) { _logger.LogWarning(ex, "Unified Inventory okunamadi."); }
        return items;
    }

    // The primary management IP remains in IPAddress. The additional list is canonical,
    // distinct and excludes the primary IP. Existing 26-column CSVs remain readable.
    private static string NormalizeOtherIps(string? value, string? primary)
    {
        if (string.IsNullOrWhiteSpace(value)) return string.Empty;
        return Siztek.Infrastructure.Collector.Monitoring.WindowsIpInventory.FilterAdditionalIps(
            value.Split(new[] { ',', ';', '|' }, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries), primary ?? "");
    }

    private void WriteUnifiedInventory(IEnumerable<DiscoveryItem> items, IEnumerable<DiscoveredServer> windows, IReadOnlyCollection<string>? approvedKeys = null, bool publishApprovedSnapshot = false)
    {
        var itemList = items.ToList();
        var win = windows.Where(x => !string.IsNullOrWhiteSpace(x.DeviceId))
            .GroupBy(x => x.DeviceId, StringComparer.OrdinalIgnoreCase)
            .ToDictionary(g => g.Key, g => g.First(), StringComparer.OrdinalIgnoreCase);
        // Inventory status is based on approved monitoring selection, not device category.
        // Only verified/confirmed selected devices are exported by WriteDiscoveryInventory.
        var selection = MonitoringSelectionStore.Load();
        var selectedKeys = approvedKeys is not null || (CollectionActivationStore.IsEnabled() && selection.Approved)
            ? new HashSet<string>(approvedKeys ?? selection.DeviceKeys, StringComparer.OrdinalIgnoreCase)
            : new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var rows = new List<string[]>();
        foreach (DiscoveryItem x in itemList.OrderBy(x => x.Category).ThenBy(x => x.IPAddress, StringComparer.OrdinalIgnoreCase).ThenBy(x => x.HostName))
        {
            win.TryGetValue(x.DeviceId, out DiscoveredServer? w);
            DateTimeOffset discovered = w?.LastDiscovered != default ? w!.LastDiscovered : x.DiscoveredAt;
            bool approvedForMonitoring = selectedKeys.Contains(MonitoringSelectionStore.Key(x));
            bool verified = x.Category.Equals("Windows Server", StringComparison.OrdinalIgnoreCase)
                ? w is not null && w.MonitoringStatus.Equals("Active", StringComparison.OrdinalIgnoreCase)
                    && (w.WmiAccess || w.ConnectionMethod.Equals("WinRM", StringComparison.OrdinalIgnoreCase))
                : x.Confidence.Equals("Confirmed", StringComparison.OrdinalIgnoreCase);
            string monitoringStatus = approvedForMonitoring && verified ? "Active" : "Discovered";
            rows.Add(new[] {
                CollectorId,x.DeviceId,x.IPAddress,x.HostName,x.Fqdn,x.Category,x.Vendor,x.Product,x.Model,x.OS,x.Version,x.Protocol,x.Endpoint,x.Confidence,x.Evidence,x.ServiceTag,x.SerialNumber,x.ManagerMac,x.OpenPorts,x.CredentialRequired.ToString(CultureInfo.InvariantCulture),x.DiscoverySource,
                (w?.DnsResolved ?? false).ToString(CultureInfo.InvariantCulture),(w?.WmiAccess ?? false).ToString(CultureInfo.InvariantCulture),monitoringStatus,
                w?.LastSeen == default || w is null ? string.Empty : w.LastSeen.ToString("O",CultureInfo.InvariantCulture),
                discovered == default ? string.Empty : discovered.ToString("O",CultureInfo.InvariantCulture),
                NormalizeOtherIps(string.IsNullOrWhiteSpace(x.OtherIPAddresses) ? w?.OtherIPAddresses : x.OtherIPAddresses, x.IPAddress)
            });
        }

        // A missing device in an unauthoritative scan can be temporarily unreachable.
        // Preserve approved rows while an explicit authoritative removal is unavailable.
        if (approvedKeys is not null)
        {
            var present = rows.Select(row => row[1]).ToHashSet(StringComparer.OrdinalIgnoreCase);
            foreach (var old in ReadRows(InventoryPath, row => row.Length >= 26 ? row[1] : "").Values)
            {
                if (!old[0].Equals(CollectorId, StringComparison.OrdinalIgnoreCase) || !present.Add(old[1]))
                    continue;
                var item = new DiscoveryItem { DeviceId = old[1], IPAddress = old[2], Category = old[5], Endpoint = old[12] };
                if (selectedKeys.Contains(MonitoringSelectionStore.Key(item)))
                    rows.Add(old.Length == 26 ? [.. old, string.Empty] : old);
            }
        }

        if (approvedKeys is not null)
        {
            // An explicit approval commit must NEVER report success with an empty or
            // partial inventory: otherwise the selected device would be monitored
            // without a corresponding Central inventory record. This also catches
            // different DeviceIDs for the same candidate after rediscovery.
            var representedInCommit = rows.Select(InventorySelectionKey).ToHashSet(StringComparer.OrdinalIgnoreCase);
            if (rows.Count != representedInCommit.Count || !representedInCommit.SetEquals(selectedKeys))
            {
                var missing = selectedKeys.Except(representedInCommit, StringComparer.OrdinalIgnoreCase);
                throw new InvalidOperationException(
                    "Approved inventory cannot be committed; missing/duplicate device identities: " +
                    string.Join(", ", missing));
            }
        }

        // Never publish two Windows identities for one verified host. This protects
        // both the local Reference and Central Inventory packets, even for old CSVs.
        // No rows are deleted here: explicit Rediscovery approval determines the survivor.
        var windowsRows = rows.Where(r => r.Length >= 27 &&
            r[5].Equals("Windows Server", StringComparison.OrdinalIgnoreCase)).ToList();
        for (int i = 0; i < windowsRows.Count; i++)
        for (int j = i + 1; j < windowsRows.Count; j++)
        {
            var a = new DiscoveryItem { DeviceId = windowsRows[i][1], IPAddress = windowsRows[i][2],
                HostName = windowsRows[i][3], Fqdn = windowsRows[i][4], Category = "Windows Server", OtherIPAddresses = windowsRows[i][26] };
            var b = new DiscoveryItem { DeviceId = windowsRows[j][1], IPAddress = windowsRows[j][2],
                HostName = windowsRows[j][3], Fqdn = windowsRows[j][4], Category = "Windows Server", OtherIPAddresses = windowsRows[j][26] };
            if (!a.DeviceId.Equals(b.DeviceId, StringComparison.OrdinalIgnoreCase) &&
                Siztek.Infrastructure.Collector.Discovery.WindowsInventoryIdentity.SameHost(a, b))
                throw new InvalidOperationException($"Duplicate Windows Inventory identity: {a.Fqdn} " +
                    $"({a.DeviceId} and {b.DeviceId}). Run Rediscovery and approve one identity.");
        }

        if (publishApprovedSnapshot)
        {
            var represented = rows.Select(InventorySelectionKey).ToHashSet(StringComparer.OrdinalIgnoreCase);
            var approval = MonitoringSelectionStore.Load();
            if (CanPublishApprovedSnapshot(rows.Count, represented, selectedKeys, approval))
            {
                lock (DeltaPacketGate)
                {
                    string marker = Path.Combine(_referenceDirectory, "InventoryApprovedScope.csv");
                    string approvedUtc = approval.ApprovedAt.ToUniversalTime().ToString("O", CultureInfo.InvariantCulture);
                    // QueueCurrentApprovedScope uses the same marker. Both discovery and
                    // startup must agree that this approval revision was already queued.
                    if (!File.Exists(marker) ||
                        ReadCsvRecords(marker).Skip(1).FirstOrDefault()?.FirstOrDefault() != approvedUtc)
                    {
                        WriteApprovedInventoryPacket(rows, rows.Count, approval.ApprovedAt);
                        WriteCsvAtomic(marker, "ApprovedUtc", new[] { new[] { approvedUtc } });
                    }
                }
            }
            else
                _logger.LogWarning("Onaylı envanter tam temsil edilmedi. Central uzlaştırma paketi yazılmadı.");
        }

        // Inventory current-state reference: volatile LastSeen/LastDiscovered fields do not create a false delta.
        WriteDeltaPacket("Inventory", InventoryHeader, rows, c => c.Length > 1 ? c[1] : string.Empty,
            c => Fingerprint(c, 24, 25), replaceReference: true);
        _logger.LogInformation("Inventory Reference guncellendi. Kayit {Count}", itemList.Count);
    }

    internal static bool CanPublishApprovedSnapshot(int rowCount, HashSet<string> represented,
        HashSet<string> requested, MonitoringSelection current) =>
        current.Approved && rowCount > 0 && rowCount == represented.Count &&
        requested.SetEquals(current.DeviceKeys) && represented.SetEquals(requested);

    public void WriteMetrics(ServerSnapshot snapshot)
    {
        DateTimeOffset now = DateTimeOffset.Now;
        const string header = "CollectorID,Timestamp,DeviceID,DeviceType,HostName,FQDN,HostIP,OS,OSVersion,LastBoot,UptimeHours,CPUName,CPUCores,CPULogicalProcessors,CPUPercent,RAMTotalGB,RAMUsedGB,RAMFreeGB,RAMUsedPercent,Drive,DiskSizeGB,DiskUsedGB,DiskFreeGB,DiskUsedPercent,Winmgmt,EventLog,LanmanServer,DiskSnapshotCount";
        var rows = snapshot.Disks.DefaultIfEmpty().Select(disk => new[] {
            CollectorId, now.ToString("O", CultureInfo.InvariantCulture), snapshot.Identity.DeviceId, snapshot.Identity.DeviceType,
            snapshot.Identity.HostName, snapshot.Identity.Fqdn, snapshot.Identity.HostIp, snapshot.Os.Os, snapshot.Os.Version,
            snapshot.Os.LastBoot == default ? string.Empty : ToIsoTimestamp(snapshot.Os.LastBoot), Number(snapshot.Os.UptimeHours),
            snapshot.Cpu.Name, snapshot.Cpu.Cores.ToString(CultureInfo.InvariantCulture), snapshot.Cpu.LogicalProcessors.ToString(CultureInfo.InvariantCulture),
            Number(snapshot.Cpu.UsagePercent), Number(snapshot.Os.TotalGb), Number(snapshot.Os.UsedGb), Number(snapshot.Os.FreeGb), Number(snapshot.Os.UsedPercent),
            disk?.Drive ?? "", disk is null ? "" : Number(disk.SizeGb), disk is null ? "" : Number(disk.UsedGb), disk is null ? "" : Number(disk.FreeGb), disk is null ? "" : Number(disk.UsedPercent),
            snapshot.Services.GetValueOrDefault("Winmgmt", "Unknown"), snapshot.Services.GetValueOrDefault("EventLog", "Unknown"), snapshot.Services.GetValueOrDefault("LanmanServer", "Unknown"), snapshot.Disks.Count.ToString(CultureInfo.InvariantCulture)
        }).ToList();
        string packet = Path.Combine(_outboxDirectory, $"WindowsMetrics_{now:yyyyMMdd_HHmmss_fff}_{Guid.NewGuid():N}.csv");
        WriteOutboxCsv(packet, header, rows);
    }

    public void WriteEvents(ServerSnapshot snapshot)
    {
        if (snapshot.Events.Count == 0) return;
        const string header = "CollectorID,Timestamp,DeviceID,DeviceType,HostName,FQDN,HostIP,LogName,RecordNumber,Level,EventID,Source,Message";
        var rows = snapshot.Events.Where(e => e.Time != DateTime.MinValue).OrderBy(e => e.Time).Select(entry => new[] {
            CollectorId, ToIsoTimestamp(entry.Time), snapshot.Identity.DeviceId, snapshot.Identity.DeviceType, snapshot.Identity.HostName,
            snapshot.Identity.Fqdn, snapshot.Identity.HostIp, entry.LogName, entry.RecordNumber, entry.Type, entry.EventId, entry.Source, entry.Message
        }).ToList();
        WriteDeltaPacket("WindowsEvents", header, rows,
            c => !string.IsNullOrWhiteSpace(c[8]) ? $"{c[2]}|{c[7]}|{c[8]}|{c[1]}" : $"{c[2]}|{c[7]}|{c[1]}|{c[10]}|{c[11]}|{c[12]}",
            c => Fingerprint(c), replaceReference: false, emitOnlyNewKeys: true);
    }

    public void WriteWindowsCollectionHealthEvent(DiscoveredServer server, SourceHealthTransition transition, string error = "")
    {
        // Recovery only updates SourceHealth state; it must not create event history.
        if (transition.Type != SourceHealthTransitionType.Failure) return;
        const string eventType = "CollectionFailure";
        const string level = "Critical";
        string record = $"SRC-{transition.IncidentId}-F";
        string message = $"Previously reachable Windows/WMI source is no longer accessible. {error}".Trim();
        const string header = "CollectorID,Timestamp,DeviceID,DeviceType,HostName,FQDN,HostIP,LogName,RecordNumber,Level,EventID,Source,Message";
        var rows = new List<string[]> { new[] { CollectorId, transition.Timestamp.ToString("O",CultureInfo.InvariantCulture), server.DeviceId, "WindowsServer", server.HostName, server.Fqdn, server.HostIp, "Monitoring", record, level, eventType, "SiztekCollector", message } };
        WriteDeltaPacket("WindowsEvents", header, rows, c => $"{c[2]}|{c[7]}|{c[8]}|{c[1]}", c => Fingerprint(c), replaceReference:false, emitOnlyNewKeys:true);
    }

    public void WriteVMwareCollectionHealthEvent(string endpoint, SourceHealthTransition transition, string error = "")
    {
        // Recovery only updates SourceHealth state; it must not create event history.
        if (transition.Type != SourceHealthTransitionType.Failure) return;
        const string eventType = "CollectionFailure";
        const string severity = "Critical";
        string eventKey = $"source-health-{transition.IncidentId}-failure";
        string message = $"Previously reachable VMware API source is no longer accessible. {error}".Trim();
        WriteVMwareEvents(new[] { new VMwareEventRow { Timestamp=transition.Timestamp, Endpoint=endpoint, EventKey=eventKey, EventType=eventType, Severity=severity, UserName="SiztekCollector", ObjectName=endpoint, Message=message } });
    }

    public void WriteServerHardwareCollectionHealthEvent(DiscoveryItem device, SourceHealthTransition transition, string error = "")
    {
        // Recovery only updates SourceHealth state; it must not create event history.
        if (transition.Type != SourceHealthTransitionType.Failure) return;
        string incidentMarker = $"SourceHealth:{transition.IncidentId}:Failure";
        var row = new ServerHardwareRow
        {
            CollectedAt = transition.Timestamp, DeviceId = device.DeviceId, IPAddress = device.IPAddress, Vendor = device.Vendor, HostName = device.HostName, Model = device.Model, ServiceTag = device.ServiceTag,
            Category = "Hardware Event", Component = "CollectionFailure", Health = "Critical", State = transition.Timestamp.ToUniversalTime().ToString("O"), Value = incidentMarker,
            EventOccurrenceId = incidentMarker, EventTypeId = "CollectionFailure", EventSource = "/redfish/v1/",
            Message = $"Previously reachable Redfish source is no longer accessible. {error}".Trim(), Endpoint = "/redfish/v1/"
        };
        WriteServerHardwareEvents(new[] { row });
    }

    // Backup V2: full job+task snapshot in ONE CSV. Never use emitOnlyNewKeys:
    // a job's latest session must include every VM, not only changed VM rows.
    public void WriteBackupSessions(IEnumerable<BackupSessionSnapshot> sessions)
    {
        List<BackupSessionSnapshot> items = sessions.ToList();
        if (items.Count == 0) return; // Never overwrite last good snapshot after failed collection.
        const string header = "CollectorID,Timestamp,DeviceID,ProtectedServer,ProtectedFQDN,InventoryMatched,BackupServer,BackupServerDeviceID,Provider,ProviderVersion,JobID,SessionID,TaskSessionID,JobName,JobType,Platform,Enabled,LastStart,LastEnd,DurationMinutes,DurationSeconds,Result,State,ErrorMessage,BackupMode,IsFullMode,BackupSizeBytes,ObjectID,TaskPlatform,TaskBackupMode,TaskIsFullMode,TaskStart,TaskEnd,TaskDurationSeconds,TaskResult,TaskState,TaskErrorMessage,ProcessedBytes,ReadBytes,TransferredBytes,TotalBytes";
        static string Dt(DateTimeOffset? dt) => dt?.ToString("O", CultureInfo.InvariantCulture) ?? string.Empty;
        static string B(bool? v) => v?.ToString(CultureInfo.InvariantCulture) ?? string.Empty;
        static string N(long? v) => v?.ToString(CultureInfo.InvariantCulture) ?? string.Empty;
        static string NI(int? v) => v?.ToString(CultureInfo.InvariantCulture) ?? string.Empty;
        var rows = items.OrderBy(x => x.BackupServer).ThenBy(x => x.JobId).ThenBy(x => x.TaskSessionId)
            .Select(x => new[] {
                CollectorId,x.CollectedAt.ToString("O",CultureInfo.InvariantCulture),x.DeviceId,x.ProtectedServer,x.ProtectedFqdn,x.InventoryMatched.ToString(CultureInfo.InvariantCulture),
                x.BackupServer,x.BackupServerDeviceId,x.Provider,x.ProviderVersion,x.JobId,x.SessionId,x.TaskSessionId,x.JobName,x.JobType,x.Platform,
                x.Enabled.ToString(CultureInfo.InvariantCulture),Dt(x.LastStart),Dt(x.LastEnd),Number(x.DurationMinutes),NI(x.DurationSeconds),x.Result,x.State,x.ErrorMessage,
                x.BackupMode,B(x.IsFullMode),N(x.BackupSizeBytes),x.ObjectId,x.TaskPlatform,x.TaskBackupMode,B(x.TaskIsFullMode),Dt(x.TaskStart),Dt(x.TaskEnd),
                NI(x.TaskDurationSeconds),x.TaskResult,x.TaskState,x.TaskErrorMessage,N(x.ProcessedBytes),N(x.ReadBytes),N(x.TransferredBytes),N(x.TotalBytes)
            }).ToList();
        lock (DeltaPacketGate)
        {
            // Central replaces the complete job/task set of one backup endpoint per transaction.
            foreach (var packet in PartitionBackupPackets(rows))
            {
                string outbox = Path.Combine(_outboxDirectory, $"BackupMetrics_{DateTimeOffset.UtcNow:yyyyMMdd_HHmmss_fff}_{Guid.NewGuid():N}.csv");
                WriteOutboxCsv(outbox, header, packet);
                _logger.LogInformation("Backup V2: full snapshot: {Rows} rows, packet: {File}", packet.Count, outbox);
            }
            WriteCsvAtomic(Path.Combine(_referenceDirectory, "BackupMetrics.csv"), header, rows);
        }
    }

    internal static List<List<string[]>> PartitionBackupPackets(IEnumerable<string[]> rows) =>
        rows.GroupBy(row => row[6].Trim(), StringComparer.OrdinalIgnoreCase).Select(group => group.ToList()).ToList();

    public void WriteServerHardwareInventory(IEnumerable<DiscoveryItem> devices)
    {
        // Server Hardware inventory unified Inventory.csv icindedir; ayri snapshot dosyasi uretilmez.
    }

    public void WriteServerHardware(IEnumerable<ServerHardwareRow> rows, bool completeDeepScan = false)
    {
        List<ServerHardwareRow> items = rows.ToList();
        if (items.Count == 0) return;
        List<ServerHardwareRow> events = items.Where(x => x.Category.Equals("Hardware Event", StringComparison.OrdinalIgnoreCase)).ToList();
        List<ServerHardwareRow> metrics = items.Where(x => !x.Category.Equals("Hardware Event", StringComparison.OrdinalIgnoreCase)).ToList();
        const string header = "CollectorID,Timestamp,DeviceID,IPAddress,Vendor,HostName,Model,ServiceTag,Category,Component,Health,State,Value,PartNumber,SerialNumber,Message,Endpoint";
        // V2.0 current-state contract: every successful poll sends every actually collected
        // component, even if its value/health has not changed. Events remain deduplicated.
        // Do NOT set ComponentSnapshotCount: a partial Redfish poll must never delete
        // previously known components during Central reconciliation.
        if (metrics.Count > 0)
        {
            DateTimeOffset captured = DateTimeOffset.UtcNow;
            var current = metrics
                .GroupBy(x => (x.DeviceId.ToUpperInvariant(), x.Category.ToUpperInvariant(), x.Component.ToUpperInvariant()),
                    EqualityComparer<(string, string, string)>.Default)
                .Select(g => g.OrderByDescending(x => x.CollectedAt).First())
                .ToList();
            var packetRows = current.Select(row =>
            {
                string[] columns = ServerHardwareColumns(row);
                columns[1] = captured.ToString("O", CultureInfo.InvariantCulture);
                return columns;
            }).ToList();
            string packet = Path.Combine(_outboxDirectory,
                $"ServerHardwareMetrics_{captured:yyyyMMdd_HHmmss_fff}_{Guid.NewGuid():N}.csv");
            lock (DeltaPacketGate)
            {
                WriteOutboxCsv(packet, header, packetRows);
                // Latest observed state is also available locally for read-only diagnostics.
                WriteCsvAtomic(Path.Combine(_referenceDirectory, "ServerHardwareMetrics.csv"), header, packetRows);
            }
        }
        WriteServerHardwareEvents(events);
    }

    private void WriteServerHardwareEvents(IEnumerable<ServerHardwareRow> rows)
    {
        List<ServerHardwareRow> items = rows.ToList();
        if (items.Count == 0) return;
        const string header = "CollectorID,Timestamp,DeviceID,IPAddress,Vendor,HostName,Model,ServiceTag,Category,Component,Health,State,Value,PartNumber,SerialNumber,Message,Endpoint,EventTypeId,EventOccurrenceId,EventSource";
        WriteDeltaPacket("ServerHardwareEvents", header, items.Select(row => ServerHardwareColumns(row).Concat(new[] { row.EventTypeId, row.EventOccurrenceId, row.EventSource }).ToArray()).ToList(),
            c => c.Length >= 20 && !string.IsNullOrWhiteSpace(c[18]) ? $"{c[2]}|{c[18]}|{c[11]}" : BuildHardwareEventKey(c[2],c[9],c[12],c[15],c[16]), c => Fingerprint(c), replaceReference:false, emitOnlyNewKeys:true);
    }

    private string[] ServerHardwareColumns(ServerHardwareRow x) => new[]
    {
        CollectorId, x.CollectedAt.ToString("O", CultureInfo.InvariantCulture), x.DeviceId, x.IPAddress, x.Vendor,
        x.HostName, x.Model, x.ServiceTag, x.Category, x.Component, x.Health, x.State, x.Value,
        x.PartNumber, x.SerialNumber, x.Message, x.Endpoint
    };

    private static string BuildHardwareEventKey(string deviceId, string component, string value, string message, string endpoint)
    {
        // Redfish LogEntry ID ayri bir model alaninda tutulmadigi icin mevcut satirdaki stabil alanlardan anahtar uretilir.
        // Value alaninda event Created zamani, Component alaninda LogEntry adi/kimligi bulunur.
        return $"{deviceId}|{component}|{value}|{message}|{endpoint}";
    }

    public void WriteVMwareMetrics(IEnumerable<VMwareMetricRow> rows, bool authoritative = false)
    {
        List<VMwareMetricRow> items = rows.ToList();
        if (items.Count == 0) return;
        const string header = "CollectorID,Timestamp,Endpoint,RecordType,ObjectName,PowerState,vCPU,AssignedMemoryMB,ToolsStatus,GuestOS,CapacityBytes,FreeBytes,Accessible,ESXiVersion,ESXiBuild,CpuUsageMHz,CpuTotalMHz,MemoryUsageMB,MemoryTotalMB,UptimeSeconds,MaintenanceMode,OverallStatus,ObjectId,VmSnapshotCount,DatastoreSnapshotCount,HostSnapshotCount";
        var data = new List<string[]>();
        foreach (var group in items.GroupBy(row => row.Endpoint, StringComparer.OrdinalIgnoreCase))
        {
            bool complete = authoritative && group.Count(row => row.RecordType == "HostSystem") == 1 &&
                group.Select(row => row.Timestamp).Distinct().Count() == 1;
            string vmCount = complete ? group.Count(row => row.RecordType == "VirtualMachine").ToString(CultureInfo.InvariantCulture) : "";
            string datastoreCount = complete ? group.Count(row => row.RecordType == "Datastore").ToString(CultureInfo.InvariantCulture) : "";
            data.AddRange(group.Select(x => new[] { CollectorId,x.Timestamp.ToString("O",CultureInfo.InvariantCulture),x.Endpoint,x.RecordType,x.ObjectName,x.PowerState,x.Vcpu,x.AssignedMemoryMB,x.ToolsStatus,x.GuestOS,x.CapacityBytes,x.FreeBytes,x.Accessible,x.ESXiVersion,x.ESXiBuild,x.CpuUsageMHz,x.CpuTotalMHz,x.MemoryUsageMB,x.MemoryTotalMB,x.UptimeSeconds,x.MaintenanceMode,x.OverallStatus,x.ObjectId,vmCount,datastoreCount,complete ? items.Count(row => row.RecordType == "HostSystem").ToString(CultureInfo.InvariantCulture) : "" }));
        }
        string path = Path.Combine(_outboxDirectory, $"VMwareMetrics_{DateTimeOffset.UtcNow:yyyyMMdd_HHmmss_fff}_{Guid.NewGuid():N}.csv");
        WriteOutboxCsv(path, header, data);
    }

    public void WriteVMwareEvents(IEnumerable<VMwareEventRow> rows)
    {
        List<VMwareEventRow> items = rows.ToList();
        if (items.Count == 0) return;
        const string header = "CollectorID,Timestamp,Endpoint,EventKey,EventType,Severity,UserName,ObjectName,Message";
        var data = items.Where(x => !string.IsNullOrWhiteSpace(x.EventKey)).OrderBy(x=>x.Timestamp).Select(x => new[] { CollectorId,x.Timestamp.ToString("O",CultureInfo.InvariantCulture),x.Endpoint,x.EventKey,x.EventType,x.Severity,x.UserName,x.ObjectName,x.Message }).ToList();
        WriteDeltaPacket("VMwareEvents", header, data, c => $"{c[2]}|{c[3]}", c => Fingerprint(c), replaceReference:false, emitOnlyNewKeys:true);
    }

    public void CleanupLegacyCsvFiles()
    {
        string[] legacyPrefixes = { "Inventory_", "Discovery_", "ServerHardwareInventory_", "Metrics_", "Events_", "Backup_" };
        foreach (string path in Directory.EnumerateFiles(_dataDirectory, "*.csv"))
        {
            string name = Path.GetFileName(path);
            bool legacy = legacyPrefixes.Any(p => name.StartsWith(p, StringComparison.OrdinalIgnoreCase));
            if (!legacy && name.StartsWith("ServerHardwareMetrics_", StringComparison.OrdinalIgnoreCase))
            {
                // Eski format: ServerHardwareMetrics_<CollectorShort>_yyyy-MM-dd.csv
                string stem = Path.GetFileNameWithoutExtension(name);
                legacy = stem.Split('_').Length >= 3;
            }
            if (!legacy) continue;
            try { File.Delete(path); _logger.LogInformation("V1.2 migration: eski isimli CSV silindi: {File}", path); }
            catch (Exception ex) { _logger.LogWarning(ex, "V1.2 migration: eski CSV silinemedi: {File}", path); }
        }
    }

    public void CleanupOldDailyCsvFiles()
    {
        DateTime limit = DateTime.UtcNow.AddDays(-30);
        var options = new EnumerationOptions { RecurseSubdirectories = true, AttributesToSkip = FileAttributes.ReparsePoint };
        foreach (string file in Directory.EnumerateFiles(_sentDirectory, "*.csv", options))
        {
            if (File.GetLastWriteTimeUtc(file) >= limit) continue;
            try { File.Delete(file); }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                _logger.LogWarning(ex, "Gönderilmiş CSV temizlenemedi: {File}", file);
            }
        }
    }

    public void QueueHeartbeat(DateTimeOffset utc)
    {
        if (!CollectionActivationStore.IsEnabled() || !MonitoringSelectionStore.Load().Approved) return;
        if (Directory.EnumerateFiles(_outboxDirectory, "Heartbeat_*.csv").Any()) return;
        string file = Path.Combine(_outboxDirectory, $"Heartbeat_{utc.UtcDateTime:yyyyMMdd_HHmmss_fff}_{Guid.NewGuid():N}.csv");
        WriteOutboxCsv(file, "CollectorID,Timestamp",
            new[] { new[] { CollectorId, utc.ToUniversalTime().ToString("O", CultureInfo.InvariantCulture) } });
    }

    private void WriteDeltaPacket(string dataType, string header, List<string[]> rows,
        Func<string[], string> keySelector, Func<string[], string> fingerprintSelector,
        bool replaceReference = false, bool emitOnlyNewKeys = false)
    {
        lock (DeltaPacketGate)
        {
            // Inventory must never overwrite an approved baseline with an empty discovery.
            // Other metric streams retain their existing empty-batch behaviour.
            if (rows.Count == 0) return;
            string referencePath = Path.Combine(_referenceDirectory, dataType + ".csv");
            bool firstInventory = dataType.Equals("Inventory", StringComparison.OrdinalIgnoreCase)
                && !File.Exists(referencePath);
            Dictionary<string,string[]> previous = ReadRows(referencePath, keySelector);
            if (emitOnlyNewKeys)
            {
                DateTimeOffset limit = DateTimeOffset.UtcNow.AddDays(-30);
                foreach (var old in previous.ToArray())
                {
                    if (old.Value.Length > 1 && DateTimeOffset.TryParse(old.Value[1], CultureInfo.InvariantCulture,
                        DateTimeStyles.RoundtripKind, out var time) && time < limit)
                        previous.Remove(old.Key);
                }
            }
            var changed = new List<string[]>();

            foreach (string[] row in rows)
            {
                string key = keySelector(row);
                if (string.IsNullOrWhiteSpace(key)) continue;
                if (!previous.TryGetValue(key, out string[]? old)) changed.Add(row);
                else if (!emitOnlyNewKeys)
                {
                    // Legacy Inventory references have 26 columns. Pad the new optional
                    // OtherIPAddresses field so upgrading alone does not create a false delta.
                    if (dataType.Equals("Inventory", StringComparison.OrdinalIgnoreCase)
                        && old.Length == row.Length - 1)
                        old = old.Concat(new[] { string.Empty }).ToArray();
                    if (!string.Equals(fingerprintSelector(old), fingerprintSelector(row), StringComparison.Ordinal))
                        changed.Add(row);
                }
                previous[key] = row;
            }


            if (changed.Count == 0)
            {
                WriteCsvAtomic(referencePath, header, replaceReference ? rows : previous.Values.ToList());
                _logger.LogInformation("{DataType}: degisiklik yok; Outbox CSV uretilmedi.", dataType);
                return;
            }

            string packetId = Guid.NewGuid().ToString("N")[..8];
            string outbox = Path.Combine(_outboxDirectory, $"{dataType}_{DateTimeOffset.Now:yyyyMMdd_HHmmss_fff}_{packetId}.csv");
            // The first Inventory packet is a complete baseline snapshot, not a
            // comparison delta. Keep Inventory_ filename for Central importer compatibility.
            WriteOutboxCsv(outbox, header, firstInventory ? rows : changed);
            WriteCsvAtomic(referencePath, header, replaceReference ? rows : previous.Values.ToList());

            if (firstInventory)
                _logger.LogInformation("Inventory: ilk tam envanter paketi olusturuldu. Kayit {Count} | {File}", rows.Count, outbox);
            else
                _logger.LogInformation("{DataType}: Outbox paketi olusturuldu. Degisen/Yeni {Count} | {File}", dataType, changed.Count, outbox);
        }
    }

    private static Dictionary<string,string[]> ReadRows(string path, Func<string[],string> keySelector)
    {
        var result = new Dictionary<string,string[]>(StringComparer.OrdinalIgnoreCase);
        if (!File.Exists(path)) return result;
        foreach (string[] line in ReadCsvRecords(path).Skip(1))
        {
            if (line.Length == 0 || line.All(string.IsNullOrWhiteSpace)) continue;
            string[] row = line;
            string key;
            try { key = keySelector(row); } catch { continue; }
            if (!string.IsNullOrWhiteSpace(key)) result[key] = row;
        }
        return result;
    }

    private static string Fingerprint(string[] row, params int[] ignoredIndexes)
    {
        var ignored = ignoredIndexes.ToHashSet();
        return string.Join("\u001F", row.Where((_,i) => !ignored.Contains(i)));
    }

    private void WriteOutboxCsv(string path, string header, IEnumerable<string[]> rows)
    {
        // CSV identity is the registered CollectorID; no reset epoch is generated or required.
        ValidateOutboxSpace(new DriveInfo(Path.GetPathRoot(Path.GetFullPath(_outboxDirectory))!).AvailableFreeSpace);
        WriteCsvAtomic(path, header, rows);
    }

    internal static void ValidateOutboxSpace(long freeBytes)
    {
        const long minimumFreeBytes = 128L * 1024 * 1024;
        if (freeBytes < minimumFreeBytes)
            throw new IOException("Collector disk free space fell below 128 MiB. Pending Outbox files are preserved.");
    }

    private static void WriteCsvAtomic(string path, string header, IEnumerable<string[]> rows)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        string temp = path + "." + Guid.NewGuid().ToString("N") + ".tmp";
        try
        {
            using (var stream = new FileStream(temp, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                using var writer = new StreamWriter(stream, new UTF8Encoding(false), leaveOpen: true);
                writer.WriteLine(header);
                foreach (string[] row in rows) writer.WriteLine(BuildCsvRow(row));
                writer.Flush();
                stream.Flush(flushToDisk: true);
            }
            File.Move(temp, path, overwrite: true);
        }
        finally
        {
            if (File.Exists(temp)) File.Delete(temp);
        }
    }

    public string GetSentArchivePath(string dataType, DateTimeOffset timestamp)
    {
        string[] months = { "", "Ocak", "Subat", "Mart", "Nisan", "Mayis", "Haziran", "Temmuz", "Agustos", "Eylul", "Ekim", "Kasim", "Aralik" };
        string path = Path.Combine(_sentDirectory, dataType, timestamp.Year.ToString(CultureInfo.InvariantCulture), months[timestamp.Month]);
        Directory.CreateDirectory(path);
        return path;
    }

    private void EnsureSchema(string path, string expectedHeader)
    {
        if (!File.Exists(path) || new FileInfo(path).Length == 0)
        {
            File.WriteAllText(path, expectedHeader + Environment.NewLine, new UTF8Encoding(false));
            return;
        }

        string? currentHeader = File.ReadLines(path).FirstOrDefault();
        if (string.Equals(currentHeader, expectedHeader, StringComparison.Ordinal))
            return;

        string archive = Path.Combine(
            Path.GetDirectoryName(path)!,
            $"{Path.GetFileNameWithoutExtension(path)}_oldschema_{DateTime.Now:HHmmss}.csv");

        File.Move(path, archive, true);
        File.WriteAllText(path, expectedHeader + Environment.NewLine, new UTF8Encoding(false));
        _logger.LogWarning("CSV semasi degisti. Eski dosya arsivlendi: {Archive}", archive);
    }

    private static void AppendCsvRow(string path, IEnumerable<string> fields) =>
        File.AppendAllText(path, BuildCsvRow(fields) + Environment.NewLine, new UTF8Encoding(false));

    private static string BuildCsvRow(IEnumerable<string> fields) =>
        string.Join(",", fields.Select(CsvEscape));

    private static string CsvEscape(string? value)
    {
        value ??= string.Empty;
        if (value.Contains('"'))
            value = value.Replace("\"", "\"\"");

        return value.IndexOfAny(new[] { ',', '"', '\r', '\n' }) >= 0
            ? $"\"{value}\""
            : value;
    }

    // The writer quotes messages with embedded CR/LF. Read logical CSV records instead
    // of physical lines, so Windows Event messages cannot corrupt the Reference state.
    private static IEnumerable<string[]> ReadCsvRecords(string path)
    {
        using var reader = new StreamReader(path);
        var buffer = new StringBuilder();
        bool quoted = false;
        bool pending = false;
        string? line;
        while ((line = reader.ReadLine()) is not null)
        {
            if (pending) buffer.Append('\n');
            buffer.Append(line);
            pending = true;
            for (int i = 0; i < line.Length; i++)
            {
                if (line[i] != '"') continue;
                if (quoted && i + 1 < line.Length && line[i + 1] == '"')
                {
                    i++; // Escaped quote: leave the quoted field open.
                    continue;
                }
                quoted = !quoted;
            }
            if (quoted) continue;
            yield return ParseCsvLine(buffer.ToString());
            buffer.Clear();
            pending = false;
        }
        if (quoted)
            throw new InvalidDataException($"Unterminated quoted CSV field in {Path.GetFileName(path)}.");
        if (pending)
            yield return ParseCsvLine(buffer.ToString());
    }

    private static string[] ParseCsvLine(string line)
    {
        var fields = new List<string>();
        var current = new StringBuilder();
        bool inQuotes = false;

        for (int i = 0; i < line.Length; i++)
        {
            char c = line[i];
            if (c == '"')
            {
                if (inQuotes && i + 1 < line.Length && line[i + 1] == '"')
                {
                    current.Append('"');
                    i++;
                }
                else
                {
                    inQuotes = !inQuotes;
                }
            }
            else if (c == ',' && !inQuotes)
            {
                fields.Add(current.ToString());
                current.Clear();
            }
            else
            {
                current.Append(c);
            }
        }

        fields.Add(current.ToString());
        return fields.ToArray();
    }

    private static string ToIsoTimestamp(DateTime value)
    {
        if (value.Kind == DateTimeKind.Unspecified)
            value = DateTime.SpecifyKind(value, DateTimeKind.Local);

        return new DateTimeOffset(value).ToString("O", CultureInfo.InvariantCulture);
    }

    private static string Number(double value) => value.ToString("0.##", CultureInfo.InvariantCulture);
}
