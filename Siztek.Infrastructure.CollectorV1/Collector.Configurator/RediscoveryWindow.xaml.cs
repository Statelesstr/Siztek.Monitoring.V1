using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Text;
using System.Text.Json;
using System.Windows;
using System.Windows.Controls;
using Siztek.Infrastructure.Collector.Configuration;
using Siztek.Infrastructure.Collector.Models;
using Siztek.Infrastructure.Collector.Discovery;
using Siztek.Infrastructure.Collector.Monitoring;
using Siztek.Infrastructure.Collector.Security;
using Siztek.Infrastructure.Collector.Storage;
using Microsoft.Extensions.Logging.Abstractions;

namespace Collector.Configurator;

public partial class RediscoveryWindow : Window
{
    private sealed class DeviceRow : INotifyPropertyChanged
    {
        public string Key { get; init; } = "";
        public string Category { get; init; } = "";
        public string HostName { get; init; } = "";
        public string Product { get; init; } = "";
        public string IPAddress { get; init; } = "";
        private string _state = "";
        public string State { get => _state; set { _state = value; PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(nameof(State))); } }
        public bool Verified { get; init; }
        public bool PreviouslySelected { get; init; }
        private bool _isSelected;
        public bool IsSelected { get => _isSelected; set { _isSelected = value; PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(nameof(IsSelected))); } }
        public event PropertyChangedEventHandler? PropertyChanged;
    }

    private sealed class InventoryReviewRow
    {
        public string Category { get; init; } = "";
        public string HostName { get; init; } = "";
        public string PrimaryIP { get; init; } = "";
        public string OtherIPs { get; init; } = "";
        public string Status { get; init; } = "";
    }

    private readonly ObservableCollection<InventoryReviewRow> _review = new();
    private List<string>? _pendingSelection;
    private int _verifiedCredentialCount;
    private readonly List<CredentialAssignment> _pendingAssignments = new();
    private readonly Dictionary<string, string> _verifiedWindowsTransports = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, DiscoveryItem> _previousInventory = new(StringComparer.OrdinalIgnoreCase);

    private void DisplayInventoryReview(string summary)
    {
        _review.Clear();
        var warnings = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var methods = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        // Summary is produced in device order; method lines precede their device row.
        foreach (string raw in summary.Split('\n'))
        {
            string line = raw.Trim();
            if (line.StartsWith("UYARI: ", StringComparison.Ordinal))
            {
                string warning = line.Substring("UYARI: ".Length);
                int colon = warning.IndexOf(':');
                if (colon > 0) warnings[warning.Substring(0, colon).Trim()] = warning.Substring(colon + 1).Trim();
                continue;
            }
            if (line.StartsWith("YONTEM: ", StringComparison.Ordinal))
            {
                string methodLine = line.Substring("YONTEM: ".Length);
                int colon = methodLine.IndexOf(':');
                if (colon > 0) methods[methodLine.Substring(0, colon).Trim()] = methodLine.Substring(colon + 1).Trim();
                continue;
            }
            string[] fields = line.Split(" | ", StringSplitOptions.None);
            if (fields.Length < 4) continue;
            string host = fields[1];
            // Summary rows may contain "Ek IP: -" or a trailing pipe separator.
            // Only actual IP addresses should be shown; empty values display one dash.
            string other = fields[3].Trim();
            if (other.StartsWith("Ek IP:", StringComparison.OrdinalIgnoreCase))
                other = other.Substring("Ek IP:".Length).Trim();
            other = other.Trim().Trim('|').Trim();
            if (string.IsNullOrWhiteSpace(other) || other == "-") other = "-";
            bool windows = fields[0].Equals("Windows Server", StringComparison.OrdinalIgnoreCase);
            _review.Add(new InventoryReviewRow
            {
                Category = fields[0], HostName = host, PrimaryIP = fields[2],
                OtherIPs = other, Status = warnings.TryGetValue(host, out var error) ? "HATA: " + error
                    : windows ? $"IP sorgusu tamamlandı ({(methods.TryGetValue(host, out var method) ? method : "Yöntem bilinmiyor")})" : "İkincil IP taraması devre dışı bırakılmıştır"
            });
        }
        ReviewGrid.ItemsSource = _review;
        DevicesGrid.Visibility = Visibility.Collapsed;
        ReviewGrid.Visibility = Visibility.Visible;
        ReviewActions.Visibility = Visibility.Visible;
        SaveButton.Visibility = Visibility.Collapsed;
        DiscoverButton.IsEnabled = false;
        ShowOtherBox.IsEnabled = false;
        SubnetsBox.IsEnabled = false;
        SummaryText.Text = $"SON ENVANTER ÖZETİ — {_review.Count} cihaz | IP sorgusu başarısız: {_review.Count(x => x.Status.StartsWith("HATA:"))}";
        StatusText.Text = "Envanteri inceleyin. Onay verilene kadar monitoring seçimi değişmez.";
    }

    private void BackToSelection_Click(object sender, RoutedEventArgs e)
    {
        _pendingSelection = null;
        _pendingAssignments.Clear();
        _verifiedWindowsTransports.Clear();
        ReviewGrid.Visibility = Visibility.Collapsed;
        DevicesGrid.Visibility = Visibility.Visible;
        ReviewActions.Visibility = Visibility.Collapsed;
        SaveButton.Visibility = Visibility.Visible;
        DiscoverButton.IsEnabled = true;
        ShowOtherBox.IsEnabled = true;
        SubnetsBox.IsEnabled = true;
        RefreshVisible();
        StatusText.Text = "Envanter onaylanmadı; monitoring seçimi değiştirilmedi.";
    }

    private async void ConfirmInventory_Click(object sender, RoutedEventArgs e)
    {
        if (_busy || _pendingSelection == null) return;
        int removed = _previous.Except(_pendingSelection, StringComparer.OrdinalIgnoreCase).Count();
        if (removed > 0 && MessageBox.Show(this,
            $"{removed} cihaz onaylı izleme kapsamından çıkarılacak. Central'daki ilişkili kayıtları temizlemek için onaylıyor musunuz?",
            "İzleme kapsamını daralt", MessageBoxButton.YesNo, MessageBoxImage.Warning,
            MessageBoxResult.No) != MessageBoxResult.Yes) return;
        _busy = true;
        ConfirmInventoryButton.IsEnabled = false;
        BackToSelectionButton.IsEnabled = false;
        try
        {
            StatusText.Text = "Onaylanan cihaz kimlikleri ve IP'leri kaydediliyor...";
            // Carry forward previously approved endpoints which were reachable with
            // their credentials but omitted by this scan (e.g. routed management subnet).
            // Never silently drop such a DeviceID from the approved full snapshot.
            RestoreVerifiedPriorDevices(_pendingSelection);
            // Verify first, confirm second, then persist account/IP mappings atomically.
            new CredentialStore().SaveValidatedAssignments(_pendingAssignments);
            await InventoryCompletion.PrepareSummaryAsync(
                _pendingSelection.Select(k => k.Split('|', 2).Last()),
                message => Dispatcher.Invoke(() => StatusText.Text = message));
            InventoryCompletion.MarkConnectionVerified(_pendingSelection, _verifiedWindowsTransports);
            await InventoryCompletion.CommitApprovedAsync(_pendingSelection);
            MonitoringSelectionStore.Save(_pendingSelection);
            DiscoverySubnetScope.ApprovePreview();
            MessageBox.Show(this,
                $"Monitoring selection saved. Credentials verified for {_verifiedCredentialCount} device(s).",
                "Siztek Collector", MessageBoxButton.OK, MessageBoxImage.Information);
            DialogResult = true;
        }
        catch (Exception ex)
        {
            StatusText.Text = "Inventory kaydedilemedi; monitoring seçimi değiştirilmedi.";
            MessageBox.Show(this, ex.Message, "Save failed", MessageBoxButton.OK, MessageBoxImage.Error);
        }
        finally
        {
            _busy = false;
            ConfirmInventoryButton.IsEnabled = true;
            BackToSelectionButton.IsEnabled = true;
        }
    }

    private readonly ObservableCollection<DeviceRow> _visible = new();
    private readonly List<DeviceRow> _all = new();
    private readonly HashSet<string> _previous;
    private bool _discoveryComplete;
    private bool _busy;

    public RediscoveryWindow()
    {
        InitializeComponent();
        var selection = MonitoringSelectionStore.Load();
        _previous = new HashSet<string>(selection.DeviceKeys, StringComparer.OrdinalIgnoreCase);
        DevicesGrid.ItemsSource = _visible;
        try
        {
            var inventory = new CsvStorage(NullLogger<CsvStorage>.Instance).LoadDiscoveryInventory();
            foreach (var device in inventory)
                _previousInventory[MonitoringSelectionStore.Key(device)] = device;
        }
        catch { /* User can still rediscover, but cannot approve an unverified missing endpoint. */ }
        StatusText.Text = $"Previously monitored: {_previous.Count}. No changes made.";
    }

    private static string FindWorkerExecutable()
    {
        string bundled = Path.Combine(AppContext.BaseDirectory, "WorkerPayload", "Infrastructure.CollectorV1.exe");
        if (File.Exists(bundled)) return bundled;
        if (File.Exists(CollectorServiceManager.WorkerExe)) return CollectorServiceManager.WorkerExe;
        string? current = AppContext.BaseDirectory;
        for (int i = 0; i < 9 && current != null; i++, current = Directory.GetParent(current)?.FullName)
        {
            foreach (var relative in new[] {
                Path.Combine("Infrastructure.CollectorV1", "bin", "Debug", "net10.0-windows", "Infrastructure.CollectorV1.exe"),
                Path.Combine("Infrastructure.CollectorV1", "bin", "Release", "net10.0-windows", "Infrastructure.CollectorV1.exe") })
            {
                string candidate = Path.Combine(current, relative);
                if (File.Exists(candidate)) return candidate;
            }
        }
        throw new FileNotFoundException("Collector Worker executable not found.");
    }

    private static string Read(JsonElement element, string name) =>
        element.TryGetProperty(name, out var value) ? value.ToString() : "";

    private static bool IsSupported(string category)
    {
        string c = category.ToLowerInvariant();
        return c.Contains("windows") || c.Contains("vmware") || c.Contains("esxi") ||
               c.Contains("vcenter") || c.Contains("hardware") || c.Contains("redfish") ||
               c.Contains("idrac") || c.Contains("ilo") || c.Contains("backup");
    }

    private void ShowOther_Changed(object sender, RoutedEventArgs e) => RefreshVisible();

    private void RefreshVisible()
    {
        if (_visible == null) return;
        _visible.Clear();
        foreach (var row in _all.Where(r => r.PreviouslySelected ||
            (r.Verified && IsSupported(r.Category) &&
             (!r.Category.Equals("Backup", StringComparison.OrdinalIgnoreCase) ||
              r.Product.Contains("Veeam", StringComparison.OrdinalIgnoreCase))) ||
            ShowOtherBox?.IsChecked == true))
            _visible.Add(row);
        SummaryText.Text = $"Discovered: {_all.Count(r => !r.State.StartsWith("Not rediscovered", StringComparison.OrdinalIgnoreCase))} | " +
            $"Visible: {_visible.Count} | Selected: {_all.Count(r => r.IsSelected)} | " +
            $"Previously monitored: {_previous.Count}";
    }

    private async void Discover_Click(object sender, RoutedEventArgs e)
    {
        if (_busy) return;
        var subnets = new List<string>();
        foreach (var raw in SubnetsBox.Text.Split(',', ';', '\n', '\r'))
        {
            string value = raw.Trim();
            if (value.Length == 0) continue;
            if (!IPAddress.TryParse(value, out var ip) || ip.AddressFamily != System.Net.Sockets.AddressFamily.InterNetwork ||
                ip.GetAddressBytes()[3] is 0 or 255)
            {
                MessageBox.Show(this, "Enter valid IPv4 gateway addresses (last octet 1-254).", "Invalid gateway");
                return;
            }
            // Discovery preview expects the first three IPv4 octets (e.g. 192.0.2), not the gateway address.
            var octets = ip.GetAddressBytes();
            subnets.Add($"{octets[0]}.{octets[1]}.{octets[2]}");
        }
        subnets = subnets.Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        if (subnets.Count == 0) { MessageBox.Show(this, "Enter at least one gateway IP."); return; }
        _busy = true;
        DiscoverButton.IsEnabled = false;
        SaveButton.IsEnabled = false;
        StatusText.Text = "Discovery running; current monitoring selection remains unchanged...";
        try
        {
            string exe = FindWorkerExecutable();
            var psi = new ProcessStartInfo(exe, "--discovery-preview --subnets=" + string.Join(",", subnets))
            {
                UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true,
                RedirectStandardError = true, WorkingDirectory = Path.GetDirectoryName(exe)!
            };
            using var process = Process.Start(psi) ?? throw new InvalidOperationException("Discovery process did not start.");
            // Read stdout while the worker is running, rather than waiting until it exits.
            // The worker emits structured DISCOVERY|PROGRESS messages for every completed IP.
            var outputLines = new StringBuilder();
            Task<string> stderrTask = process.StandardError.ReadToEndAsync();
            int lastDisplayed = 0;
            int discovered = 0;
            _visible.Clear();
            string lastFound = "";
            while (await process.StandardOutput.ReadLineAsync() is { } line)
            {
                outputLines.AppendLine(line);
                if (line.StartsWith("DISCOVERY|PROGRESS|", StringComparison.Ordinal))
                {
                    var parts = line.Split('|');
                    if (parts.Length >= 6 &&
                        int.TryParse(parts[2], out int completed) &&
                        int.TryParse(parts[3], out int total) &&
                        int.TryParse(parts[4], out int found))
                    {
                        // Only discovered candidates belong in the device list.
                        if (completed - lastDisplayed >= 5 || completed == total)
                        {
                            lastDisplayed = completed;
                            if (_visible.Count > 0) DevicesGrid.ScrollIntoView(_visible[_visible.Count - 1]);
                            int percent = total == 0 ? 0 : (int)(100.0 * completed / total);
                            StatusText.Text = $"Scanning: {completed}/{total} IPs ({percent}%) | Found: {found} | Last checked: {parts[5]}";
                            SummaryText.Text = string.IsNullOrEmpty(lastFound)
                                ? $"Discovery in progress — {found} network findings"
                                : $"Discovery in progress — {found} network findings | Last found: {lastFound}";
                        }
                    }
                }
                else if (line.StartsWith("DISCOVERY|Bulundu:", StringComparison.Ordinal))
                {
                    discovered++;
                    lastFound = line.Substring("DISCOVERY|Bulundu:".Length).Trim();
                    var separator = lastFound.IndexOf('—');
                    if (separator < 0) separator = lastFound.IndexOf(" - ", StringComparison.Ordinal);
                    if (separator > 0)
                    {
                        string ip = lastFound[..separator].Trim();
                        string category = lastFound[(separator + (lastFound[separator] == '—' ? 1 : 3))..].Trim();
                        if (IsSupported(category) || ShowOtherBox.IsChecked == true)
                            if (!_visible.Any(x => x.IPAddress == ip && x.Category == category))
                                _visible.Add(new DeviceRow { Key = "LIVE|" + ip + "|" + category,
                                    IPAddress = ip, Category = category, HostName = ip, State = "Discovery devam ediyor" });
                    }
                    SummaryText.Text = $"Discovery in progress — {discovered} network findings | Last found: {lastFound}";
                }
                else if (line.StartsWith("DISCOVERY|Windows:", StringComparison.Ordinal))
                {
                    lastFound = line.Substring("DISCOVERY|Windows:".Length).Trim();
                    int paren = lastFound.LastIndexOf('(');
                    int endParen = lastFound.LastIndexOf(')');
                    if (paren >= 0 && endParen > paren)
                    {
                        string ip = lastFound[(paren + 1)..endParen].Trim();
                        string host = lastFound[..paren].Trim();
                        if (!_visible.Any(x => x.IPAddress == ip && x.Category == "Windows Server"))
                            _visible.Add(new DeviceRow { Key = "LIVE|" + ip + "|Windows Server",
                                IPAddress = ip, Category = "Windows Server", HostName = host, State = "Discovery devam ediyor" });
                    }
                    SummaryText.Text = $"Discovery in progress | Windows: {lastFound}";
                }
                else if (line.StartsWith("DISCOVERY|Tarama başladı:", StringComparison.Ordinal))
                {
                    StatusText.Text = line.Substring("DISCOVERY|".Length);
                }
            }
            await process.WaitForExitAsync();
            string output = outputLines.ToString();
            string error = await stderrTask;
            if (process.ExitCode != 0) throw new InvalidOperationException(string.IsNullOrWhiteSpace(error) ? output : error);

            string previewPath = Path.Combine(CollectorConfigStore.ConfigDirectory, "discovery-preview.json");
            using var doc = JsonDocument.Parse(File.ReadAllText(previewPath));
            var root = doc.RootElement;
            var windows = root.GetProperty("WindowsServers").EnumerateArray()
                .Where(x => !string.IsNullOrWhiteSpace(Read(x, "DeviceId")))
                .GroupBy(x => Read(x, "DeviceId"), StringComparer.OrdinalIgnoreCase)
                .ToDictionary(g => g.Key, g => g.First(), StringComparer.OrdinalIgnoreCase);
            var virtualIds = root.GetProperty("WindowsServers").EnumerateArray()
                .Where(w => Read(w, "MonitoringStatus").Equals("VirtualEndpoint", StringComparison.OrdinalIgnoreCase))
                .Select(w => Read(w, "DeviceId"))
                .Where(id => !string.IsNullOrWhiteSpace(id))
                .ToHashSet(StringComparer.OrdinalIgnoreCase);
            var result = new List<DeviceRow>();
            var coveredPriorKeys = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var item in root.GetProperty("Items").EnumerateArray())
            {
                string id = Read(item, "DeviceId");
                string category = Read(item, "Category");
                string ip = Read(item, "IPAddress");
                string key = category.Trim().ToUpperInvariant() + "|" +
                    (!string.IsNullOrWhiteSpace(id) ? id : ip).Trim().ToUpperInvariant();
                if (string.IsNullOrWhiteSpace(key.Trim('|'))) continue;
                bool verified;
                if (category.Equals("Windows Server", StringComparison.OrdinalIgnoreCase))
                    verified = windows.TryGetValue(id, out var win) &&
                        (Read(win, "MonitoringStatus").Equals("Active", StringComparison.OrdinalIgnoreCase) ||
                         Read(win, "MonitoringStatus").Equals("ServiceReachable", StringComparison.OrdinalIgnoreCase));
                else verified = Read(item, "Confidence").Equals("Confirmed", StringComparison.OrdinalIgnoreCase);
                bool previous = _previous.Contains(key);
                if (category.Equals("Windows Server", StringComparison.OrdinalIgnoreCase))
                {
                    var current = new DiscoveryItem { DeviceId = id, Category = category,
                        HostName = Read(item, "HostName"), Fqdn = Read(item, "Fqdn"),
                        IPAddress = ip, OtherIPAddresses = Read(item, "OtherIPAddresses") };
                    foreach (var old in _previousInventory.Where(pair =>
                        _previous.Contains(pair.Key) && WindowsInventoryIdentity.SameHost(current, pair.Value)))
                    {
                        coveredPriorKeys.Add(old.Key);
                        previous = true;
                    }
                }
                if (previous && _previous.Contains(key)) coveredPriorKeys.Add(key);
                result.Add(new DeviceRow { Key = key, Category = category, HostName = Read(item, "HostName"),
                    Product = Read(item, "Product"), IPAddress = ip, Verified = verified, PreviouslySelected = previous, IsSelected = previous,
                    State = previous ? (verified ? "Previously monitored" : "Previously monitored / unverified") :
                        verified && IsSupported(category) ? "New / verified" : "Unverified / other" });
            }
            // Preserve keys not present in this scan: no implicit deletion on network failures.
            foreach (string key in _previous.Except(result.Select(r => r.Key), StringComparer.OrdinalIgnoreCase)
                .Except(coveredPriorKeys, StringComparer.OrdinalIgnoreCase))
            {
                string[] parts = key.Split('|', 2);
                _previousInventory.TryGetValue(key, out var former);
                bool virtualEndpoint = parts[0].Equals("WINDOWS SERVER", StringComparison.OrdinalIgnoreCase) &&
                    virtualIds.Contains(parts[1]);
                result.Add(new DeviceRow { Key = key, Category = former?.Category ?? parts[0],
                    Product = former?.Product ?? "", HostName = former?.HostName ?? key,
                    IPAddress = former?.IPAddress ?? "", State = virtualEndpoint
                        ? "Virtual/cluster endpoint — not a physical Windows server (deselect on approval)"
                        : "Not rediscovered / connection required",
                    PreviouslySelected = true, IsSelected = !virtualEndpoint });
            }
            _all.Clear();
            _all.AddRange(result.GroupBy(r => r.Key, StringComparer.OrdinalIgnoreCase).Select(g => g.First()));
            _discoveryComplete = true;
            RefreshVisible();
            SaveButton.IsEnabled = true;
            StatusText.Text = "Discovery tamamlandı. Veeam dışı backup ürünleri yalnızca 'Diğerleri' altında listelenir. Tüm seçili cihazlar yeniden test edilecek.";
        }
        catch (Exception ex)
        {
            StatusText.Text = "Discovery failed; monitoring selection unchanged: " + ex.Message;
            MessageBox.Show(this, ex.Message, "Rediscovery failed", MessageBoxButton.OK, MessageBoxImage.Error);
        }
        finally { _busy = false; DiscoverButton.IsEnabled = true; }
    }

    private void RestoreVerifiedPriorDevices(IReadOnlyCollection<string> selected)
    {
        var preview = DiscoveryPreviewStore.Load();
        var existing = preview.Items.Select(MonitoringSelectionStore.Key)
            .ToHashSet(StringComparer.OrdinalIgnoreCase);
        bool modified = false;
        foreach (string key in selected)
        {
            if (existing.Contains(key) || !_previousInventory.TryGetValue(key, out var item)) continue;
            if (string.IsNullOrWhiteSpace(item.IPAddress))
                throw new InvalidOperationException("Previously selected device has no management IP: " + key);
            preview.Items.Add(item);
            existing.Add(key);
            modified = true;
            if (item.Category.Equals("Windows Server", StringComparison.OrdinalIgnoreCase) &&
                !preview.WindowsServers.Any(w => w.DeviceId.Equals(item.DeviceId, StringComparison.OrdinalIgnoreCase)))
            {
                preview.WindowsServers.Add(new DiscoveredServer
                {
                    DeviceId = item.DeviceId, HostIp = item.IPAddress,
                    OtherIPAddresses = item.OtherIPAddresses, HostName = item.HostName, Fqdn = item.Fqdn,
                    Os = item.OS, OsVersion = item.Version, MonitoringStatus = "Active",
                    ConnectionMethod = item.Protocol, DnsResolved = true, WmiAccess = item.Protocol != "WinRM",
                    LastSeen = DateTimeOffset.UtcNow, LastDiscovered = DateTimeOffset.UtcNow
                });
            }
        }
        if (modified) DiscoveryPreviewStore.Save(preview);
    }

    private static bool TrySavedAccount(CredentialStore store, string kind, string endpoint,
        out string user, out string password, out string method)
    {
        string prefix = kind switch
        {
            "VMware" => "VMware|", "Hardware" => "ServerHardware|", _ => "WindowsWinRM|"
        };
        return store.TryGetReusableProfile(kind, prefix + endpoint.Trim().ToLowerInvariant(),
            out user, out password, out method);
    }

    private async void Save_Click(object sender, RoutedEventArgs e)
    {
        if (!_discoveryComplete || _busy) return;
        var selectedRows = _all.Where(x => x.IsSelected).ToList();
        var selected = selectedRows.Select(x => x.Key).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        if (selected.Count == 0)
        {
            if (MessageBox.Show(this,
                    "Bütün cihazlar izleme kapsamından çıkarılacak. Onaylıyor musunuz?",
                    "İzlemeyi durdur", MessageBoxButton.YesNo, MessageBoxImage.Warning,
                    MessageBoxResult.No) != MessageBoxResult.Yes) return;
            try
            {
                await InventoryCompletion.CommitApprovedAsync(Array.Empty<string>());
                MonitoringSelectionStore.Save(Array.Empty<string>(), confirmEmptyScope: true);
                DialogResult = true;
            }
            catch (Exception ex) { MessageBox.Show(this, ex.Message, "İzleme kapsamı kaydedilemedi"); }
            return;
        }
        _busy = true;
        SaveButton.IsEnabled = false;
        _pendingAssignments.Clear();
        _verifiedWindowsTransports.Clear();
        try
        {
            var store = new CredentialStore();
            int checkedCount = 0;
            foreach (var row in selectedRows)
            {
                string kind = DeviceConnectionVerifier.KindForCategory(row.Category);
                if (kind == "Unsupported" || string.IsNullOrWhiteSpace(row.IPAddress))
                    throw new InvalidOperationException($"{row.Key}: Desteklenmeyen cihaz veya erişim IP'si yok. Seçimi korundu; kaydetme iptal edildi.");
                if (kind == "Backup" && !row.Product.Contains("Veeam", StringComparison.OrdinalIgnoreCase))
                    throw new NotSupportedException($"{row.Key}: Bu sürümde yalnızca Veeam Backup sağlayıcısı destekleniyor.");

                StatusText.Text = $"{checkedCount + 1}/{selectedRows.Count}: {row.HostName} bağlantısı test ediliyor...";
                bool verified = false;
                if (TrySavedAccount(store, kind, row.IPAddress, out var user, out var password, out var method))
                {
                    try
                    {
                        string result = await DeviceConnectionVerifier.CheckAsync(kind, row.IPAddress, user, password, method, row.HostName);
                        if (kind == "Windows")
                            _verifiedWindowsTransports[row.Key] =
                                result.StartsWith("WinRM", StringComparison.OrdinalIgnoreCase) ? "WinRM" : "WMI";
                        verified = true;
                        row.State = "Connection verified (saved credential)";
                    }
                    catch (Exception ex)
                    {
                        row.State = "Saved credential failed: " + ex.GetBaseException().Message;
                    }
                }
                if (!verified)
                {
                    // Reuse an existing same-kind profile, or enter a new account.
                    // No previous monitoring selection is modified if this dialog is cancelled.
                    var dialog = new NewDeviceCredentialWindow(row.HostName, row.IPAddress, row.Category)
                    { Owner = this };
                    if (dialog.ShowDialog() != true)
                        throw new OperationCanceledException($"{row.Key}: doğrulama iptal edildi; eski izleme kapsamı korundu.");
                    _pendingAssignments.Add(new CredentialAssignment(kind, row.IPAddress,
                        dialog.UserName, dialog.Password, dialog.Protocol));
                    if (kind == "Windows") _verifiedWindowsTransports[row.Key] = dialog.VerifiedTransport;
                    row.State = "Connection verified (new mapping)";
                }
                checkedCount++;
            }

            // This is a review, not an early credential/selection commit.
            var preview = DiscoveryPreviewStore.Load();
            var review = new StringBuilder();
            foreach (var row in selectedRows)
            {
                var item = preview.Items.FirstOrDefault(i =>
                    MonitoringSelectionStore.Key(i).Equals(row.Key, StringComparison.OrdinalIgnoreCase));
                _previousInventory.TryGetValue(row.Key, out var previous);
                string others = item?.OtherIPAddresses;
                if (string.IsNullOrWhiteSpace(others)) others = previous?.OtherIPAddresses;
                review.AppendLine($"{row.Category} | {row.HostName} | {row.IPAddress} | Ek IP: {others ?? "-"}");
            }
            _pendingSelection = selected;
            _verifiedCredentialCount = checkedCount;
            DisplayInventoryReview(review.ToString());
            StatusText.Text = $"{checkedCount} cihazın tümü test edildi. Onay verildiğinde credential ve Inventory değişiklikleri kaydedilecek.";
        }
        catch (OperationCanceledException ex)
        {
            _pendingAssignments.Clear();
            StatusText.Text = ex.Message;
        }
        catch (Exception ex)
        {
            _pendingAssignments.Clear();
            StatusText.Text = "Bağlantı doğrulama başarısız; eski izleme seçimi korundu.";
            MessageBox.Show(this, ex.GetBaseException().Message, "Bağlantı testi / kaydetme", MessageBoxButton.OK, MessageBoxImage.Warning);
        }
        finally { _busy = false; SaveButton.IsEnabled = true; }
    }

    private void Cancel_Click(object sender, RoutedEventArgs e) => Close();
}
