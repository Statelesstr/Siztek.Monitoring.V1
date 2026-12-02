using System.Windows;
using System.Diagnostics;
using System.Net.Sockets;
using System.Net.NetworkInformation;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Text;
using System.Security;
using System.Xml.Linq;
using System.Management;
using System.Security.Principal;
using Siztek.Infrastructure.Collector.Models;
using System.IO;
using System.Text.Json;
using System.Collections.Generic;
using System.Linq;
using System.ComponentModel;
using System.Collections.ObjectModel;
using System.Runtime.CompilerServices;
using Microsoft.Win32;
using Siztek.Infrastructure.Collector.Configuration;
using Siztek.Infrastructure.Collector.Security;
using Siztek.Infrastructure.Collector.Monitoring;

namespace Collector.Configurator;

public partial class MainWindow : Window
{
    private CollectorIdentityFile? _identity;
    private readonly List<PreviewRow> _activeRows = new();
    private readonly ObservableCollection<PreviewRow> _liveDiscoveryRows = new();
    private readonly HashSet<string> _liveDiscoveryKeys = new(StringComparer.OrdinalIgnoreCase);
    private readonly List<PreviewRow> _otherRows = new();
    private readonly List<PreviewRow> _selectedRows = new();
    private readonly List<PreviewRow> _pendingInventoryRows = new();
    private bool _activationInProgress;
    private bool _credentialsValidated;
    // DeviceId alone is NOT a unique monitored source: a Windows host may also
    // be a Veeam Backup source. Track category + DeviceId to verify both.
    private readonly HashSet<string> _verifiedDeviceIds = new(StringComparer.OrdinalIgnoreCase);
    private static string VerificationKey(PreviewRow row) =>
        row.Category.Trim().ToUpperInvariant() + "|" + row.DeviceId.Trim().ToUpperInvariant();
    private readonly Dictionary<string, string> _verifiedWindowsTransports = new(StringComparer.OrdinalIgnoreCase);
    private bool _partialApproval;
    private bool _validationRunning;
    private readonly Dictionary<string, List<DeviceCredentialInput>> _credentialInputs = new();
    // Staged in memory; persisted only after every selected endpoint passes real inventory tests.
    private readonly Dictionary<string, CredentialAssignment> _pendingCredentials = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, (bool Common, string User, string Password)> _commonInputs = new();
    private int _credentialIndex;
    private static readonly string[] CredentialCategories = { "Windows", "VMware", "Hardware" };

    public MainWindow()
    {
        InitializeComponent();
        AddDiscoverySubnetRow();
        PopulateGatewayAddresses();
        var config = CollectorConfigStore.Load();
        HostBox.Text = config?.Central.Host ?? "";
        PortBox.Text = (config?.Central.Port ?? 22).ToString();
        RootBox.Text = config?.Central.RemoteRoot ?? "/Incoming";
        if (new CredentialStore().TryGetCentralSftp(out string user, out _))
            UserBox.Text = user; // Password is never displayed.
        StatusText.Text = "Central tarafından üretilen Collector TXT dosyasını seçin. Dosya seçilmesi henüz hiçbir ayarı değiştirmez.";
    }

    private void ChooseTxt_Click(object sender, RoutedEventArgs e)
    {
        var picker = new OpenFileDialog { Filter = "Central Collector TXT (*.txt)|*.txt", Title = "Collector kimlik dosyasını seçin" };
        if (picker.ShowDialog(this) != true) return;
        try
        {
            var identity = CollectorIdentityFile.Read(picker.FileName);
            CentralSetupService.CheckIdentityChange(identity);
            _identity = identity;
            FileNameText.Text = System.IO.Path.GetFileName(picker.FileName);
            CustomerIdBox.Text = identity.CustomerId.ToString();
            CustomerNameBox.Text = identity.CustomerName;
            SiteIdBox.Text = identity.SiteId.ToString();
            SiteNameBox.Text = identity.SiteName;
            CollectorIdBox.Text = identity.CollectorId.ToString("D");
            CollectorNameBox.Text = identity.CollectorName;
            NextButton.IsEnabled = true;
            StatusText.Text = "Kimlik dosyası doğrulandı. Devam ederek SFTP bağlantısını yapılandırabilirsiniz.";
        }
        catch (Exception ex)
        {
            _identity = null;
            NextButton.IsEnabled = false;
            FileNameText.Text = "Geçersiz dosya";
            CustomerIdBox.Clear(); CustomerNameBox.Clear(); SiteIdBox.Clear(); SiteNameBox.Clear();
            CollectorIdBox.Clear(); CollectorNameBox.Clear();
            StatusText.Text = "TXT yüklenemedi: " + ex.Message;
        }
    }

    private void NextButton_Click(object sender, RoutedEventArgs e)
    {
        if (_identity == null) return;
        IdentityPage.Visibility = Visibility.Collapsed;
        SftpPage.Visibility = Visibility.Visible;
        StepTitle.Text = "Adım 2 / 8  •  Central SFTP bağlantısı";
        IdentitySummary.Text = $"{_identity.CustomerName} / {_identity.SiteName}  •  {_identity.CollectorName}";
        NextButton.Visibility = Visibility.Collapsed;
        TestButton.Visibility = Visibility.Visible;
        BackButton.Visibility = Visibility.Visible;
        StatusText.Text = "SFTP IP/host, port, uzak klasör, kullanıcı adı ve şifreyi girin. Test başarılıysa kaydedilir.";
    }

    private void BackButton_Click(object sender, RoutedEventArgs e)
    {
        IdentityPage.Visibility = Visibility.Visible;
        SftpPage.Visibility = Visibility.Collapsed;
        StepTitle.Text = "Adım 1 / 8  •  Central kimlik TXT dosyası";
        NextButton.Visibility = Visibility.Visible;
        TestButton.Visibility = Visibility.Collapsed;
        BackButton.Visibility = Visibility.Collapsed;
    }

    private async void TestButton_Click(object sender, RoutedEventArgs e)
    {
        if (_identity == null) return;
        if (!int.TryParse(PortBox.Text.Trim(), out int port) || port is < 1 or > 65535)
        {
            StatusText.Text = "SFTP portu 1 ile 65535 arasında bir sayı olmalıdır.";
            return;
        }
        TestButton.IsEnabled = false;
        BackButton.IsEnabled = false;
        StatusText.Text = "SFTP bağlantısı test ediliyor...";
        try
        {
            await CentralSetupService.ConfigureAsync(_identity, HostBox.Text, port,
                RootBox.Text, UserBox.Text, PasswordInput.Password);
            PasswordInput.Clear();
            SftpPage.Visibility = Visibility.Collapsed;
            DiscoveryPage.Visibility = Visibility.Visible;
            StepTitle.Text = "Adım 3 / 8  •  Discovery ve ön aktiflik doğrulaması";
            TestButton.Visibility = Visibility.Collapsed;
            BackButton.Visibility = Visibility.Collapsed;
            DiscoveryBackButton.Visibility = Visibility.Visible;
            StatusText.Text = "SFTP başarılı. Belirlenen ağlarda canlı keşif başlatılıyor...";
            if (_discoverySubnetInputs.Any(x => !string.IsNullOrWhiteSpace(x.Text)))
                DiscoverButton_Click(this, new RoutedEventArgs());
            else
                StatusText.Text = "Gateway IP otomatik bulunamadı. Ağ geçidini girip Keşfi Başlat'a basın.";
        }
        catch (Exception ex)
        {
            StatusText.Text = "Bağlantı başarısız. Yeni yapılandırma kaydedilmedi: " + ex.Message;
        }
        finally { TestButton.IsEnabled = true; BackButton.IsEnabled = true; }
    }

    private void DiscoveryBackButton_Click(object sender, RoutedEventArgs e)
    {
        DiscoveryPage.Visibility = Visibility.Collapsed;
        SftpPage.Visibility = Visibility.Visible;
        StepTitle.Text = "Adım 2 / 8  •  Central SFTP bağlantısı";
        TestButton.Visibility = Visibility.Visible;
        BackButton.Visibility = Visibility.Visible;
        DiscoveryBackButton.Visibility = Visibility.Collapsed;
    }

    private static string FindWorkerExecutable()
    {
        // Installed package: resolve the same Worker payload used by service installation.
        string bundled = Path.Combine(AppContext.BaseDirectory, "WorkerPayload", "Infrastructure.CollectorV1.exe");
        if (File.Exists(bundled)) return bundled;

        // Existing service installation may already contain the published Worker.
        if (File.Exists(CollectorServiceManager.WorkerExe)) return CollectorServiceManager.WorkerExe;

        // Development-only fallback for running from Visual Studio.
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
        throw new FileNotFoundException("Collector Worker bulunamadı. Beklenen paket yolu: " + bundled + "; servis yolu: " + CollectorServiceManager.WorkerExe);
    }

    private readonly List<System.Windows.Controls.TextBox> _discoverySubnetInputs = new();

    private void AddSubnetButton_Click(object sender, RoutedEventArgs e) => AddDiscoverySubnetRow();

    private void AddDiscoverySubnetRow()
    {
        var row = new System.Windows.Controls.StackPanel { Orientation = System.Windows.Controls.Orientation.Horizontal, Margin = new Thickness(0, 0, 0, 5) };
        var input = new System.Windows.Controls.TextBox { Width = 165, MaxLength = 15, Padding = new Thickness(5), ToolTip = "Örnek: 192.0.2.1" };
        var suffix = new System.Windows.Controls.TextBlock { Text = "→ /24", VerticalAlignment = VerticalAlignment.Center, Margin = new Thickness(4, 0, 12, 0) };
        var remove = new System.Windows.Controls.Button { Content = "Sil", Padding = new Thickness(9, 3, 9, 3) };
        remove.Click += (_, _) => { if (_discoverySubnetInputs.Count > 1) { _discoverySubnetInputs.Remove(input); DiscoverySubnetRows.Children.Remove(row); } };
        row.Children.Add(input); row.Children.Add(suffix); row.Children.Add(remove);
        _discoverySubnetInputs.Add(input);
        DiscoverySubnetRows.Children.Add(row);
    }

    private void PopulateGatewayAddresses()
    {
        try
        {
            var gateways = NetworkInterface.GetAllNetworkInterfaces()
                .Where(n => n.OperationalStatus == OperationalStatus.Up)
                .SelectMany(n => n.GetIPProperties().GatewayAddresses)
                .Select(g => g.Address)
                .Where(ip => ip.AddressFamily == AddressFamily.InterNetwork && !IPAddress.IsLoopback(ip))
                .Select(ip => ip.ToString())
                .Distinct(StringComparer.OrdinalIgnoreCase).ToList();
            if (gateways.Count == 0) return;
            _discoverySubnetInputs[0].Text = gateways[0];
            foreach (string gateway in gateways.Skip(1))
            {
                AddDiscoverySubnetRow();
                _discoverySubnetInputs[^1].Text = gateway;
            }
        }
        catch { /* Manual subnet entry remains available. */ }
    }

    private async void DiscoverButton_Click(object sender, RoutedEventArgs e)
    {
        var subnets = new List<string>();
        foreach (var input in _discoverySubnetInputs)
        {
            string value = input.Text.Trim();
            var parts = value.Split('.');
            if (parts.Length != 4 || parts.Any(o => o.Length == 0 || !byte.TryParse(o, out _)))
            {
                StatusText.Text = "Geçerli gateway IP adresi girin (örnek: 192.0.2.1).";
                DiscoverySummary.Text = "Her satıra dört oktetli gateway IP adresi girilmelidir.";
                input.Focus();
                return;
            }
            var octets = parts.Select(o => byte.Parse(o)).ToArray();
            if (octets[3] == 0 || octets[3] == 255)
            {
                DiscoverySummary.Text = "Gateway adresinin son okteti 1 ile 254 arasında olmalıdır.";
                input.Focus();
                return;
            }
            subnets.Add($"{octets[0]}.{octets[1]}.{octets[2]}");
        }
        if (subnets.Count == 0) { DiscoverySummary.Text = "En az bir gateway ekleyin."; return; }
        subnets = subnets.Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        DiscoverButton.IsEnabled = false;
        AddSubnetButton.IsEnabled = false;
        DiscoverySubnetRows.IsEnabled = false;
        DiscoveryResultsHeader.Visibility = Visibility.Collapsed;
        ActiveDevicesGrid.Visibility = Visibility.Collapsed;
        DiscoverySelectionPanel.Visibility = Visibility.Collapsed;
        DiscoveryNextButton.Visibility = Visibility.Collapsed;
        DiscoveryLiveList.Items.Clear();
        DiscoveryLiveList.Visibility = Visibility.Collapsed;
        _liveDiscoveryRows.Clear();
        _liveDiscoveryKeys.Clear();
        ActiveDevicesGrid.ItemsSource = _liveDiscoveryRows;
        ActiveDevicesGrid.Visibility = Visibility.Visible;
        ActiveDevicesGrid.IsEnabled = false; // Seçimler ancak kesin sonuçlar geldikten sonra yapılır.
        DiscoveryResultsHeader.Text = "Keşfedilen cihazlar — tarama devam ediyor (seçim tarama sonunda açılır)";
        DiscoveryResultsHeader.Visibility = Visibility.Visible;
        DiscoverySummary.Text = "Keşif çalışıyor; ağ taraması birkaç dakika sürebilir...";
        try
        {
            string exe = FindWorkerExecutable();
            using var process = new Process();
            process.StartInfo = new ProcessStartInfo(exe, "--discovery-preview --subnets=" + string.Join(",", subnets))
            {
                UseShellExecute = false, CreateNoWindow = true,
                RedirectStandardOutput = true, RedirectStandardError = true,
                WorkingDirectory = Path.GetDirectoryName(exe)!
            };
            process.Start();
            Task<string> stdOut = Task.Run(async () =>
            {
                var log = new StringBuilder();
                while (await process.StandardOutput.ReadLineAsync() is { } line)
                {
                    log.AppendLine(line);
                    if (line.StartsWith("DISCOVERY|", StringComparison.Ordinal))
                    {
                        string message = line[10..];
                        await Dispatcher.InvokeAsync(() =>
                        {
                            UpdateLiveDiscovery(message);
                        });
                    }
                }
                return log.ToString();
            });
            Task<string> stdErr = process.StandardError.ReadToEndAsync();
            await process.WaitForExitAsync();
            string output = await stdOut;
            string error = await stdErr;
            if (process.ExitCode != 0)
                throw new InvalidOperationException(error.Length > 0 ? error : output);
            string previewPath = Path.Combine(CollectorConfigStore.ConfigDirectory, "discovery-preview.json");
            using var doc = JsonDocument.Parse(File.ReadAllText(previewPath));
            var windows = doc.RootElement.GetProperty("WindowsServers").EnumerateArray()
                .ToDictionary(x => x.GetProperty("DeviceId").GetString() ?? "", x => x);
            var active = new List<PreviewRow>();
            var other = new List<PreviewRow>();
            foreach (var item in doc.RootElement.GetProperty("Items").EnumerateArray())
            {
                string id = Read(item, "DeviceId");
                string category = Read(item, "Category");
                string evidence = Read(item, "Evidence");
                bool verified;
                if (category.Equals("Windows Server", StringComparison.OrdinalIgnoreCase))
                {
                    verified = windows.TryGetValue(id, out var win) &&
                        (Read(win, "MonitoringStatus").Equals("Active", StringComparison.OrdinalIgnoreCase) ||
                         Read(win, "MonitoringStatus").Equals("ServiceReachable", StringComparison.OrdinalIgnoreCase));
                }
                else verified = Read(item, "Confidence").Equals("Confirmed", StringComparison.OrdinalIgnoreCase);
                string ip = Read(item, "IPAddress");
                if (string.IsNullOrWhiteSpace(ip) && !evidence.Contains("IP kaydı yok", StringComparison.OrdinalIgnoreCase))
                    evidence = "IP kaydı yok" + (string.IsNullOrWhiteSpace(evidence) ? "" : "; " + evidence);
                else if (!verified && category.Equals("Windows Server", StringComparison.OrdinalIgnoreCase) &&
                         !evidence.Contains("Tarama ağı dışında", StringComparison.OrdinalIgnoreCase))
                    evidence = "Bağlantı doğrulanamadı; " + evidence;
                var row = new PreviewRow(id, category, Read(item, "HostName"), ip, evidence,
                    Read(item, "Product"));
                bool supported = GroupFor(row) is "Windows" or "VMware" or "Hardware" ||
                    (GroupFor(row) == "Backup" && row.Product.Contains("Veeam", StringComparison.OrdinalIgnoreCase));
                (verified && supported ? active : other).Add(row);
            }
            _activeRows.Clear(); _activeRows.AddRange(active);
            foreach (var row in _activeRows) row.PropertyChanged += (_, _) => UpdateSelectionCount();
            ActiveDevicesGrid.ItemsSource = active;
            ActiveDevicesGrid.IsEnabled = true;
            DiscoveryLiveList.Visibility = Visibility.Collapsed;
            DiscoveryResultsHeader.Text = "Erişilebilir cihazlar — izlemek istediklerinizi işaretleyin (Collection başlamaz)";
            DiscoveryResultsHeader.Visibility = Visibility.Visible;
            ActiveDevicesGrid.Visibility = Visibility.Visible;
            DiscoverySelectionPanel.Visibility = Visibility.Visible;
            UpdateSelectionCount();
            DiscoveryNextButton.Visibility = Visibility.Visible;
            _otherRows.Clear(); _otherRows.AddRange(other);
            foreach (var row in _otherRows) row.PropertyChanged += (_, _) => UpdateSelectionCount();
            OtherDevicesGrid.ItemsSource = _otherRows;
            DiscoverySummary.Text = $"Aktif: {active.Count}  •  Diğer: {other.Count}";
            StatusText.Text = "Keşif sonuçları geçici discovery-preview.json dosyasında. Inventory.csv yazılmadı; henüz hiçbir cihaz seçilmedi.";
        }
        catch (Exception ex) { StatusText.Text = "Discovery başarısız: " + ex.Message; DiscoverySummary.Text = "Keşif tamamlanamadı."; }
        finally { DiscoverButton.IsEnabled = true; AddSubnetButton.IsEnabled = true; DiscoverySubnetRows.IsEnabled = true; }
    }

    // DISCOVERY| mesajları Worker tarafından tarama sürerken gönderilir.
    // Bu satırlar yalnızca önizlemedir: kesin kimlik, kanıt ve aktiflik bilgileri
    // tarama sonunda discovery-preview.json içinden alınır.
    private void UpdateLiveDiscovery(string message)
    {
        const string windowsPrefix = "Windows: ";
        const string foundPrefix = "Bulundu: ";
        string ip;
        string name;
        string category;

        if (message.StartsWith(windowsPrefix, StringComparison.OrdinalIgnoreCase))
        {
            string detail = message[windowsPrefix.Length..].Trim();
            int open = detail.LastIndexOf('(');
            int close = detail.LastIndexOf(')');
            ip = open >= 0 && close > open ? detail[(open + 1)..close].Trim() : "";
            name = open >= 0 ? detail[..open].Trim() : detail;
            category = "Windows Server";
        }
        else if (message.StartsWith(foundPrefix, StringComparison.OrdinalIgnoreCase))
        {
            string detail = message[foundPrefix.Length..].Trim();
            // Worker çıktısı sürüme göre "IP - Tür" veya "IP — Tür" olabilir.
            // Her iki biçimi de kabul et; aksi halde cihazlar sessizce atlanır.
            int separator = detail.IndexOf(" - ", StringComparison.Ordinal);
            int separatorLength = 3;
            if (separator < 0)
            {
                separator = detail.IndexOf('—');
                separatorLength = 1;
            }
            if (separator < 0) return;
            ip = detail[..separator].Trim();
            category = detail[(separator + separatorLength)..].Trim();
            name = ip;
        }
        else
        {
            // Tarama başlangıcı / ilerleme bildirimleri cihaz satırı değildir.
            DiscoverySummary.Text = message;
            return;
        }

        if (string.IsNullOrWhiteSpace(ip)) return;
        // Other network devices stay in the optional review list, not the main live stream.
        string kind = category.ToLowerInvariant();
        if (!(kind.Contains("windows") || kind.Contains("vmware") || kind.Contains("esxi") ||
              kind.Contains("vcenter") || kind.Contains("redfish") || kind.Contains("hardware") ||
              kind.Contains("idrac") || kind.Contains("ilo") || kind.Contains("backup"))) return;
        string key = ip + "|" + category;
        if (!_liveDiscoveryKeys.Add(key)) return;
        _liveDiscoveryRows.Add(new PreviewRow("", category, name, ip, "Keşfedildi; doğrulama sürüyor"));
        DiscoverySummary.Text = $"Keşif devam ediyor • Bulunan: {_liveDiscoveryRows.Count}";
        if (_liveDiscoveryRows.Count > 0)
            ActiveDevicesGrid.ScrollIntoView(_liveDiscoveryRows[_liveDiscoveryRows.Count - 1]);
    }

    private static string Read(JsonElement item, string key) =>
        item.TryGetProperty(key, out var value) ? value.ToString() : "";

    private sealed class PreviewRow : INotifyPropertyChanged
    {
        public string DeviceId { get; }
        public string Category { get; }
        public string HostName { get; }
        public string IPAddress { get; }
        public string Evidence { get; }
        public string Product { get; }
        public string Label => $"{HostName} ({IPAddress})";
        private bool _isSelected;
        public bool IsSelected { get => _isSelected; set { _isSelected = value; PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(nameof(IsSelected))); } }
        public event PropertyChangedEventHandler? PropertyChanged;
        public PreviewRow(string deviceId, string category, string hostName, string ipAddress, string evidence,
            string product = "")
        { DeviceId = deviceId; Category = category; HostName = hostName; IPAddress = ipAddress;
          Evidence = evidence; Product = product; }
    }

    private sealed class DeviceCredentialInput
    {
        public string Label { get; init; } = "";
        public string IPAddress { get; init; } = "";
        public string UserName { get; set; } = "";
        public string Password { get; set; } = "";
        public bool IsWindows { get; init; }
        public string Protocol { get; set; } = "Auto";
    }

    private static string GroupFor(PreviewRow row)
    {
        string category = row.Category.ToLowerInvariant();
        if (category.Contains("backup")) return "Backup";
        if (category.Contains("windows")) return "Windows";
        if (category.Contains("vmware") || category.Contains("esxi") || category.Contains("vcenter")) return "VMware";
        if (category.Contains("hardware") || category.Contains("redfish") || category.Contains("idrac") || category.Contains("ilo")) return "Hardware";
        return "Other";
    }

    private void UpdateSelectionCount() => SelectionCountText.Text = $"Seçilen: {_activeRows.Count(x => x.IsSelected) + _otherRows.Count(x => x.IsSelected)}";
    private void SelectAllActive_Click(object sender, RoutedEventArgs e) { foreach (var r in _activeRows) r.IsSelected = true; }
    private void ClearActiveSelection_Click(object sender, RoutedEventArgs e) { foreach (var r in _activeRows) r.IsSelected = false; }
    private void SelectAllOther_Click(object sender, RoutedEventArgs e) { foreach (var r in _otherRows) r.IsSelected = true; }
    private void ClearOtherSelection_Click(object sender, RoutedEventArgs e) { foreach (var r in _otherRows) r.IsSelected = false; }

    private void DiscoveryNext_Click(object sender, RoutedEventArgs e)
    {
        _credentialsValidated = false;
        _selectedRows.Clear(); _selectedRows.AddRange(_activeRows.Concat(_otherRows).Where(x => x.IsSelected));
        if (_selectedRows.Count == 0) { StatusText.Text = "Önce en az bir cihaz seçin."; return; }
        var unsupported = _selectedRows.Where(x => GroupFor(x) == "Other" ||
            string.IsNullOrWhiteSpace(x.IPAddress) ||
            (GroupFor(x) == "Backup" && !x.Product.Contains("Veeam", StringComparison.OrdinalIgnoreCase))).ToList();
        if (unsupported.Count > 0)
        {
            StatusText.Text = "Desteklenmeyen veya IP adresi olmayan cihazları izlemeye alamazsınız; seçimden çıkarın.";
            return;
        }
        _pendingInventoryRows.Clear();
        if (_selectedRows.Count == 0 && _pendingInventoryRows.Count == 0) { StatusText.Text = "En az bir cihaz seçin."; return; }
        _credentialInputs.Clear(); _commonInputs.Clear(); _pendingCredentials.Clear();
        foreach (string category in CredentialCategories)
            _credentialInputs[category] = _selectedRows.Where(x => GroupFor(x) == category || (category == "Windows" && GroupFor(x) == "Backup"))
                .Select(x => new DeviceCredentialInput { Label = x.Label, IPAddress = x.IPAddress,
                    IsWindows = category == "Windows" }).ToList();
        _credentialIndex = -1;
        ShowNextCredentialCategory();
    }

    private void ShowNextCredentialCategory()
    {
        do { _credentialIndex++; } while (_credentialIndex < CredentialCategories.Length && _credentialInputs[CredentialCategories[_credentialIndex]].Count == 0);
        if (_credentialIndex >= CredentialCategories.Length)
        {
            CredentialsPage.Visibility = Visibility.Collapsed;
            FinalPage.Visibility = Visibility.Visible;
            CredentialBackButton.Visibility = Visibility.Collapsed;
            CredentialNextButton.Visibility = Visibility.Collapsed;
            FinalBackButton.Visibility = Visibility.Visible;
            ActivateButton.Visibility = Visibility.Visible;
            ActivateButton.IsEnabled = false;
            ValidateCredentialsButton.Visibility = Visibility.Visible;
            ValidateCredentialsButton.IsEnabled = true;
            ValidationSummary.Text = "Kimlik bilgileri henüz doğrulanmadı. Testi başlatın.";
            StepTitle.Text = "Adım 7 / 8  •  Son kontrol ve onay";
            FinalSummary.Text = $"İzlenecek desteklenen cihaz: {_selectedRows.Count}\nYalnızca envanterde kalacak cihaz: {_pendingInventoryRows.Count}";
            StatusText.Text = "Önce kimlik bilgilerini doğrulayın. Doğrulama tamamlanmadan Collector başlatılamaz.";
            return;
        }
        DiscoveryPage.Visibility = Visibility.Collapsed;
        CredentialsPage.Visibility = Visibility.Visible;
        DiscoveryBackButton.Visibility = Visibility.Collapsed;
        DiscoveryNextButton.Visibility = Visibility.Collapsed;
        CredentialBackButton.Visibility = Visibility.Visible;
        CredentialNextButton.Visibility = Visibility.Visible;
        string category = CredentialCategories[_credentialIndex];
        string label = category == "Windows" ? "Windows – WinRM" : category == "Hardware" ? "Server Hardware – Redfish" : "VMware ESXi";
        StepTitle.Text = $"Adım {_credentialIndex + 4} / 8  •  {label} hesapları";
        CredentialHeading.Text = $"{label} — {_credentialInputs[category].Count} seçili cihaz";
        CommonMode.IsChecked = true;
        CommonUserBox.Clear(); CommonPasswordBox.Clear();
        WinRmHint.Visibility = category == "Windows" ? Visibility.Visible : Visibility.Collapsed;
        WindowsProtocolPanel.Visibility = category == "Windows" ? Visibility.Visible : Visibility.Collapsed;
        WindowsProtocolBox.SelectedIndex = 0;
        IndividualCredentialList.ItemsSource = _credentialInputs[category];
        CredentialMode_Changed(this, new RoutedEventArgs());
        StatusText.Text = "Bu kategori için ortak hesap veya cihaz başına ayrı hesap seçin. Parolalar yalnızca DPAPI korumalı depoya kaydedilir.";
    }

    private void CredentialMode_Changed(object sender, RoutedEventArgs e)
    {
        if (CommonCredentialsPanel == null || IndividualCredentialList == null || CommonMode == null) return;
        bool common = CommonMode.IsChecked == true;
        CommonCredentialsPanel.Visibility = common ? Visibility.Visible : Visibility.Collapsed;
        IndividualCredentialList.Visibility = common ? Visibility.Collapsed : Visibility.Visible;
    }

    private void IndividualPassword_Changed(object sender, RoutedEventArgs e)
    {
        if (sender is System.Windows.Controls.PasswordBox box && box.Tag is DeviceCredentialInput input)
            input.Password = box.Password;
    }

    private void CredentialNext_Click(object sender, RoutedEventArgs e)
    {
        string category = CredentialCategories[_credentialIndex];
        bool common = CommonMode.IsChecked == true;
        string user = CommonUserBox.Text.Trim();
        string password = CommonPasswordBox.Password;
        if (common && (user.Length == 0 || password.Length == 0))
        { StatusText.Text = "Ortak kullanıcı adı ve şifreyi girin."; return; }
        else if (!common && _credentialInputs[category].Any(x => string.IsNullOrWhiteSpace(x.UserName) || string.IsNullOrEmpty(x.Password)))
        { StatusText.Text = "Her cihaz için kullanıcı adı ve şifre girin."; return; }
        try
        {
            string method = category == "Windows"
                ? ((System.Windows.Controls.ComboBoxItem)WindowsProtocolBox.SelectedItem).Tag?.ToString() ?? "Auto"
                : "Auto";
            foreach (var device in _credentialInputs[category])
            {
                string u = common ? user : device.UserName.Trim();
                string pw = common ? password : device.Password;
                if (!string.IsNullOrWhiteSpace(u))
                    _pendingCredentials[category + "|" + device.IPAddress] =
                        new CredentialAssignment(category, device.IPAddress, u, pw,
                            !common && category == "Windows" ? device.Protocol : method);
            }
            CommonPasswordBox.Clear();
            foreach (var item in _credentialInputs[category]) item.Password = "";
            ShowNextCredentialCategory();
        }
        catch (Exception ex) { StatusText.Text = "Hesaplar kaydedilemedi: " + ex.Message; }
    }

    private void CredentialBack_Click(object sender, RoutedEventArgs e)
    {
        CredentialsPage.Visibility = Visibility.Collapsed;
        DiscoveryPage.Visibility = Visibility.Visible;
        CredentialBackButton.Visibility = Visibility.Collapsed;
        CredentialNextButton.Visibility = Visibility.Collapsed;
        DiscoveryBackButton.Visibility = Visibility.Visible;
        DiscoveryNextButton.Visibility = Visibility.Visible;
        StepTitle.Text = "Adım 3 / 8  •  Discovery ve cihaz seçimi";
        StatusText.Text = "Seçimler korunuyor. Hesap adımlarını yeniden başlatmak için Seçilenlerle Devam Et'e basın.";
    }

    private void FinalBackButton_Click(object sender, RoutedEventArgs e)
    {
        _credentialsValidated = false;
        _verifiedDeviceIds.Clear();
        _partialApproval = false;
        ValidateCredentialsButton.Visibility = Visibility.Collapsed;
        ActivateButton.IsEnabled = false;
        FinalPage.Visibility = Visibility.Collapsed;
        ActivateButton.Visibility = Visibility.Collapsed;
        FinalBackButton.Visibility = Visibility.Collapsed;
        DiscoveryPage.Visibility = Visibility.Visible;
        DiscoveryBackButton.Visibility = Visibility.Visible;
        DiscoveryNextButton.Visibility = Visibility.Visible;
        DiscoveryNextButton.IsEnabled = true;
        StepTitle.Text = "Adım 3 / 8  •  Discovery ve cihaz seçimi";
    }

    private async void ValidateCredentialsButton_Click(object sender, RoutedEventArgs e)
    {
        if (_validationRunning || _activationInProgress) return;
        await CheckSelectedCredentialsAsync();
    }

    // A successful TCP handshake does not establish that the saved account can read inventory.
    private async Task CheckSelectedCredentialsAsync()
    {
        _validationRunning = true;
        _credentialsValidated = false;
        _partialApproval = false;
        _verifiedDeviceIds.Clear();
        _verifiedWindowsTransports.Clear();
        ActivateButton.IsEnabled = false;
        ValidateCredentialsButton.IsEnabled = false;
        ValidationSummary.Text = "Kimlik bilgileri ve gerçek envanter okuması test ediliyor...";
        var results = new List<string>();
        int failures = 0;
        try
        {
            var store = new CredentialStore();
            foreach (var row in _selectedRows)
            {
                try
                {
                    string group = GroupFor(row);
                    string detail;
                    if (group == "Windows")
                    {
                        string user = "", password = "", method = "Auto";
                        if (_pendingCredentials.TryGetValue("Windows|" + row.IPAddress, out var staging))
                        { user = staging.UserName; password = staging.Password; method = staging.Method; }
                        else
                        {
                            store.TryGetWindowsWinRm(row.IPAddress, out user, out password);
                            store.TryGetWindowsMethod(row.IPAddress, out method);
                        }
                        var probe = await Task.Run(() => ProbeWindows(row.IPAddress, user, password, method, row.HostName));
                        if (!probe.Success)
                        {
                            failures++;
                            results.Add($"BAŞARISIZ  {row.Label}: {probe.Detail}");
                            ValidationSummary.Text = string.Join("\n", results);
                            continue;
                        }
                        detail = probe.Detail;
                        _verifiedWindowsTransports[row.DeviceId] =
                            detail.StartsWith("WinRM", StringComparison.OrdinalIgnoreCase) ? "WinRM" : "WMI";
                    }
                    else if (group == "Backup")
                    {
                        // Backup is a separate monitoring record even when it shares a Windows IP.
                        // Verify Veeam PowerShell module and actual job/session read using the saved Windows account.
                        string backupUser = "", backupPassword = "";
                        if (_pendingCredentials.TryGetValue("Windows|" + row.IPAddress, out var stageBackup))
                        { backupUser = stageBackup.UserName; backupPassword = stageBackup.Password; }
                        else store.TryGetWindowsWinRm(row.IPAddress, out backupUser, out backupPassword);
                        if (string.IsNullOrWhiteSpace(backupUser))
                            throw new InvalidOperationException("Veeam için Windows/WinRM hesabı bulunamadı");
                        var backupServer = new DiscoveredServer {
                            HostIp = row.IPAddress, HostName = row.HostName, Fqdn = row.IPAddress
                        };
                        var probe = await Task.Run(() => WindowsWinRm.ProbeVeeamWithCredentials(backupServer, backupUser, backupPassword));
                        detail = $"Veeam modülü {probe.Version}; {probe.JobCount} job, {probe.SessionCount} session okundu" +
                            (string.IsNullOrWhiteSpace(probe.SampleJob) ? "" : $"; örnek job: {probe.SampleJob}");
                    }
                    else if (group == "VMware")
                    {
                        if (_pendingCredentials.TryGetValue("VMware|" + row.IPAddress, out var stageVmware))
                            detail = await ProbeVmwareAsync(row.IPAddress, stageVmware.UserName, stageVmware.Password);
                        else
                        {
                            if (!store.TryGetVMware(row.IPAddress, out var credential))
                                throw new InvalidOperationException("VMware hesabı bulunamadı");
                            detail = await ProbeVmwareAsync(row.IPAddress, credential.UserName, credential.Password);
                        }
                    }
                    else if (group == "Hardware")
                    {
                        if (_pendingCredentials.TryGetValue("Hardware|" + row.IPAddress, out var stageHardware))
                            detail = await ProbeRedfishAsync(row.IPAddress, stageHardware.UserName, stageHardware.Password);
                        else
                        {
                            if (!store.TryGetServerHardware(row.IPAddress, out var credential))
                                throw new InvalidOperationException("Redfish hesabı bulunamadı");
                            detail = await ProbeRedfishAsync(row.IPAddress, credential.UserName, credential.Password);
                        }
                    }
                    else throw new InvalidOperationException("Bu cihaz tipi için kimlik doğrulama sağlayıcısı bulunmuyor");
                    _verifiedDeviceIds.Add(VerificationKey(row));
                    results.Add($"BAŞARILI  {row.Label}: {detail}");
                }
                catch (Exception ex)
                {
                    failures++;
                    results.Add($"BAŞARISIZ  {row.Label}: {ex.GetBaseException().Message}");
                }
                ValidationSummary.Text = string.Join("\n", results);
            }
            _credentialsValidated = failures == 0 && _verifiedDeviceIds.Count == _selectedRows.Count
                && _selectedRows.Count > 0;
            StatusText.Text = _credentialsValidated
                ? "Tüm seçili cihazlar doğrulandı. Onaylayarak veri toplamayı başlatabilirsiniz."
                : $"{_verifiedDeviceIds.Count} başarılı, {failures} başarısız. Başarısız cihazların hesaplarını düzeltin veya cihaz seçimini değiştirin.";
            if (failures > 0)
                MessageBox.Show(this, "Tüm seçilen cihazlarda bağlantı başarılı olmalı. İzleme kapsamı değiştirilmedi.",
                    "Erişim doğrulama", MessageBoxButton.OK, MessageBoxImage.Warning);
        }
        catch (Exception ex)
        {
            StatusText.Text = "Doğrulama tamamlanamadı: " + ex.GetBaseException().Message;
        }
        finally
        {
            _validationRunning = false;
            ValidateCredentialsButton.IsEnabled = true;
            ActivateButton.IsEnabled = _credentialsValidated;
        }
    }

    internal static (bool Success, string Detail) ProbeWindows(string endpoint, string user, string password, string method = "Auto", string? expectedHost = null, string? expectedFqdn = null)
    {
        // A method is accepted only if authenticated inventory fields can actually be read.
        string wmiError = "Yöntem seçimi WinRM";
        if (!method.Equals("WinRM", StringComparison.OrdinalIgnoreCase)) try
        {
            var options = new ConnectionOptions { Impersonation = ImpersonationLevel.Impersonate,
                EnablePrivileges = true, Timeout = TimeSpan.FromSeconds(60) };
            if (!string.IsNullOrWhiteSpace(user) && !WindowsIpInventory.IsLocalTarget(endpoint))
            { options.Username = user; options.Password = password; }
            var scope = new ManagementScope($@"\\{endpoint}\root\cimv2", options);
            scope.Connect();
            if (!string.IsNullOrWhiteSpace(expectedHost))
            {
                using var identityQuery = new ManagementObjectSearcher(scope,
                    new ObjectQuery("SELECT Name, DNSHostName, Domain FROM Win32_ComputerSystem"));
                using var identityRows = identityQuery.Get();
                var computer = identityRows.Cast<ManagementObject>().FirstOrDefault()
                    ?? throw new InvalidOperationException("Windows host identity could not be read");
                string actualHost = computer["DNSHostName"]?.ToString() ?? computer["Name"]?.ToString() ?? "";
                string domain = computer["Domain"]?.ToString() ?? "";
                string actualFqdn = string.IsNullOrWhiteSpace(domain) || domain.Equals("WORKGROUP", StringComparison.OrdinalIgnoreCase)
                    ? actualHost : actualHost + "." + domain;
                WindowsIdentityGuard.RequireExpectedHost(new DiscoveredServer
                { HostIp = endpoint, HostName = expectedHost, Fqdn = expectedFqdn ?? expectedHost }, actualHost, actualFqdn);
            }
            using var query = new ManagementObjectSearcher(scope,
                new ObjectQuery("SELECT Caption FROM Win32_OperatingSystem"));
            using var osRows = query.Get();
            var os = osRows.Cast<ManagementObject>().FirstOrDefault();
            if (os == null) throw new InvalidOperationException("WMI OS envanteri boş");
            using var cpuQuery = new ManagementObjectSearcher(scope,
                new ObjectQuery("SELECT Name FROM Win32_Processor"));
            using var diskQuery = new ManagementObjectSearcher(scope,
                new ObjectQuery("SELECT DeviceID FROM Win32_LogicalDisk WHERE DriveType=3"));
            using var cpuRows = cpuQuery.Get();
            using var diskRows = diskQuery.Get();
            if (cpuRows.Count == 0 || diskRows.Count == 0)
                throw new InvalidOperationException("WMI CPU / disk envanteri okunamadı");
            return (true, "WMI doğrulandı: " + (os["Caption"]?.ToString() ?? "Windows") +
                $"; {cpuRows.Count} CPU, {diskRows.Count} disk erişilebilir");
        }
        catch (Exception ex) { wmiError = ex.GetBaseException().Message; }
        if (method.Equals("WMI", StringComparison.OrdinalIgnoreCase))
            return (false, "WMI: " + wmiError);
        try
        {
            var server = new DiscoveredServer { HostIp = endpoint, HostName = endpoint, Fqdn = endpoint };
            using var result = WindowsWinRm.QueryWithCredentials(server, user, password);
            var root = result.RootElement;
            if (!string.IsNullOrWhiteSpace(expectedHost))
            {
                string actualHost = root.TryGetProperty("HostName", out var hn) ? hn.ToString() : "";
                string domain = root.TryGetProperty("Domain", out var dm) ? dm.ToString() : "";
                string actualFqdn = string.IsNullOrWhiteSpace(domain) || domain.Equals("WORKGROUP", StringComparison.OrdinalIgnoreCase)
                    ? actualHost : actualHost + "." + domain;
                WindowsIdentityGuard.RequireExpectedHost(new DiscoveredServer
                { HostIp = endpoint, HostName = expectedHost, Fqdn = expectedFqdn ?? expectedHost }, actualHost, actualFqdn);
            }
            if (!root.TryGetProperty("Disks", out _) || !root.TryGetProperty("Cpu", out _))
                throw new InvalidOperationException("WinRM envanterinde CPU/disk bulunamadı");
            return (true, "WinRM doğrulandı: " + (root.TryGetProperty("Os", out var os) ? os.ToString() : "Windows"));
        }
        catch (Exception ex)
        {
            return (false, $"WMI: {wmiError}; WinRM: {ex.GetBaseException().Message}");
        }
    }

    internal static async Task<string> ProbeVmwareAsync(string endpoint, string user, string password)
    {
        using var handler = new HttpClientHandler {
            UseCookies = true, CookieContainer = new System.Net.CookieContainer(),
            ServerCertificateCustomValidationCallback = HttpClientHandler.DangerousAcceptAnyServerCertificateValidator
        };
        using var http = new HttpClient(handler) { BaseAddress = new Uri($"https://{endpoint}"), Timeout = TimeSpan.FromSeconds(60) };
        static string Esc(string value) => SecurityElement.Escape(value) ?? "";
        async Task<XDocument> Soap(string body)
        {
            using var request = new HttpRequestMessage(HttpMethod.Post, "/sdk/");
            request.Content = new StringContent(
                $"<?xml version=\"1.0\" encoding=\"UTF-8\"?><Envelope xmlns=\"http://schemas.xmlsoap.org/soap/envelope/\"><Body>{body}</Body></Envelope>",
                Encoding.UTF8, "text/xml");
            request.Headers.TryAddWithoutValidation("SOAPAction", "urn:vim25/6.5");
            using var response = await http.SendAsync(request);
            var xml = await response.Content.ReadAsStringAsync();
            var doc = XDocument.Parse(xml);
            var fault = doc.Descendants().FirstOrDefault(x => x.Name.LocalName == "Fault");
            if (!response.IsSuccessStatusCode || fault != null)
                throw new InvalidOperationException(doc.Descendants().FirstOrDefault(x => x.Name.LocalName == "faultstring")?.Value
                    ?? $"VMware API HTTP {(int)response.StatusCode}");
            return doc;
        }
        var service = await Soap("<RetrieveServiceContent xmlns=\"urn:vim25\"><_this type=\"ServiceInstance\">ServiceInstance</_this></RetrieveServiceContent>");
        string sessionManager = service.Descendants().FirstOrDefault(x => x.Name.LocalName == "sessionManager")?.Value
            ?? throw new InvalidOperationException("VMware ServiceInstance yanıtı geçersiz");
        await Soap($"<Login xmlns=\"urn:vim25\"><_this type=\"SessionManager\">{Esc(sessionManager)}</_this><userName>{Esc(user)}</userName><password>{Esc(password)}</password></Login>");
        try
        {
            // Login alone is insufficient. Confirm the account can enumerate HostSystem
            // objects through the same PropertyCollector API used for metrics.
            string Required(string field) => service.Descendants()
                .FirstOrDefault(x => x.Name.LocalName == field)?.Value?.Trim()
                ?? throw new InvalidOperationException("VMware ServiceContent missing " + field);
            string rootFolder = Required("rootFolder");
            string viewManager = Required("viewManager");
            string propertyCollector = Required("propertyCollector");
            var created = await Soap($"<CreateContainerView xmlns=\"urn:vim25\"><_this type=\"ViewManager\">{Esc(viewManager)}</_this><container type=\"Folder\">{Esc(rootFolder)}</container><type>HostSystem</type><recursive>true</recursive></CreateContainerView>");
            string view = created.Descendants().FirstOrDefault(x => x.Name.LocalName == "returnval")?.Value?.Trim()
                ?? throw new InvalidOperationException("VMware HostSystem view is unavailable");
            try
            {
                string query = $@"<RetrievePropertiesEx xmlns=""urn:vim25""><_this type=""PropertyCollector"">{Esc(propertyCollector)}</_this><specSet><propSet><type>HostSystem</type><all>false</all><pathSet>name</pathSet></propSet><objectSet><obj type=""ContainerView"">{Esc(view)}</obj><skip>true</skip><selectSet xmlns:xsi=""http://www.w3.org/2001/XMLSchema-instance"" xsi:type=""TraversalSpec""><name>view</name><type>ContainerView</type><path>view</path><skip>false</skip></selectSet></objectSet></specSet><options/></RetrievePropertiesEx>";
                var inventory = await Soap(query);
                int count = inventory.Descendants().Count(x => x.Name.LocalName == "objects");
                if (count == 0) throw new InvalidOperationException("VMware API returned no readable HostSystem inventory");
                return $"VMware API: {count} HostSystem envanteri okunabildi";
            }
            finally
            {
                try { await Soap($"<DestroyView xmlns=\"urn:vim25\"><_this type=\"ContainerView\">{Esc(view)}</_this></DestroyView>"); }
                catch { /* best-effort */ }
            }
        }
        finally
        {
            try { await Soap($"<Logout xmlns=\"urn:vim25\"><_this type=\"SessionManager\">{Esc(sessionManager)}</_this></Logout>"); }
            catch { /* logout is best-effort */ }
        }
    }

    internal static async Task<string> ProbeRedfishAsync(string endpoint, string user, string password)
    {
        using var handler = new HttpClientHandler {
            ServerCertificateCustomValidationCallback = HttpClientHandler.DangerousAcceptAnyServerCertificateValidator
        };
        using var http = new HttpClient(handler) { BaseAddress = new Uri($"https://{endpoint}"), Timeout = TimeSpan.FromSeconds(60) };
        http.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Basic",
            Convert.ToBase64String(Encoding.ASCII.GetBytes($"{user}:{password}")));
        using var rootResponse = await http.GetAsync("/redfish/v1/");
        if (!rootResponse.IsSuccessStatusCode)
            throw new InvalidOperationException($"Redfish ServiceRoot HTTP {(int)rootResponse.StatusCode}");
        using var root = JsonDocument.Parse(await rootResponse.Content.ReadAsStringAsync());
        if (!root.RootElement.TryGetProperty("Systems", out var systems) ||
            !systems.TryGetProperty("@odata.id", out var link))
            throw new InvalidOperationException("Redfish Systems bağlantısı okunamadı");
        string path = link.GetString() ?? throw new InvalidOperationException("Redfish Systems yolu boş");
        using var systemsResponse = await http.GetAsync(path);
        if (!systemsResponse.IsSuccessStatusCode)
            throw new InvalidOperationException($"Redfish Systems okuma HTTP {(int)systemsResponse.StatusCode}");
        using var inventory = JsonDocument.Parse(await systemsResponse.Content.ReadAsStringAsync());
        if (!inventory.RootElement.TryGetProperty("Members", out var members) ||
            members.ValueKind != JsonValueKind.Array || members.GetArrayLength() == 0)
            throw new InvalidOperationException("Redfish Systems envanteri boş veya geçersiz");
        string? firstPath = members.EnumerateArray().FirstOrDefault()
            .TryGetProperty("@odata.id", out var systemUrl) == true ? systemUrl.GetString() : null;
        if (string.IsNullOrWhiteSpace(firstPath))
            throw new InvalidOperationException("Redfish System endpoint missing");
        using var systemResponse = await http.GetAsync(firstPath);
        if (!systemResponse.IsSuccessStatusCode)
            throw new InvalidOperationException($"Redfish System inventory HTTP {(int)systemResponse.StatusCode}");
        using var system = JsonDocument.Parse(await systemResponse.Content.ReadAsStringAsync());
        if (!system.RootElement.TryGetProperty("Id", out _) &&
            !system.RootElement.TryGetProperty("Name", out _))
            throw new InvalidOperationException("Redfish System inventory fields are missing");
        return "Redfish authenticated System inventory successfully read";
    }

    private async void ActivateButton_Click(object sender, RoutedEventArgs e)
    {
        if (_activationInProgress) return;
        if (_validationRunning || !_credentialsValidated || _verifiedDeviceIds.Count != _selectedRows.Count)
        {
            StatusText.Text = "Gerçek kimlik doğrulama ve envanter okuma testleri başarılı olmadan Collector başlatılamaz.";
            return;
        }
        // The operator approves only successfully tested devices. Detailed IP enrichment
        // runs with the newly approved credentials, never stale stored credentials.
        string inventorySummary = string.Join("\n", _selectedRows
            .Select(r => $"{r.Category} | {r.HostName} | {r.IPAddress}"));
        var answer = MessageBox.Show(this,
            "BAĞLANTISI DOĞRULANAN CİHAZLAR\n\n" + inventorySummary +
            "\n\nOnay sonrası ek IP adresleri doğrulanacak, tam envanter oluşturulacak ve Collector başlatılacak. Devam edilsin mi?",
            "Collector aktivasyon onayı", MessageBoxButton.YesNo, MessageBoxImage.Question);
        if (answer != MessageBoxResult.Yes) return;
        _activationInProgress = true;
        ActivateButton.IsEnabled = false;
        try
        {
            if (_identity == null) throw new InvalidOperationException("Collector kimliği yok.");
            if (!CentralSetupService.IsConfigured()) throw new InvalidOperationException("Central SFTP yapılandırması bulunamadı.");
            var preview = DiscoveryPreviewStore.Load();
            var selected = _selectedRows.Where(r => _verifiedDeviceIds.Contains(VerificationKey(r))).ToList();
            var keys = new List<string>();
            foreach (var row in selected)
            {
                var match = preview.Items.FirstOrDefault(x => x.DeviceId == row.DeviceId && x.Category == row.Category);
                if (match != null) keys.Add(MonitoringSelectionStore.Key(match));
                else if (row.Category.Equals("Windows Server", StringComparison.OrdinalIgnoreCase))
                {
                    var win = preview.WindowsServers.FirstOrDefault(x => x.DeviceId == row.DeviceId);
                    if (win != null) keys.Add(MonitoringSelectionStore.Key(win));
                }
            }
            if (keys.Count == 0) throw new InvalidOperationException("Seçilen cihazların keşif kimlikleri bulunamadı. Keşfi yeniden çalıştırın.");
            // Publish the worker first, then commit the approved complete inventory using
            // the proposed keys. Do not activate monitoring before a successful commit.
            // Keep this order aligned with RediscoveryWindow.
            await CollectorServiceManager.EnsureWorkerPublishedAsync();
            // Credentials are never written before the live verification and final approval.
            new CredentialStore().SaveValidatedAssignments(_pendingCredentials.Values);
            StatusText.Text = "Yeni doğrulanmış hesaplarla ek IP adresleri sorgulanıyor...";
            await InventoryCompletion.PrepareSummaryAsync(
                _selectedRows.Select(r => r.DeviceId),
                message => Dispatcher.Invoke(() => StatusText.Text = message));
            // All selected devices passed an authenticated inventory test above.
            // Promote candidates and preserve the actual verified Windows transport.
            InventoryCompletion.MarkConnectionVerified(keys,
                keys.Where(k => k.StartsWith("WINDOWS SERVER|", StringComparison.OrdinalIgnoreCase))
                    .ToDictionary(k => k, k => _verifiedWindowsTransports[k.Split('|', 2).Last()],
                        StringComparer.OrdinalIgnoreCase));
            await InventoryCompletion.CommitApprovedAsync(keys);
            MonitoringSelectionStore.Save(keys);
            try
            {
                CollectionActivationStore.Enable();
                await CollectorServiceManager.EnsureInstalledAndStartAsync();
            }
            catch
            {
                // Prevent a failed service start from leaving collection enabled.
                CollectionActivationStore.Disable();
                throw;
            }
            FinalPage.Visibility = Visibility.Collapsed;
            SuccessPage.Visibility = Visibility.Visible;
            FinalBackButton.Visibility = Visibility.Collapsed;
            ActivateButton.Visibility = Visibility.Collapsed;
            ValidateCredentialsButton.Visibility = Visibility.Collapsed;
            FinishButton.Visibility = Visibility.Visible;
            StepTitle.Text = "Adım 8 / 8  •  Kurulum tamamlandı";
            SuccessSummary.Text = $"Müşteri: {_identity.CustomerName}\nCollector: {_identity.CollectorName}\nCollector ID: {_identity.CollectorId:D}\nWindows servisi: {CollectorServiceManager.Name}\nServis durumu: Çalışıyor (Running)\nİzleme: Etkinleştirildi";
            StatusText.Text = "Collector servisi başarıyla kuruldu ve başlatıldı. Bitir'e basarak çıkabilirsiniz.";
        }
        catch (Exception ex) { StatusText.Text = "Aktivasyon/servis başlatma: " + ex.Message; }
        finally { _activationInProgress = false; ActivateButton.IsEnabled = _credentialsValidated && _verifiedDeviceIds.Count == _selectedRows.Count && FinalPage.Visibility == Visibility.Visible; }
    }

    private void FinishButton_Click(object sender, RoutedEventArgs e) => Close();

    private void ShowOtherDevices_Changed(object sender, RoutedEventArgs e)
    {
        if (OtherDevicesGrid != null)
            OtherDevicesGrid.Visibility = ShowOtherDevices.IsChecked == true ? Visibility.Visible : Visibility.Collapsed;
    }

}