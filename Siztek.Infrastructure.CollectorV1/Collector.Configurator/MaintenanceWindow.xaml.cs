using System.Windows;
using System.Diagnostics;
using System.IO;
using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Runtime.CompilerServices;
using Siztek.Infrastructure.Collector.Configuration;
using Siztek.Infrastructure.Collector.Models;
using Siztek.Infrastructure.Collector.Monitoring;
using Siztek.Infrastructure.Collector.Storage;
using Microsoft.Extensions.Logging.Abstractions;
using Renci.SshNet;
using System.Windows.Controls;
using Siztek.Infrastructure.Collector.Security;

namespace Collector.Configurator;

public partial class MaintenanceWindow : Window
{
    private readonly CredentialStore _store = new();
    private sealed class CredentialEntry
    {
        public string Key { get; init; } = string.Empty;
        public string UserName { get; init; } = string.Empty;
    }

    private List<CredentialEntry> _entries = new();

    public MaintenanceWindow()
    {
        InitializeComponent();
        ReloadCredentials();
        Loaded += async (_, _) => await RefreshStatusAsync();
    }

    private void ReloadCredentials()
    {
        try
        {
            _entries = _store.ListExistingCredentials()
                .Select(entry => new CredentialEntry { Key = entry.Item1, UserName = entry.Item2 })
                .ToList();
            CredentialList.ItemsSource = null;
            CredentialList.ItemsSource = _entries;
            CredentialList.SelectedIndex = _entries.Count > 0 ? 0 : -1;
        }
        catch (Exception ex)
        {
            CredentialList.ItemsSource = null;
            _entries.Clear();
            UserNameBox.Clear();
            MessageBox.Show(this, ex.Message, "Credential list could not be loaded", MessageBoxButton.OK, MessageBoxImage.Error);
        }
    }

    private void CredentialList_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (CredentialList.SelectedItem is CredentialEntry entry)
            UserNameBox.Text = entry.UserName;
        NewPasswordBox.Clear();
    }

    private void SaveCredentials_Click(object sender, RoutedEventArgs e)
    {
        if (CredentialList.SelectedItem is not CredentialEntry entry) return;
        try
        {
            _store.UpdateExistingCredential(entry.Key, UserNameBox.Text.Trim(), NewPasswordBox.Password);
            NewPasswordBox.Clear();
            ReloadCredentials();
            MessageBox.Show(this, "Credential updated. Restart the service if required to apply the change.", "Siztek Collector");
        }
        catch (Exception ex) { MessageBox.Show(this, ex.Message, "Credential update failed", MessageBoxButton.OK, MessageBoxImage.Error); }
    }

    private void AddCredential_Click(object sender, RoutedEventArgs e)
    {
        var dialog = new AddCredentialWindow { Owner = this };
        if (dialog.ShowDialog() == true)
        {
            ReloadCredentials();
            MessageBox.Show(this, "Credential tested and saved. Restart Collector Service if required.");
        }
    }
    private void FocusChangeCredential_Click(object sender, RoutedEventArgs e)
    {
        if (CredentialList.SelectedItem is null) { MessageBox.Show(this, "Select an existing credential first."); return; }
        UserNameBox.Focus();
    }

    private void Rediscover_Click(object sender, RoutedEventArgs e)
    {
        var window = new RediscoveryWindow { Owner = this };
        window.ShowDialog();
    }


    private sealed class ConnectionTestRow : INotifyPropertyChanged
    {
        public string Type { get; init; } = "";
        public string Device { get; init; } = "";
        public string Endpoint { get; init; } = "";
        private string _status = "Pending";
        private string _detail = "";
        public string Status { get => _status; set { _status = value; Changed(); } }
        public string Detail { get => _detail; set { _detail = value; Changed(); } }
        public event PropertyChangedEventHandler? PropertyChanged;
        private void Changed([CallerMemberName] string? name = null) => PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(name));
    }

    private readonly ObservableCollection<ConnectionTestRow> _testRows = new();
    private bool _testingConnections;

    private async void RunConnectionTests_Click(object sender, RoutedEventArgs e)
    {
        if (_testingConnections) return;
        _testingConnections = true;
        RunConnectionTestsButton.IsEnabled = false;
        _testRows.Clear();
        ConnectionTestGrid.ItemsSource = _testRows;
        int passed = 0, failed = 0;
        try
        {
            var config = CollectorConfigStore.Load();
            var selection = MonitoringSelectionStore.Load();
            var storage = new CsvStorage(NullLogger<CsvStorage>.Instance);
            var inventory = storage.LoadDiscoveryInventory();
            var approved = new HashSet<string>(selection.DeviceKeys, StringComparer.OrdinalIgnoreCase);
            if (!selection.Approved) throw new InvalidOperationException("Monitoring selection is not approved.");

            var central = new ConnectionTestRow { Type = "Central SFTP", Device = "Central", Endpoint = config?.Central.Host ?? "" };
            _testRows.Add(central);
            // Rediscovery writes discovery-preview.json; it does not commit Inventory.csv.
            // Resolve approved identities against both sources without changing either file.
            var candidates = new List<DiscoveryItem>(inventory);
            string previewError = "";
            try
            {
                var preview = DiscoveryPreviewStore.Load();
                candidates.AddRange(preview.Items);
            }
            catch (Exception ex) { previewError = ex.GetBaseException().Message; }

            var targets = candidates
                .Where(x => approved.Contains(MonitoringSelectionStore.Key(x)))
                .Where(x => !string.IsNullOrWhiteSpace(x.IPAddress))
                .GroupBy(x => MonitoringSelectionStore.Key(x), StringComparer.OrdinalIgnoreCase)
                .Select(g => g.First())
                .ToList();

            // Keep an exact row-to-inventory mapping. Display names are not stable IDs:
            // hardware and VMware inventory often have an empty HostName.
            var rowDevices = new Dictionary<ConnectionTestRow, DiscoveryItem>();
            foreach (var device in targets)
            {
                var testRow = new ConnectionTestRow
                {
                    Type = DeviceGroup(device.Category),
                    Device = string.IsNullOrWhiteSpace(device.HostName) ? device.Category : device.HostName,
                    Endpoint = device.IPAddress,
                    Detail = device.Category
                };
                _testRows.Add(testRow);
                rowDevices.Add(testRow, device);
            }

            var resolved = targets.Select(MonitoringSelectionStore.Key)
                .ToHashSet(StringComparer.OrdinalIgnoreCase);
            foreach (string key in approved.Where(k => !resolved.Contains(k)))
                _testRows.Add(new ConnectionTestRow
                {
                    Type = "Inventory", Device = key, Status = "Failed",
                    Detail = "Approved device missing from Inventory.csv and discovery-preview.json" +
                             (string.IsNullOrEmpty(previewError) ? "" : "; preview: " + previewError)
                });

            foreach (var row in _testRows.Where(x => x.Status == "Pending"))
            {
                row.Status = "Testing";
                ConnectionTestSummary.Text = $"Testing {row.Type}: {row.Endpoint}";
                try
                {
                    string detail;
                    if (ReferenceEquals(row, central))
                    {
                        if (config == null || string.IsNullOrWhiteSpace(config.Central.Host)) throw new InvalidOperationException("Central configuration missing");
                        if (!_store.TryGetCentralSftp(out var user, out var password)) throw new InvalidOperationException("Central SFTP credentials missing");
                        detail = await Task.Run(() =>
                        {
                            using var sftp = new SftpClient(config.Central.Host, config.Central.Port, user, password);
                            sftp.ConnectionInfo.Timeout = TimeSpan.FromSeconds(30);
                            sftp.Connect();
                            try
                            {
                                if (!sftp.Exists(config.Central.RemoteRoot)) throw new InvalidOperationException("Remote directory not found: " + config.Central.RemoteRoot);
                                return "SFTP authentication and remote directory verified";
                            }
                            finally { sftp.Disconnect(); }
                        });
                    }
                    else
                    {
                        if (!rowDevices.TryGetValue(row, out var device))
                            throw new InvalidOperationException("Inventory device mapping missing: " + row.Endpoint);
                        switch (row.Type)
                        {
                            case "Windows":
                            {
                                _store.TryGetWindowsWinRm(device.IPAddress, out var user, out var password);
                                var result = await Task.Run(() => MainWindow.ProbeWindows(device.IPAddress, user, password));
                                if (!result.Success) throw new InvalidOperationException(result.Detail);
                                detail = result.Detail;
                                break;
                            }
                            case "VMware":
                                if (!_store.TryGetVMware(device.IPAddress, out var vm)) throw new InvalidOperationException("VMware credential missing");
                                detail = await MainWindow.ProbeVmwareAsync(device.IPAddress, vm.UserName, vm.Password);
                                break;
                            case "Hardware":
                                if (!_store.TryGetServerHardware(device.IPAddress, out var hw)) throw new InvalidOperationException("Redfish credential missing");
                                detail = await MainWindow.ProbeRedfishAsync(device.IPAddress, hw.UserName, hw.Password);
                                break;
                            case "Backup":
                            {
                                if (!_store.TryGetWindowsWinRm(device.IPAddress, out var user, out _) || string.IsNullOrWhiteSpace(user))
                                    throw new InvalidOperationException("Veeam Windows/WinRM credential missing");
                                var server = new DiscoveredServer { HostIp = device.IPAddress, HostName = device.HostName, Fqdn = device.IPAddress };
                                var result = await Task.Run(() => WindowsWinRm.ProbeVeeam(server));
                                detail = $"Veeam {result.Version}; {result.JobCount} jobs, {result.SessionCount} sessions";
                                break;
                            }
                            default: throw new NotSupportedException("No connection test for this inventory category: " + device.Category);
                        }
                    }
                    row.Status = "Success";
                    row.Detail = detail;
                    passed++;
                }
                catch (Exception ex)
                {
                    row.Status = "Failed";
                    row.Detail = ex.GetBaseException().Message;
                    failed++;
                }
                ConnectionTestSummary.Text = $"Completed: {passed + failed} / {_testRows.Count} | Success: {passed} | Failed: {failed}";
            }
            failed += _testRows.Count(x => x.Type == "Inventory" && x.Status == "Failed");
            ConnectionTestSummary.Text = $"Finished | Success: {passed} | Failed: {failed}";
        }
        catch (Exception ex)
        {
            ConnectionTestSummary.Text = "Test could not start: " + ex.GetBaseException().Message;
        }
        finally { _testingConnections = false; RunConnectionTestsButton.IsEnabled = true; }
    }

    private static string DeviceGroup(string category)
    {
        string c = category.ToLowerInvariant();
        if (c.Contains("backup")) return "Backup";
        if (c.Contains("windows")) return "Windows";
        if (c.Contains("vmware") || c.Contains("esxi") || c.Contains("vcenter")) return "VMware";
        if (c.Contains("hardware") || c.Contains("redfish") || c.Contains("idrac") || c.Contains("ilo")) return "Hardware";
        return "Other";
    }

    private void Uninstall_Click(object sender, RoutedEventArgs e)
    {
        if (_testingConnections || _serviceActionInProgress)
        {
            MessageBox.Show(this, "Önce devam eden bağlantı testini veya servis işlemini tamamlayın.",
                "Siztek Collector", MessageBoxButton.OK, MessageBoxImage.Information);
            return;
        }

        var answer = MessageBox.Show(this,
            "Siztek Infrastructure Collector kaldırılsın mı?\n\n" +
            "Collector Windows Service durdurulacak ve kaldırılacak; Configurator ve Worker uygulama dosyaları silinecek.\n\n" +
            "ProgramData altındaki müşteri ayarları, kayıtlı hesaplar ve envanter korunacak.",
            "Siztek Collector - Kaldırma Onayı", MessageBoxButton.YesNo, MessageBoxImage.Warning,
            MessageBoxResult.No);
        if (answer != MessageBoxResult.Yes) return;

        string uninstaller = Path.Combine(AppContext.BaseDirectory, "unins000.exe");
        if (!File.Exists(uninstaller))
        {
            MessageBox.Show(this,
                "Inno Setup kaldırma programı bulunamadı: " + uninstaller +
                "\nUygulama kurulum paketiyle yüklenmemiş olabilir. Windows Yüklü Uygulamalar bölümünü kontrol edin.",
                "Kaldırma başlatılamadı", MessageBoxButton.OK, MessageBoxImage.Error);
            return;
        }
        try
        {
            Process.Start(new ProcessStartInfo
            {
                FileName = uninstaller,
                WorkingDirectory = Path.GetDirectoryName(uninstaller)!,
                UseShellExecute = true,
                Verb = "runas"
            });
            // Uninstaller is a separate elevated process. Exit to release installed binaries.
            Application.Current.Shutdown();
        }
        catch (System.ComponentModel.Win32Exception ex) when (ex.NativeErrorCode == 1223)
        {
            // User cancelled UAC: keep Configurator open.
        }
        catch (Exception ex)
        {
            MessageBox.Show(this, ex.Message, "Kaldırma başlatılamadı",
                MessageBoxButton.OK, MessageBoxImage.Error);
        }
    }

    private bool _serviceActionInProgress;

    private void UpdateServiceButtons(string status)
    {
        bool running = string.Equals(status, "Running", StringComparison.OrdinalIgnoreCase);
        bool stopped = string.Equals(status, "Stopped", StringComparison.OrdinalIgnoreCase);
        StartButton.IsEnabled = !_serviceActionInProgress && stopped;
        StopButton.IsEnabled = !_serviceActionInProgress && running;
        RestartButton.IsEnabled = !_serviceActionInProgress && running;
    }

    private async Task RefreshStatusAsync()
    {
        try
        {
            string status = await CollectorServiceManager.GetStatusAsync();
            ServiceStatus.Text = "Collector Service: " + status;
            UpdateServiceButtons(status);
        }
        catch (Exception ex)
        {
            ServiceStatus.Text = "Service status unavailable: " + ex.Message;
            UpdateServiceButtons("Unknown");
        }
    }

    private async Task ServiceActionAsync(string action)
    {
        if (_serviceActionInProgress) return;
        _serviceActionInProgress = true;
        UpdateServiceButtons("Transitioning");
        try
        {
            await CollectorServiceManager.ControlAsync(action);
        }
        catch (Exception ex)
        {
            MessageBox.Show(this, ex.Message, "Service control failed", MessageBoxButton.OK, MessageBoxImage.Error);
        }
        finally
        {
            _serviceActionInProgress = false;
            await RefreshStatusAsync();
        }
    }
    private async void Start_Click(object sender, RoutedEventArgs e) => await ServiceActionAsync("start");
    private async void Stop_Click(object sender, RoutedEventArgs e) => await ServiceActionAsync("stop");
    private async void Restart_Click(object sender, RoutedEventArgs e) => await ServiceActionAsync("restart");
}
