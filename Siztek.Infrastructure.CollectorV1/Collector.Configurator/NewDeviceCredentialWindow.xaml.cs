using System.Windows;
using System.Windows.Controls;
using Siztek.Infrastructure.Collector.Security;

namespace Collector.Configurator;

/// <summary>
/// Presents compatible saved profiles or a new account. Only performs connection tests;
/// caller commits verified credentials after the final inventory approval.
/// </summary>
public partial class NewDeviceCredentialWindow : Window
{
    private readonly string _endpoint;
    private readonly string _expectedHost;
    private readonly string _kind;
    private readonly CredentialStore _store = new();
    public string UserName { get; private set; } = "";
    public string Password { get; private set; } = "";
    public string Protocol { get; private set; } = "Auto";
    public string VerifiedTransport { get; private set; } = "";

    public NewDeviceCredentialWindow(string host, string endpoint, string category)
    {
        InitializeComponent();
        _endpoint = endpoint;
        _expectedHost = host;
        _kind = DeviceConnectionVerifier.KindForCategory(category);
        DeviceText.Text = $"{host} ({endpoint}) — {category}";
        if (_kind == "Unsupported")
        {
            VerifyButton.IsEnabled = false;
            ResultText.Text = "This category cannot be monitored in this release.";
            return;
        }
        if (_kind == "Windows")
        {
            ProtocolBox.Items.Add(new ComboBoxItem { Content = "Otomatik: WMI → WinRM", Tag = "Auto" });
            ProtocolBox.Items.Add(new ComboBoxItem { Content = "Yalnızca WMI", Tag = "WMI" });
            ProtocolBox.Items.Add(new ComboBoxItem { Content = "Yalnızca WinRM", Tag = "WinRM" });
        }
        else
        {
            string text = _kind switch
            {
                "VMware" => "VMware API", "Hardware" => "Redfish API", _ => "Veeam / Windows WinRM"
            };
            ProtocolBox.Items.Add(new ComboBoxItem { Content = text, Tag = "Auto" });
            ProtocolBox.IsEnabled = false;
        }
        ProtocolBox.SelectedIndex = 0;
        var profiles = _store.ListReusableProfiles(_kind);
        ProfileBox.ItemsSource = profiles;
        ProfileBox.SelectedIndex = profiles.Count > 0 ? 0 : -1;
        ExistingMode.IsEnabled = profiles.Count > 0;
        if (profiles.Count > 0) ExistingMode.IsChecked = true;
        else NewMode.IsChecked = true;
    }

    private void Mode_Changed(object sender, RoutedEventArgs e)
    {
        if (ProfilePanel is null || NewCredentialsPanel is null) return;
        bool existing = ExistingMode.IsChecked == true;
        ProfilePanel.Visibility = existing ? Visibility.Visible : Visibility.Collapsed;
        NewCredentialsPanel.Visibility = existing ? Visibility.Collapsed : Visibility.Visible;
    }

    private void Profile_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (_kind != "Windows" || ProfileBox.SelectedItem is not ReusableCredentialProfile profile) return;
        if (!_store.TryGetReusableProfile(_kind, profile.Key, out _, out _, out string method)) return;
        foreach (ComboBoxItem choice in ProtocolBox.Items)
            if (string.Equals(choice.Tag?.ToString(), method, StringComparison.OrdinalIgnoreCase))
            { ProtocolBox.SelectedItem = choice; break; }
    }

    private async void Verify_Click(object sender, RoutedEventArgs e)
    {
        string user, password;
        if (ExistingMode.IsChecked == true)
        {
            if (ProfileBox.SelectedItem is not ReusableCredentialProfile profile ||
                !_store.TryGetReusableProfile(_kind, profile.Key, out user, out password, out _))
            {
                ResultText.Text = "Geçerli bir kayıtlı hesap seçin.";
                return;
            }
        }
        else
        {
            user = UserBox.Text.Trim(); password = PasswordInput.Password;
            if (user.Length == 0 || password.Length == 0)
            {
                ResultText.Text = "Kullanıcı adı ve şifre zorunlu.";
                return;
            }
        }
        string method = (ProtocolBox.SelectedItem as ComboBoxItem)?.Tag?.ToString() ?? "Auto";
        VerifyButton.IsEnabled = false;
        ResultText.Text = "Bağlantı ve envanter erişimi test ediliyor...";
        try
        {
            string detail = await DeviceConnectionVerifier.CheckAsync(_kind, _endpoint, user, password, method, _expectedHost);
            UserName = user;
            Password = password;
            Protocol = method;
            VerifiedTransport = _kind == "Windows"
                ? (detail.StartsWith("WinRM", StringComparison.OrdinalIgnoreCase) ? "WinRM" : "WMI")
                : "";
            ResultText.Text = detail;
            DialogResult = true;
        }
        catch (Exception ex)
        {
            ResultText.Text = "Bağlantı başarısız: " + ex.GetBaseException().Message;
            VerifyButton.IsEnabled = true;
        }
    }

    private void Cancel_Click(object sender, RoutedEventArgs e) => DialogResult = false;
}
