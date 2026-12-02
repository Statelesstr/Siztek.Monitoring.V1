using System.Windows;
using System.Windows.Controls;
using Siztek.Infrastructure.Collector.Security;

namespace Collector.Configurator;
public partial class AddCredentialWindow : Window
{
    public AddCredentialWindow() => InitializeComponent();
    private async void Verify_Click(object sender, RoutedEventArgs e)
    {
        string endpoint = EndpointBox.Text.Trim(), user = UserBox.Text.Trim(), password = PasswordInput.Password;
        string kind = ((ComboBoxItem)ProtocolBox.SelectedItem).Tag.ToString()!;
        if (string.IsNullOrWhiteSpace(endpoint) || string.IsNullOrWhiteSpace(user) || string.IsNullOrEmpty(password))
        { ResultText.Text = "Endpoint, username and password are required."; return; }
        var store = new CredentialStore();
        bool exists = kind switch
        {
            "Hardware" => store.TryGetServerHardware(endpoint, out _),
            "VMware" => store.TryGetVMware(endpoint, out _),
            _ => store.TryGetWindowsWinRm(endpoint, out _, out _)
        };
        if (exists) { MessageBox.Show(this, "Credential exists. Use Change Selected to update it."); return; }
        VerifyButton.IsEnabled = false; ResultText.Text = "Testing connection...";
        try
        {
            string detail;
            if (kind == "Hardware") detail = await MainWindow.ProbeRedfishAsync(endpoint, user, password);
            else if (kind == "VMware") detail = await MainWindow.ProbeVmwareAsync(endpoint, user, password);
            else { var result = await Task.Run(() => MainWindow.ProbeWindows(endpoint, user, password));
                if (!result.Success) throw new InvalidOperationException(result.Detail); detail = result.Detail; }
            if (kind == "Hardware") store.SaveServerHardware(endpoint, user, password);
            else if (kind == "VMware") store.SaveVMware(endpoint, user, password);
            else store.SaveWindowsWinRm(endpoint, user, password);
            ResultText.Text = detail; DialogResult = true;
        }
        catch (Exception ex) { ResultText.Text = "Test failed: " + ex.GetBaseException().Message; }
        finally { VerifyButton.IsEnabled = true; }
    }
    private void Cancel_Click(object sender, RoutedEventArgs e) => DialogResult = false;
}
