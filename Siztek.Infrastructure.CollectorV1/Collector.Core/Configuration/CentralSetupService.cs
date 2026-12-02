using System.Net;
using System.Net.Sockets;
using Renci.SshNet;

using Siztek.Infrastructure.Collector.Security;

namespace Siztek.Infrastructure.Collector.Configuration;

/// <summary>Configures Central only after TXT identity and a successful SFTP probe.</summary>
public static class CentralSetupService
{
    public static bool IsConfigured()
    {
        var cfg = CollectorConfigStore.Load();
        return cfg != null && !string.IsNullOrWhiteSpace(cfg.Central.Host)
            && !string.IsNullOrWhiteSpace(cfg.SiteCode)
            && new CredentialStore().TryGetCentralSftp(out _, out _);
    }

    public static void CheckIdentityChange(CollectorIdentityFile identity)
    {
        var existing = CollectorConfigStore.Load();
        if (existing != null && Guid.TryParse(existing.CollectorId, out var oldId)
            && oldId != identity.CollectorId)
            throw new InvalidOperationException(
                $"Bu bilgisayarda başka Collector yapılandırılmış ({oldId}). " +
                "Farklı kimlik dosyasıyla üzerine yazılamaz. Önce kontrollü taşıma/sıfırlama yapılmalı.");
    }

    // Keep customer segment normalization aligned with SftpUploader.
    private static string NormalizeCustomerFolder(string value)
    {
        string ascii = value.Trim()
            .Replace('ı', 'i').Replace('İ', 'I').Replace('ğ', 'g').Replace('Ğ', 'G')
            .Replace('ü', 'u').Replace('Ü', 'U').Replace('ş', 's').Replace('Ş', 'S')
            .Replace('ö', 'o').Replace('Ö', 'O').Replace('ç', 'c').Replace('Ç', 'C');
        var output = new System.Text.StringBuilder();
        bool separator = false;
        foreach (char ch in ascii)
        {
            if (char.IsAsciiLetterOrDigit(ch) || ch == '_')
            { output.Append(ch); separator = false; }
            else if (!separator && output.Length > 0)
            { output.Append('_'); separator = true; }
        }
        string result = output.ToString().Trim('_');
        if (result.Length > 64) result = result[..64].TrimEnd('_');
        if (result.Length == 0) throw new InvalidOperationException("Invalid customer folder name.");
        return result;
    }

    private static void EnsureRemoteFolder(SftpClient client, string path)
    {
        string current = "";
        foreach (string segment in path.Split('/', StringSplitOptions.RemoveEmptyEntries))
        {
            current += "/" + segment;
            if (!client.Exists(current)) client.CreateDirectory(current);
        }
    }

    public static Task ConfigureAsync(
        CollectorIdentityFile identity, string host, int port, string remoteRoot,
        string user, string password, CancellationToken token = default)
    {
        CheckIdentityChange(identity);
        host = host.Trim();
        user = user.Trim();
        if (string.IsNullOrWhiteSpace(host))
            throw new ArgumentException("SFTP sunucu adresi boş olamaz.");
        if (port is < 1 or > 65535)
            throw new ArgumentException("SFTP portu 1 ile 65535 arasında olmalıdır.");
        if (string.IsNullOrWhiteSpace(user))
            throw new ArgumentException("SFTP kullanıcı adı boş olamaz.");
        if (string.IsNullOrEmpty(password))
            throw new ArgumentException("SFTP şifresi boş olamaz. Şifreyi yeniden girin.");
        if (host.Contains("://") || host.Contains('/') || host.Contains('\\') ||
            host.Any(char.IsWhiteSpace) || host.Contains('@'))
            throw new ArgumentException("SFTP sunucusu yalnızca IP veya host adı olmalı; http://, https:// ya da sftp:// yazmayın.");
        if (!IPAddress.TryParse(host, out _) && Uri.CheckHostName(host) == UriHostNameType.Unknown)
            throw new ArgumentException("Geçerli bir IP veya host adı girin.");
        if (string.IsNullOrWhiteSpace(remoteRoot) || !remoteRoot.StartsWith('/'))
            throw new ArgumentException("Uzak kök klasör / ile başlayan mutlak SFTP yolu olmalı.");
        string root = "/" + string.Join("/", remoteRoot.Split('/', StringSplitOptions.RemoveEmptyEntries));
        if (root.Split('/').Any(p => p is "." or ".."))
            throw new ArgumentException("Uzak klasörde . veya .. kullanılamaz.");
        var old = CollectorConfigStore.Load();
        var cfg = new CollectorConfig
        {
            CollectorId = identity.CollectorId.ToString("D"),
            CustomerId = identity.CustomerId, CustomerName = identity.CustomerName,
            SiteId = identity.SiteId, SiteName = identity.SiteName,
            CollectorName = identity.CollectorName, ConfigVersion = identity.ConfigVersion,
            // Keep legacy numeric codes for compatibility; SFTP folder names use CustomerId/Name and SiteId/Name.
            CustomerCode = identity.CustomerId.ToString(System.Globalization.CultureInfo.InvariantCulture),
            SiteCode = identity.SiteId.ToString(System.Globalization.CultureInfo.InvariantCulture),
            Central = new CentralConfig
            {
                Host = host, Port = port, RemoteRoot = root,
                UploadIntervalSeconds = old?.Central.UploadIntervalSeconds ?? 30
            }
        };
        return Task.Run(() =>
        {
            token.ThrowIfCancellationRequested();
            // This is an authentication and folder-existence probe, not an upload/write permission test.
            using var client = new SftpClient(cfg.Central.Host, cfg.Central.Port, user, password);
            client.ConnectionInfo.Timeout = TimeSpan.FromSeconds(60);
            client.Connect();
            try
            {
                if (!client.Exists(root))
                    throw new InvalidOperationException("SFTP hedef klasörü bulunamadı: " + root);
                // Verify the actual uploader directory and atomic upload/rename permission.
                string folderName = NormalizeCustomerFolder(cfg.CustomerName);
                string customer = root.TrimEnd('/') + "/" + folderName;
                string collector = customer + "/" + cfg.CollectorId;
                EnsureRemoteFolder(client, customer);
                EnsureRemoteFolder(client, collector);
                string tokenName = ".siztek-probe-" + Guid.NewGuid().ToString("N");
                string temporary = collector + "/" + tokenName + ".tmp";
                string completed = collector + "/" + tokenName + ".done";
                try
                {
                    using var testStream = new MemoryStream(System.Text.Encoding.UTF8.GetBytes("Siztek SFTP write probe"));
                    client.UploadFile(testStream, temporary, false);
                    client.RenameFile(temporary, completed);
                    if (!client.Exists(completed))
                        throw new IOException("SFTP write/rename verification failed");
                }
                finally
                {
                    try { if (client.Exists(temporary)) client.DeleteFile(temporary); } catch { }
                    try { if (client.Exists(completed)) client.DeleteFile(completed); } catch { }
                }
            }
            finally { client.Disconnect(); }
            token.ThrowIfCancellationRequested();
            CheckIdentityChange(identity); // repeat guard before saving
            // Keep existing infrastructure credential records in the same DPAPI file.
            new CredentialStore().SaveCentralSftp(user, password);
            CollectorConfigStore.Save(cfg);
        }, token);
    }
}
