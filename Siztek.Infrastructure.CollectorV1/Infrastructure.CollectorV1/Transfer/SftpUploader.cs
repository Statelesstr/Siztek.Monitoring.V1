using System.Globalization;
using System.Security.Cryptography;
using Renci.SshNet;
using Siztek.Infrastructure.Collector.Configuration;
using Siztek.Infrastructure.Collector.Security;
using Siztek.Infrastructure.Collector.Storage;

namespace Siztek.Infrastructure.Collector.Transfer;

public sealed class SftpUploader
{
    private readonly ILogger<SftpUploader> _logger;
    private readonly CredentialStore _credentials;
    private readonly CsvStorage _storage;

    public SftpUploader(ILogger<SftpUploader> logger, CredentialStore credentials, CsvStorage storage)
    {
        _logger = logger; _credentials = credentials; _storage = storage;
    }

    public async Task RunAsync(CancellationToken token)
    {
        DateTimeOffset nextHeartbeat = DateTimeOffset.MinValue;
        DateTimeOffset nextMaintenance = DateTimeOffset.MinValue;
        while (!token.IsCancellationRequested)
        {
            CollectorConfig? cfg = CollectorConfigStore.Load();
            int delaySeconds = Math.Max(10, cfg?.Central.UploadIntervalSeconds ?? 30);
            try
            {
                if (cfg == null || string.IsNullOrWhiteSpace(cfg.SiteCode) || string.IsNullOrWhiteSpace(cfg.Central.Host))
                    _logger.LogWarning("Central SFTP configuration yok. --configure-central ile tanimlayin. Outbox korunuyor.");
                else if (!_credentials.TryGetCentralSftp(out string user, out string password))
                    _logger.LogWarning("Central SFTP credential yok. --configure-central ile tanimlayin. Outbox korunuyor.");
                else
                {
                    DateTimeOffset now = DateTimeOffset.UtcNow;
                    try
                    {
                        _storage.QueueCurrentApprovedScope();
                        if (now >= nextHeartbeat)
                        {
                            _storage.QueueHeartbeat(now);
                            nextHeartbeat = now.AddMinutes(2);
                        }
                    }
                    catch (IOException ex)
                    {
                        _logger.LogWarning(ex, "Yönetim CSV paketi yazılamadı. Mevcut Outbox gönderimi devam edecek.");
                    }
                    if (now >= nextMaintenance)
                    {
                        nextMaintenance = now.AddHours(1);
                        try { _storage.CleanupOldDailyCsvFiles(); }
                        catch (IOException ex) { _logger.LogWarning(ex, "Gönderim arşivi taranamadı."); }
                        catch (UnauthorizedAccessException ex) { _logger.LogWarning(ex, "Gönderim arşivi okunamadı."); }
                    }
                    await UploadPendingAsync(cfg, user, password, token);
                }
            }
            catch (Exception ex) { _logger.LogWarning(ex, "SFTP upload turu basarisiz. Outbox korunuyor; sonraki turda tekrar denenecek."); }

            try { await Task.Delay(TimeSpan.FromSeconds(delaySeconds), token); }
            catch (OperationCanceledException) when (token.IsCancellationRequested) { break; }
        }
    }

    private Task UploadPendingAsync(CollectorConfig cfg, string user, string password, CancellationToken token)
    {
        return Task.Run(() =>
        {
            using var client = new SftpClient(cfg.Central.Host, cfg.Central.Port, user, password);
            client.ConnectionInfo.Timeout = TimeSpan.FromSeconds(20);
            client.Connect();

            string remoteRoot = NormalizeRemote(cfg.Central.RemoteRoot);
            string remoteCustomer = CombineRemote(remoteRoot, BuildCustomerSegment(cfg.CustomerName));
            string remoteCollector = CombineRemote(remoteCustomer, cfg.CollectorId);
            EnsureRemoteDirectory(client, remoteRoot);
            EnsureRemoteDirectory(client, remoteCustomer);
            EnsureRemoteDirectory(client, remoteCollector);

            foreach (string localFile in Directory.EnumerateFiles(_storage.OutboxDirectory, "*.csv", SearchOption.TopDirectoryOnly).OrderBy(File.GetLastWriteTimeUtc))
            {
                token.ThrowIfCancellationRequested();
                string name = Path.GetFileName(localFile);
                // Outbox can contain CSVs produced under an older Collector identity.
                // Never upload such CSVs into the new Collector's SFTP folder.
                if (!CsvMatchesCollector(localFile, cfg.CollectorId))
                {
                    _logger.LogError("CSV CollectorID uyusmazligi: {File}. Beklenen: {CollectorId}. Dosya Outbox'ta korundu.", localFile, cfg.CollectorId);
                    continue;
                }
                string remoteFinal = CombineRemote(remoteCollector, name);
                string remoteTemp = remoteFinal + "." + Guid.NewGuid().ToString("N") + ".tmp";
                try
                {
                    using (FileStream input = new(localFile, FileMode.Open, FileAccess.Read, FileShare.Read))
                    {
                        if (client.Exists(remoteFinal))
                        {
                            using Stream existing = client.OpenRead(remoteFinal);
                            if (!CryptographicOperations.FixedTimeEquals(SHA256.HashData(input), SHA256.HashData(existing)))
                                throw new IOException($"Uzak CSV aynı adı taşıyor ancak içeriği farklı: {remoteFinal}");
                        }
                        else
                        {
                            client.UploadFile(input, remoteTemp, false);
                            client.RenameFile(remoteTemp, remoteFinal);
                        }
                    }

                    string type = DetectType(name);
                    DateTimeOffset produced = ParseTimestamp(name) ?? new DateTimeOffset(File.GetLastWriteTime(localFile));
                    string sentDir = _storage.GetSentArchivePath(type, produced);
                    string sentPath = UniquePath(Path.Combine(sentDir, name));
                    File.Move(localFile, sentPath);
                    _logger.LogInformation("SFTP OK: {File} -> {Remote}; local Sent arsivine tasindi.", name, remoteFinal);
                }
                catch (Exception ex)
                {
                    _logger.LogWarning(ex, "SFTP dosya transferi basarisiz: {File}. Outbox'ta birakildi.", localFile);
                    try { if (client.IsConnected && client.Exists(remoteTemp)) client.DeleteFile(remoteTemp); } catch { }
                    break;
                }
            }
            client.Disconnect();
        }, token);
    }

    private static bool CsvMatchesCollector(string path, string expectedCollectorId)
    {
        if (!Guid.TryParse(expectedCollectorId, out Guid expected)) return false;
        try
        {
            using var reader = new StreamReader(path);
            string? header = reader.ReadLine();
            string? firstData = reader.ReadLine();
            if (header == null || firstData == null) return false;
            string firstColumn = header.Split(',')[0].Trim().Trim('\uFEFF', '"');
            if (!firstColumn.Equals("CollectorID", StringComparison.OrdinalIgnoreCase)) return false;
            string firstValue = firstData.Split(',')[0].Trim().Trim('"');
            return Guid.TryParse(firstValue, out Guid actual) && actual == expected;
        }
        catch { return false; }
    }

    public static void TestConnection(CollectorConfig cfg, string user, string password)
    {
        using var client = new SftpClient(cfg.Central.Host, cfg.Central.Port, user, password);
        client.ConnectionInfo.Timeout = TimeSpan.FromSeconds(20);
        client.Connect();
        string root = NormalizeRemote(cfg.Central.RemoteRoot);
        if (!client.Exists(root)) throw new InvalidOperationException($"RemoteRoot bulunamadi: {root}");
        client.Disconnect();
    }

    private static void EnsureRemoteDirectory(SftpClient client, string path)
    {
        if (path == "/") return;
        string current = "";
        foreach (string part in path.Split('/', StringSplitOptions.RemoveEmptyEntries))
        {
            current += "/" + part;
            if (!client.Exists(current)) client.CreateDirectory(current);
        }
    }

    private static string NormalizeRemote(string path) => "/" + string.Join('/', (path ?? "").Split('/', StringSplitOptions.RemoveEmptyEntries));
    private static string CombineRemote(string left, string right) => NormalizeRemote(left).TrimEnd('/') + "/" + right.Trim('/');
    private static string SafeSegment(string value)
    {
        string s = value.Trim();
        if (s.Length == 0 || s is "." or ".." || s.IndexOfAny(new[] {'/', '\\'}) >= 0) throw new InvalidOperationException("SiteCode gecersiz.");
        return s;
    }

    // Use the CustomerName supplied by Central TXT for the customer folder.
    private static string BuildCustomerSegment(string name)
    {
        string ascii = (name ?? "").Trim()
            .Replace('ı', 'i').Replace('İ', 'I').Replace('ğ', 'g').Replace('Ğ', 'G')
            .Replace('ü', 'u').Replace('Ü', 'U').Replace('ş', 's').Replace('Ş', 'S')
            .Replace('ö', 'o').Replace('Ö', 'O').Replace('ç', 'c').Replace('Ç', 'C');
        var result = new System.Text.StringBuilder();
        bool separator = false;
        foreach (char ch in ascii)
        {
            if ((ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch == '_')
            {
                result.Append(ch); separator = false;
            }
            else if (!separator && result.Length > 0)
            {
                result.Append('_'); separator = true;
            }
        }
        string safeName = result.ToString().Trim('_');
        if (safeName.Length > 64) safeName = safeName[..64].TrimEnd('_');
        if (safeName.Length == 0) throw new InvalidOperationException("CustomerName bos veya gecersiz.");
        return safeName;
    }

    private static string DetectType(string fileName)
    {
        string[] types = { "ServerHardwareMetrics", "ServerHardwareEvents", "WindowsMetrics", "WindowsEvents", "VMwareMetrics", "VMwareEvents", "BackupMetrics", "Heartbeat", "InventorySnapshot", "Inventory" };
        return types.FirstOrDefault(t => fileName.StartsWith(t + "_", StringComparison.OrdinalIgnoreCase)) ?? "Unknown";
    }

    private static DateTimeOffset? ParseTimestamp(string fileName)
    {
        string stem = Path.GetFileNameWithoutExtension(fileName);
        foreach (string type in new[] { "ServerHardwareMetrics", "ServerHardwareEvents", "WindowsMetrics", "WindowsEvents", "VMwareMetrics", "VMwareEvents", "BackupMetrics", "Heartbeat", "InventorySnapshot", "Inventory" })
        {
            string prefix = type + "_";
            if (!stem.StartsWith(prefix, StringComparison.OrdinalIgnoreCase)) continue;
            string rest = stem[prefix.Length..];
            if (rest.Length >= 19 && DateTime.TryParseExact(rest[..19], "yyyyMMdd_HHmmss_fff", CultureInfo.InvariantCulture, DateTimeStyles.None, out DateTime dt)) return new DateTimeOffset(dt);
        }
        return null;
    }

    private static string UniquePath(string path)
    {
        if (!File.Exists(path)) return path;
        return Path.Combine(Path.GetDirectoryName(path)!, $"{Path.GetFileNameWithoutExtension(path)}_{Guid.NewGuid():N}{Path.GetExtension(path)}");
    }
}
